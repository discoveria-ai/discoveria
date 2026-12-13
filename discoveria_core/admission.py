"""Controle d'admission, quotas par cle et /64, interrupteur global L0..L3 et telemetrie 12 chiffres (DR3-07 §3.7)."""

from __future__ import annotations

import collections
import datetime
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import shutil
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any

KEY_ID_RE = re.compile(r"^ed25519:[A-Za-z0-9_-]{43}\Z")
MAX_LIMITER_BUCKETS = 10_000
MAX_TELEMETRY_EVENTS = 100_000


class WriteLevel(str, Enum):
    """Interrupteur global d'ecriture a 4 niveaux (DR3-07 §3.7)."""

    L0 = "L0"  # Ouvert : cles invitees + quotas normaux
    L1 = "L1"  # Limite : quotas et debits divises par 2
    L2 = "L2"  # Gele : seules les cles marquees 'founder' ecrivent
    L3 = "L3"  # Lecture seule : ecriture 503 + Retry-After, lecture et paquets ouverts


@dataclass(frozen=True)
class InvitedKey:
    """Entree pseudonyme de liste d'invites (zero courriel, zero ORCID — RGPD B7/N11)."""

    key_id: str
    role: str = "invited"  # 'invited' ou 'founder'
    pseudonym: str = ""
    max_open_unverified: int = 3
    max_daily_objects: int = 10
    rate_per_min: int = 60


def normalize_subnet(ip_str: str) -> str:
    """Normalise IPv6 en /64 et IPv4 (ou IPv4-mapped) en /32 sans jamais conserver l'IP brute sur disque."""
    raw = (ip_str or "").strip()
    if raw.startswith("[") and "]" in raw:
        raw = raw[1 : raw.index("]")]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return "invalid/0"
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return f"{addr.ipv4_mapped}/32"
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return f"{addr}/32"


class SlidingWindowLimiter:
    """Limiteur a fenetre glissante borne en memoire (purge des buckets expires, aucune trace IP persistee)."""

    def __init__(self, window_s: float = 60.0, max_buckets: int = MAX_LIMITER_BUCKETS) -> None:
        self.window_s = float(window_s)
        self.max_buckets = max(16, int(max_buckets))
        self._lock = threading.Lock()
        self._buckets: collections.OrderedDict[str, collections.deque[float]] = (
            collections.OrderedDict()
        )
        self._ops = 0

    def _sweep_locked(self, cutoff: float) -> None:
        dead = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
        for k in dead:
            del self._buckets[k]
        while len(self._buckets) > self.max_buckets:
            self._buckets.popitem(last=False)

    def check_and_consume(self, bucket: str, limit: int, now: float | None = None) -> tuple[bool, int]:
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self.window_s
        with self._lock:
            self._ops += 1
            if self._ops % 256 == 0 or len(self._buckets) >= self.max_buckets:
                self._sweep_locked(cutoff)
            dq = self._buckets.get(bucket)
            if dq is None:
                while len(self._buckets) >= self.max_buckets:
                    self._buckets.popitem(last=False)
                dq = collections.deque()
                self._buckets[bucket] = dq
            else:
                self._buckets.move_to_end(bucket)
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                wait = max(1, int(self.window_s - (ts - dq[0])) + 1) if dq else int(self.window_s)
                return False, wait
            dq.append(ts)
            return True, 0

    @property
    def bucket_count(self) -> int:
        with self._lock:
            return len(self._buckets)


class AdmissionPolicy:
    """Politique d'admission pilote : liste d'invites, quotas cle+/64, liste blanche familles, niveaux L0..L3."""

    def __init__(
        self,
        *,
        invite_only: bool = True,
        write_level: WriteLevel | str = WriteLevel.L1,
        invited_keys: dict[str, InvitedKey] | None = None,
        domain_allowlist: set[str] | None = None,
        subnet_write_rpm: int = 60,
        subnet_trial_rpm: int = 120,
        trust_proxy_headers: bool = False,
        trusted_proxies: set[str] | None = None,
        proxy_header: str = "X-Forwarded-For",
        read_only_retry_after: int = 60,
        store: Any = None,
    ) -> None:
        self._lock = threading.Lock()
        self.write_quota_lock = threading.Lock()
        self._salt = os.urandom(32)
        self.invite_only = invite_only
        self.write_level = WriteLevel(write_level)
        self.invited_keys: dict[str, InvitedKey] = dict(invited_keys or {})
        self.domain_allowlist: set[str] | None = (
            set(domain_allowlist) if domain_allowlist is not None else None
        )
        self.subnet_write_rpm = max(1, int(subnet_write_rpm))
        self.subnet_trial_rpm = max(1, int(subnet_trial_rpm))
        self.trust_proxy_headers = trust_proxy_headers
        self.trusted_proxies: set[str] = (
            set(trusted_proxies) if trusted_proxies is not None else {"127.0.0.1", "::1"}
        )
        if proxy_header not in ("X-Forwarded-For", "CF-Connecting-IP"):
            raise ValueError(f"unsupported proxy_header: {proxy_header!r}")
        self.proxy_header = proxy_header
        self.read_only_retry_after = max(1, int(read_only_retry_after))
        self.store = store

        self._key_limiter = SlidingWindowLimiter(window_s=60.0)
        self._subnet_write_limiter = SlidingWindowLimiter(window_s=60.0)
        self._subnet_trial_limiter = SlidingWindowLimiter(window_s=60.0)

        # Telemetrie 12 chiffres bornee en memoire (zero PII / zero IP brute)
        self._writes_ts: collections.deque[float] = collections.deque(maxlen=MAX_TELEMETRY_EVENTS)
        self._unknown_rejects_ts: collections.deque[float] = collections.deque(
            maxlen=MAX_TELEMETRY_EVENTS
        )
        self._latencies_ms: collections.deque[float] = collections.deque(maxlen=1000)
        self._active_keys_ts: dict[str, float] = {}
        self._http_4xx = 0
        self._http_5xx = 0
        self._rejections_by_code: dict[str, int] = {}
        self._level_history: list[dict[str, Any]] = []

    def _hash_subnet(self, ip_str: str) -> str:
        norm = normalize_subnet(ip_str)
        return hashlib.blake2b(self._salt + norm.encode("ascii"), digest_size=16).hexdigest()

    def get_write_level(self) -> WriteLevel:
        with self._lock:
            return self.write_level

    def is_founder(self, key_id: str | None) -> bool:
        if not key_id:
            return False
        with self._lock:
            inv = self.invited_keys.get(key_id)
            return inv is not None and inv.role == "founder"

    def is_invited(self, key_id: str | None) -> bool:
        if not key_id:
            return False
        with self._lock:
            return key_id in self.invited_keys

    def add_invited_key(
        self,
        key_id: str,
        *,
        role: str = "invited",
        pseudonym: str = "",
        max_open_unverified: int = 3,
        max_daily_objects: int = 10,
        rate_per_min: int = 60,
    ) -> InvitedKey:
        if "\n" in key_id or "\r" in key_id or not KEY_ID_RE.match(key_id):
            raise ValueError(f"invalid ed25519 key_id: {key_id!r}")
        if role not in ("invited", "founder"):
            raise ValueError(f"invalid role: {role!r}")
        entry = InvitedKey(
            key_id=key_id,
            role=role,
            pseudonym=pseudonym[:64],
            max_open_unverified=max(1, int(max_open_unverified)),
            max_daily_objects=max(1, int(max_daily_objects)),
            rate_per_min=max(1, int(rate_per_min)),
        )
        with self._lock:
            self.invited_keys[key_id] = entry
        return entry

    def remove_invited_key(self, key_id: str) -> bool:
        with self._lock:
            return self.invited_keys.pop(key_id, None) is not None

    def load_invites_file(self, path: str | pathlib.Path) -> int:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        entries = data.get("keys", data) if isinstance(data, dict) else data
        count = 0
        for item in entries:
            self.add_invited_key(
                item["key_id"],
                role=item.get("role", "invited"),
                pseudonym=item.get("pseudonym", ""),
                max_open_unverified=item.get("max_open_unverified", 3),
                max_daily_objects=item.get("max_daily_objects", 10),
                rate_per_min=item.get("rate_per_min", 60),
            )
            count += 1
        return count

    def set_write_level(
        self,
        new_level: WriteLevel | str,
        *,
        actor: str,
        reason: str = "",
    ) -> dict[str, Any]:
        """Bascule idempotente L0..L3 tracee dans le journal d'exploitation (M03)."""
        target = WriteLevel(new_level)
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            prev = self.write_level
            changed = prev != target
            self.write_level = target
            rec = {
                "ts": now_iso,
                "event": "write_level_change",
                "actor": actor,
                "prev_state": prev.value,
                "new_state": target.value,
                "changed": changed,
                "reason": reason,
            }
            if changed:
                self._level_history.append(rec)
        if changed and self.store is not None:
            self.store.record_ops_event(
                "write_level_change",
                actor=actor,
                prev_state=prev.value,
                new_state=target.value,
                reason=reason,
                now_iso=now_iso,
            )
        return rec

    def _effective(self, limit: int, level: WriteLevel) -> int:
        if level == WriteLevel.L1:
            return max(1, limit // 2)
        return limit

    def check_pre_auth_write(
        self,
        *,
        client_ip: str,
        now: float | None = None,
    ) -> tuple[int, str, str, int | None]:
        """Controle pre-cryptographique (L3 + limite /64) : ne touche JAMAIS aux quotas d'une cle avant verification de signature."""
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            level = self.write_level
        if level == WriteLevel.L3:
            return (
                503,
                "R-READ-ONLY",
                "Ecritures suspendues (niveau L3 lecture seule) ; la lecture et les paquets restent disponibles.",
                self.read_only_retry_after,
            )
        subnet_bucket = self._hash_subnet(client_ip)
        sub_limit = self._effective(self.subnet_write_rpm, level)
        ok_sub, wait_sub = self._subnet_write_limiter.check_and_consume(
            subnet_bucket, sub_limit, now=ts
        )
        if not ok_sub:
            return 429, "R-QUOTA", "Limite de debit par sous-reseau /64 atteinte.", wait_sub
        return 200, "ok", "", None

    def check_authenticated_write(
        self,
        *,
        key_id: str | None,
        incoming_items: int = 1,
        incoming_open_items: int | None = None,
        domains: list[str] | None = None,
        skip_db_quotas: bool = False,
        now: float | None = None,
    ) -> tuple[int, str, str, int | None]:
        """Controle post-authentification Ed25519 : liste d'invites, L2, famille et quotas par cle."""
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            level = self.write_level
            inv = self.invited_keys.get(key_id) if key_id else None
            allowlist = self.domain_allowlist

        if level == WriteLevel.L3:
            return (
                503,
                "R-READ-ONLY",
                "Ecritures suspendues (niveau L3 lecture seule) ; la lecture et les paquets restent disponibles.",
                self.read_only_retry_after,
            )

        if self.invite_only:
            if inv is None:
                with self._lock:
                    while self._unknown_rejects_ts and self._unknown_rejects_ts[0] < ts - 3600.0:
                        self._unknown_rejects_ts.popleft()
                    self._unknown_rejects_ts.append(ts)
                return (
                    403,
                    "R-INVITE-REQUIRED",
                    "Cle absente de la liste d'invites du pilote ; la lecture et le bac a sable restent ouverts.",
                    None,
                )
            if level == WriteLevel.L2 and inv.role != "founder":
                return (
                    503,
                    "R-WRITE-FROZEN",
                    "Ecritures reservees aux cles fondatrices (niveau L2 gele).",
                    self.read_only_retry_after,
                )

        if allowlist is not None and domains:
            for d in domains:
                if d not in allowlist:
                    return (
                        403,
                        "R-FAMILLE",
                        "Cette famille de problemes n'est pas ouverte dans le pilote.",
                        None,
                    )

        if inv is not None:
            key_rpm = self._effective(inv.rate_per_min, level)
            ok_key, wait_key = self._key_limiter.check_and_consume(inv.key_id, key_rpm, now=ts)
            if not ok_key:
                return 429, "R-QUOTA", "Limite de debit par cle atteinte.", wait_key

            if self.store is not None and not skip_db_quotas:
                open_delta = incoming_items if incoming_open_items is None else incoming_open_items
                if open_delta > 0:
                    eff_open = self._effective(inv.max_open_unverified, level)
                    open_cnt = self.store.count_open_unverified_by_author(inv.key_id)
                    if open_cnt + open_delta > eff_open:
                        return (
                            429,
                            "R-QUOTA",
                            f"Plafond de depots ouverts non verifies atteint ({eff_open}).",
                            300,
                        )
                if incoming_items > 0:
                    eff_daily = self._effective(inv.max_daily_objects, level)
                    day_start = (
                        datetime.datetime.now(datetime.timezone.utc)
                        - datetime.timedelta(hours=24)
                    ).strftime("%Y-%m-%dT%H:%M:%SZ")
                    daily_cnt = self.store.count_daily_objects_by_author(inv.key_id, day_start)
                    if daily_cnt + incoming_items > eff_daily:
                        return (
                            429,
                            "R-QUOTA",
                            f"Plafond journalier de depots atteint ({eff_daily}).",
                            3600,
                        )

        return 200, "ok", "", None

    def check_write(
        self,
        *,
        key_id: str | None,
        client_ip: str,
        incoming_items: int = 1,
        incoming_open_items: int | None = None,
        domains: list[str] | None = None,
        now: float | None = None,
    ) -> tuple[int, str, str, int | None]:
        """Facade combinee pre-auth + post-auth pour appelants deja authentifies."""
        st, code, det, ra = self.check_pre_auth_write(client_ip=client_ip, now=now)
        if st != 200:
            return st, code, det, ra
        return self.check_authenticated_write(
            key_id=key_id,
            incoming_items=incoming_items,
            incoming_open_items=incoming_open_items,
            domains=domains,
            now=now,
        )

    def check_trial_read(
        self,
        *,
        client_ip: str,
        now: float | None = None,
    ) -> tuple[int, str, str, int | None]:
        """Voie d'essai sans invitation limitee uniquement par /64."""
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            level = self.write_level
        eff_rpm = (
            max(1, self.subnet_trial_rpm // 2)
            if level in (WriteLevel.L1, WriteLevel.L2)
            else self.subnet_trial_rpm
        )
        ok, wait = self._subnet_trial_limiter.check_and_consume(
            self._hash_subnet(client_ip), eff_rpm, now=ts
        )
        if not ok:
            return 429, "R-QUOTA", "Limite de debit de la voie d'essai atteinte.", wait
        return 200, "ok", "", None

    def record_request(
        self,
        *,
        status: int,
        latency_ms: float,
        rejection_code: str | None = None,
        is_write: bool = False,
        key_id: str | None = None,
        now: float | None = None,
    ) -> None:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            self._latencies_ms.append(float(latency_ms))
            if 400 <= status < 500:
                self._http_4xx += 1
            elif status >= 500:
                self._http_5xx += 1
            if rejection_code:
                self._rejections_by_code[rejection_code] = (
                    self._rejections_by_code.get(rejection_code, 0) + 1
                )
            while self._writes_ts and self._writes_ts[0] < ts - 60.0:
                self._writes_ts.popleft()
            if is_write and status < 400:
                self._writes_ts.append(ts)
                if key_id:
                    self._active_keys_ts[key_id] = ts
                    if len(self._active_keys_ts) > 2048:
                        cutoff = ts - 3600.0
                        self._active_keys_ts = {
                            k: t for k, t in self._active_keys_ts.items() if t >= cutoff
                        }

    def metrics_snapshot(self, store: Any = None, now: float | None = None) -> dict[str, Any]:
        """Tableau de bord norme a 12 chiffres (DR3-07 §3.7 / DR-12)."""
        ts = time.monotonic() if now is None else float(now)
        st = store or self.store
        with self._lock:
            while self._writes_ts and self._writes_ts[0] < ts - 60.0:
                self._writes_ts.popleft()
            while self._unknown_rejects_ts and self._unknown_rejects_ts[0] < ts - 3600.0:
                self._unknown_rejects_ts.popleft()
            active_keys = sum(1 for t in self._active_keys_ts.values() if t >= ts - 3600.0)
            lats = sorted(self._latencies_ms)
            p50 = round(lats[len(lats) // 2], 2) if lats else 0.0
            p99 = round(lats[min(len(lats) - 1, int(len(lats) * 0.99))], 2) if lats else 0.0
            snap = {
                "writes_per_min": len(self._writes_ts),
                "http_4xx": self._http_4xx,
                "http_5xx": self._http_5xx,
                "latency_ms": {"p50": p50, "p99": p99},
                "active_keys_1h": active_keys,
                "unknown_keys_rejected_1h": len(self._unknown_rejects_ts),
                "rejections_by_code": dict(self._rejections_by_code),
                "pending_unverified_count": 0,
                "db_size_bytes": 0,
                "wal_size_bytes": 0,
                "disk_free_bytes": 0,
                "write_level": self.write_level.value,
            }
        if st is not None:
            sstats = st.storage_stats()
            snap["pending_unverified_count"] = sstats["pending_unverified_count"]
            snap["db_size_bytes"] = sstats["db_size_bytes"]
            snap["wal_size_bytes"] = sstats["wal_size_bytes"]
            try:
                snap["disk_free_bytes"] = shutil.disk_usage(st.root_dir).free
            except OSError:
                snap["disk_free_bytes"] = 0
        return snap
