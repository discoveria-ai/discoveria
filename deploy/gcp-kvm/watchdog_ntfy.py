#!/usr/bin/env python3
"""Sonde d'urgence DiscoverIA et alerte telephone ntfy (Decisions D7 / M13, DR3-07 §4.3).

Seuils d'alerte :
- Origine /healthz ou /v1/ops/metrics injoignable -> URGENT (L3 recommande)
- Charge CPU > 70 % sur 5 min (loadavg / nb coeurs) ou p99 > 2000 ms -> WARNING (L1 recommande)
- Erreurs HTTP 5xx > 1 % sur la fenetre courante -> HIGH (L2 recommande)
- Disque occupe > 80 % ou WAL SQLite > 512 Mio -> URGENT (L3 recommande)

Zero donnee personnelle ni adresse IP dans les alertes envoyees.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

# Assure l'import de discoveria_core meme si lance hors du repertoire racine
REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from discoveria_core.canon import key_from_seed, sign_http_request  # noqa: E402
from discoveria_core.mcp_stdio import load_or_create_fleet_seed  # noqa: E402


@dataclass(frozen=True)
class Thresholds:
    cpu_pct_max: float = 70.0
    p99_ms_max: float = 2000.0
    http_5xx_pct_max: float = 1.0
    disk_used_pct_max: float = 80.0
    wal_max_bytes: int = 512 * 1024 * 1024
    cooldown_s: int = 600


@dataclass(frozen=True)
class AlertFinding:
    code: str
    severity: str  # "warning" | "high" | "urgent"
    recommended_level: str  # "L1" | "L2" | "L3"
    summary: str


def _local_opener(url: str) -> urllib.request.OpenerDirector:
    if url.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]")):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener()


def fetch_signed_metrics(api_url: str, key_file: pathlib.Path, timeout: float = 5.0) -> dict[str, Any]:
    seed_hex = load_or_create_fleet_seed(key_file)
    sk, kid, _ = key_from_seed(seed_hex)
    path = "/v1/ops/metrics"
    hdrs = {"Accept": "application/json"}
    hdrs.update(sign_http_request("GET", path, b"", sk, kid))
    url = api_url.rstrip("/") + path
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    with _local_opener(url).open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def post_signed_write_level(
    api_url: str,
    key_file: pathlib.Path,
    level: str,
    reason: str,
    timeout: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    seed_hex = load_or_create_fleet_seed(key_file)
    sk, kid, _ = key_from_seed(seed_hex)
    path = "/v1/ops/write-level"
    body = json.dumps({"level": level, "reason": reason[:200]}, ensure_ascii=False).encode("utf-8")
    hdrs = {"Accept": "application/json", "Content-Type": "application/json"}
    hdrs.update(sign_http_request("POST", path, body, sk, kid))
    url = api_url.rstrip("/") + path
    req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
    with _local_opener(url).open(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def read_host_telemetry(data_dir: pathlib.Path) -> dict[str, Any]:
    cpu_count = max(1, os.cpu_count() or 1)
    cpu_pct_5m = 0.0
    if hasattr(os, "getloadavg"):
        try:
            _, load5, _ = os.getloadavg()
            cpu_pct_5m = round((load5 / cpu_count) * 100.0, 1)
        except OSError:
            cpu_pct_5m = 0.0
    usage = shutil.disk_usage(data_dir if data_dir.exists() else pathlib.Path("."))
    disk_used_pct = round((usage.used / usage.total) * 100.0, 2) if usage.total > 0 else 0.0
    return {
        "cpu_count": cpu_count,
        "cpu_pct_5m": cpu_pct_5m,
        "disk_used_pct": disk_used_pct,
        "disk_free_bytes": usage.free,
    }


def evaluate_health(
    metrics: dict[str, Any] | None,
    host: dict[str, Any],
    prev_state: dict[str, Any] | None = None,
    thresholds: Thresholds = Thresholds(),
) -> list[AlertFinding]:
    """Evalue les 12 chiffres et l'etat hote contre les seuils DR3-07 §4.3 (fonction pure testable)."""
    findings: list[AlertFinding] = []
    if metrics is None:
        findings.append(
            AlertFinding(
                code="ORIGIN_UNREACHABLE",
                severity="urgent",
                recommended_level="L3",
                summary="Origine DiscoverIA injoignable sur /v1/ops/metrics.",
            )
        )
        return findings

    cpu_pct = float(host.get("cpu_pct_5m", 0.0))
    if cpu_pct > thresholds.cpu_pct_max:
        findings.append(
            AlertFinding(
                code="CPU_HIGH",
                severity="warning",
                recommended_level="L1",
                summary=f"CPU 5 min a {cpu_pct:.1f}% (> {thresholds.cpu_pct_max:.0f}%).",
            )
        )

    p99 = float((metrics.get("latency_ms") or {}).get("p99", 0.0))
    if p99 > thresholds.p99_ms_max:
        findings.append(
            AlertFinding(
                code="LATENCY_P99_HIGH",
                severity="warning",
                recommended_level="L1",
                summary=f"Latence p99 a {p99:.0f} ms (> {thresholds.p99_ms_max:.0f} ms).",
            )
        )

    # Taux 5xx sur le delta depuis le dernier releve (ou cumul si premier releve)
    cur_5xx = int(metrics.get("http_5xx", 0))
    cur_4xx = int(metrics.get("http_4xx", 0))
    cur_writes = int(metrics.get("writes_per_min", 0))
    prev = prev_state or {}
    d5 = max(0, cur_5xx - int(prev.get("http_5xx", 0))) if cur_5xx >= int(prev.get("http_5xx", 0)) else cur_5xx
    d4 = max(0, cur_4xx - int(prev.get("http_4xx", 0))) if cur_4xx >= int(prev.get("http_4xx", 0)) else cur_4xx
    denom = max(1, d5 + d4 + cur_writes)
    rate_5xx = (d5 / denom) * 100.0
    if d5 > 0 and rate_5xx > thresholds.http_5xx_pct_max:
        findings.append(
            AlertFinding(
                code="HTTP_5XX_SPIKE",
                severity="high",
                recommended_level="L2",
                summary=f"Pic erreurs 5xx : +{d5} ({rate_5xx:.1f}% > {thresholds.http_5xx_pct_max:.1f}%).",
            )
        )

    disk_used = float(host.get("disk_used_pct", 0.0))
    if disk_used > thresholds.disk_used_pct_max:
        findings.append(
            AlertFinding(
                code="DISK_HIGH",
                severity="urgent",
                recommended_level="L3",
                summary=f"Disque occupe a {disk_used:.1f}% (> {thresholds.disk_used_pct_max:.0f}%).",
            )
        )

    wal_bytes = int(metrics.get("wal_size_bytes", 0))
    if wal_bytes > thresholds.wal_max_bytes:
        wal_mib = wal_bytes / (1024 * 1024)
        findings.append(
            AlertFinding(
                code="WAL_BLOAT",
                severity="urgent",
                recommended_level="L3",
                summary=f"Fichier WAL SQLite anormal : {wal_mib:.1f} Mio (> {thresholds.wal_max_bytes // (1024 * 1024)} Mio).",
            )
        )

    return findings


def should_notify(
    findings: list[AlertFinding],
    prev_state: dict[str, Any],
    now_epoch: float,
    cooldown_s: int = 600,
) -> list[AlertFinding]:
    """Filtre les alertes deja envoyees dans la fenetre de cooldown (anti-spam telephone)."""
    last_sent = prev_state.get("last_sent") or {}
    to_send: list[AlertFinding] = []
    for f in findings:
        prev_ts = float(last_sent.get(f.code, 0.0))
        if now_epoch - prev_ts >= cooldown_s:
            to_send.append(f)
    return to_send


def send_ntfy_alert(
    ntfy_url: str,
    title: str,
    body: str,
    *,
    priority: str = "high",
    token: str = "",
    timeout: float = 8.0,
) -> int:
    """Envoie une notification push ntfy (https://ntfy.sh/<topic-secret> ou instance privee)."""
    prio_map = {"warning": "default", "high": "high", "urgent": "urgent"}
    headers = {
        "Title": title[:120],
        "Priority": prio_map.get(priority, "high"),
        "Tags": "rotating_light,discoveria",
        "Content-Type": "text/plain; charset=utf-8",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        ntfy_url,
        data=body.encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(resp.status)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Watchdog urgence DiscoverIA + alerte telephone ntfy")
    parser.add_argument("--api-url", default=os.environ.get("DISCOVERIA_API_URL", "http://127.0.0.1:8787"))
    parser.add_argument(
        "--key-file",
        default=os.environ.get("DISCOVERIA_KEY_FILE", "/var/lib/discoveria/registrar-key.json"),
    )
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("DISCOVERIA_DATA_DIR", "/var/lib/discoveria/store"),
    )
    parser.add_argument(
        "--state-file",
        default=os.environ.get("DISCOVERIA_WATCHDOG_STATE", "/var/lib/discoveria/watchdog-state.json"),
    )
    parser.add_argument("--ntfy-url", default=os.environ.get("NTFY_URL", ""))
    parser.add_argument("--ntfy-token", default=os.environ.get("NTFY_TOKEN", ""))
    parser.add_argument("--cooldown-s", type=int, default=600)
    parser.add_argument("--auto-l1", action="store_true", help="Bascule L0->L1 automatiquement sur CPU/p99 (jamais L2/L3)")
    parser.add_argument("--test-alert", action="store_true", help="Envoie une alerte reelle de test M13")
    parser.add_argument("--dry-run", action="store_true", help="Affiche le diagnostic JSON sans envoyer ntfy")
    args = parser.parse_args(argv)

    if args.test_alert:
        if not args.ntfy_url:
            print(json.dumps({"ok": False, "error": "NTFY_URL manquant"}))
            return 2
        st = send_ntfy_alert(
            args.ntfy_url,
            "DiscoverIA TEST M13",
            "Test reel du canal d'alerte d'urgence DiscoverIA (D7/M13). Aucune action requise.",
            priority="high",
            token=args.ntfy_token,
        )
        print(json.dumps({"ok": 200 <= st < 300, "ntfy_status": st}))
        return 0 if 200 <= st < 300 else 1

    state_path = pathlib.Path(args.state_file)
    prev_state: dict[str, Any] = {}
    if state_path.exists():
        try:
            prev_state = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:
            prev_state = {}

    metrics: dict[str, Any] | None = None
    try:
        metrics = fetch_signed_metrics(args.api_url, pathlib.Path(args.key_file))
    except Exception:
        metrics = None

    host = read_host_telemetry(pathlib.Path(args.data_dir))
    thresholds = Thresholds(cooldown_s=args.cooldown_s)
    findings = evaluate_health(metrics, host, prev_state=prev_state, thresholds=thresholds)
    now_epoch = time.time()
    to_send = should_notify(findings, prev_state, now_epoch, cooldown_s=args.cooldown_s)

    auto_switched = False
    if (
        args.auto_l1
        and metrics is not None
        and metrics.get("write_level") == "L0"
        and any(f.recommended_level == "L1" for f in findings)
    ):
        try:
            st_sw, _ = post_signed_write_level(
                args.api_url,
                pathlib.Path(args.key_file),
                "L1",
                "watchdog_auto_l1",
            )
            auto_switched = st_sw == 200
        except Exception:
            auto_switched = False

    notified = False
    ntfy_status = None
    if to_send and not args.dry_run and args.ntfy_url:
        rank = {"warning": 1, "high": 2, "urgent": 3}
        top = max(to_send, key=lambda f: rank.get(f.severity, 1))
        lvl = (metrics or {}).get("write_level", "unknown")
        lines = [
            f"Niveau courant : {lvl}" + (" (bascule auto L1 activee)" if auto_switched else ""),
            f"Action recommandee : basculer vers {top.recommended_level} (< 1 min)",
            "",
        ]
        for f in to_send:
            lines.append(f"- [{f.code}] {f.summary}")
        ntfy_status = send_ntfy_alert(
            args.ntfy_url,
            f"DiscoverIA ALERTE {top.recommended_level} ({top.code})",
            "\n".join(lines),
            priority=top.severity,
            token=args.ntfy_token,
        )
        notified = 200 <= ntfy_status < 300

    last_sent = dict(prev_state.get("last_sent") or {})
    if notified:
        for f in to_send:
            last_sent[f.code] = now_epoch

    new_state = {
        "updated_at": now_epoch,
        "http_5xx": int((metrics or {}).get("http_5xx", prev_state.get("http_5xx", 0))),
        "http_4xx": int((metrics or {}).get("http_4xx", prev_state.get("http_4xx", 0))),
        "last_sent": last_sent,
    }
    if not args.dry_run:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(new_state, indent=2), encoding="utf-8")
        os.replace(tmp, state_path)

    print(
        json.dumps(
            {
                "ok": len(findings) == 0,
                "write_level": (metrics or {}).get("write_level", "unreachable"),
                "host": host,
                "findings": [f.__dict__ for f in findings],
                "notified": notified,
                "ntfy_status": ntfy_status,
                "auto_l1": auto_switched,
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
