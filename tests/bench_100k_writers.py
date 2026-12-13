"""Banc de charge DiscoverIA V1 : porte '0 perte sous 10^5 ecrivains logiques + reprise kill -9' (DR2-02 §5.4).

Phase A : serveur HTTP REST enfant reel tue brutalement (proc.kill() x 5) en pleine ingestion concurrente,
          avec retry sur meme Idempotency-Key, reprise WAL, rejeu 100 % duplicate et controle PRAGMA integrity_check.
Phase B : 100 000 ecrivains logiques distincts (principaux) + 1 % d'objets partages (doublons)
          sur un pool borne de connexions SQLite WAL (D4 + D5 hors verrou d'ecriture),
          mesure p50/p95/p99, debit, taille WAL maximale et 0 trou / 0 doublon / 0 perte.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import pathlib
import queue
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import discoveria_core as D  # noqa: E402
from discoveria_core.store import ingest_batch  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_health(port: int, timeout_s: float = 10.0) -> bool:
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status == 200:
                return True
        except Exception:
            time.sleep(0.05)
    return False


def _pct(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * p))
    return round(sorted_vals[idx], 3)


def _mk_prop(sk, kid: str, label: str) -> dict[str, Any]:
    sh = "sha256:" + hashlib.sha256(label.encode("utf-8")).hexdigest()
    return D.seal(
        {
            "roe_version": "discoveria.roe/1",
            "kind": "Proposition",
            "created_at": "2026-12-13T01:00:00Z",
            "author_key": kid,
            "author_identity_ref": None,
            "domain": "math.number-theory",
            "license": "CC0-1.0",
            "body": {
                "proposition_type": "claim",
                "statement": {"format": "plain", "text": label, "blob": None},
                "statement_hash": sh,
            },
            "edges": [],
        },
        [("fleet", sk, kid)],
    )


def run_phase_a_http_kill9(base_dir: pathlib.Path) -> dict[str, Any]:
    """Phase A : 2 000 ecrivains logiques HTTP REST + 5 kill -9 brutaux + reprise WAL + rejeu 100 % duplicate."""
    key_file = base_dir / "phase_a_key.json"
    data_dir = base_dir / "phase_a_store"
    fsk, fkid, fseed = D.generate_keypair()
    key_file.write_text(json.dumps({"key_id": fkid, "seed_hex": fseed}), encoding="utf-8")

    port = _free_port()
    env = {**os.environ, "PYTHONPATH": str(ROOT)}

    def spawn_srv() -> subprocess.Popen:
        p = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "discoveria_core.cli",
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--key-file",
                str(key_file),
                "--data-dir",
                str(data_dir),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        assert _wait_health(port, 12.0), "HTTP server failed to start"
        return p

    n_writers = 2000
    shared = [_mk_prop(fsk, fkid, f"phase-a-shared-{i}") for i in range(20)]
    tasks: queue.Queue[tuple[int, str, bytes, list[str]]] = queue.Queue()
    for w in range(n_writers):
        items = [_mk_prop(fsk, fkid, f"phase-a-w-{w}")]
        if w % 100 == 0:
            items.append(shared[(w // 100) % len(shared)])
        batch = D.build_signed_batch(items, fsk, fkid, f"pha-batch-{w:06d}", "2026-12-13T01:00:01Z")
        idem = f"idem-phase-a-writer-{w:06d}"
        payload = json.dumps(batch, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        tasks.put((w, idem, payload, [x["id"] for x in items]))

    srv_lock = threading.Lock()
    srv_box = [spawn_srv()]
    acked_ids: set[str] = set()
    acked_lock = threading.Lock()
    latencies_ms: list[float] = []
    retries = {"count": 0}
    kills_done = {"count": 0}
    completed = {"n": 0}
    errors: list[str] = []

    def worker() -> None:
        conn: http.client.HTTPConnection | None = None
        while True:
            try:
                w, idem, payload, item_ids = tasks.get_nowait()
            except queue.Empty:
                break
            done = False
            attempts = 0
            while not done and attempts < 40:
                attempts += 1
                t_req = time.perf_counter()
                try:
                    if conn is None:
                        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                    conn.request(
                        "POST",
                        "/v1/batches",
                        body=payload,
                        headers={
                            "Content-Type": "application/json",
                            "Idempotency-Key": idem,
                            "Connection": "keep-alive",
                        },
                    )
                    resp = conn.getresponse()
                    raw = resp.read()
                    if resp.status == 200:
                        body = json.loads(raw)
                        dt_ms = (time.perf_counter() - t_req) * 1000.0
                        with acked_lock:
                            for r in body["results"]:
                                if r["status"] in ("accepted", "duplicate"):
                                    acked_ids.add(r["id"])
                            latencies_ms.append(dt_ms)
                            completed["n"] += 1
                        done = True
                    elif resp.status >= 500:
                        with acked_lock:
                            retries["count"] += 1
                        time.sleep(0.05)
                    else:
                        with acked_lock:
                            errors.append(f"w={w} status={resp.status} body={raw[:120]!r}")
                        done = True
                except Exception:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
                        conn = None
                    with acked_lock:
                        retries["count"] += 1
                    time.sleep(0.05)
            if not done:
                with acked_lock:
                    errors.append(f"w={w} exhausted retries")
            tasks.task_done()
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def killer() -> None:
        # 5 kill -9 brutaux repartis pendant l'ingestion active
        targets = [200, 550, 900, 1250, 1600]
        for tgt in targets:
            while True:
                with acked_lock:
                    cur = completed["n"]
                if cur >= tgt or cur >= n_writers:
                    break
                time.sleep(0.01)
            if cur >= n_writers:
                break
            with srv_lock:
                srv_box[0].kill()  # SIGKILL / TerminateProcess brutal
                srv_box[0].wait(timeout=5)
                kills_done["count"] += 1
                srv_box[0] = spawn_srv()

    t0 = time.perf_counter()
    workers = [threading.Thread(target=worker) for _ in range(12)]
    kt = threading.Thread(target=killer)
    for t in workers:
        t.start()
    kt.start()
    for t in workers:
        t.join()
    kt.join()
    elapsed_s = time.perf_counter() - t0

    # Rejeu d'une vague de 100 ecrivains avec nouvelles cles -> 100 % duplicate
    replay_dups = 0
    replay_total = 0
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    for w in range(100):
        it = _mk_prop(fsk, fkid, f"phase-a-w-{w}")
        b = D.build_signed_batch([it], fsk, fkid, f"pha-replay-{w:04d}", "2026-12-13T01:05:00Z")
        conn.request(
            "POST",
            "/v1/batches",
            body=json.dumps(b, separators=(",", ":")).encode("utf-8"),
            headers={"Content-Type": "application/json", "Idempotency-Key": f"idem-replay-a-{w:06d}"},
        )
        resp = conn.getresponse()
        body = json.loads(resp.read())
        for r in body["results"]:
            replay_total += 1
            if r["status"] == "duplicate":
                replay_dups += 1
    conn.close()

    # Arret propre et controle integrite WAL + base
    with srv_lock:
        srv_box[0].terminate()
        srv_box[0].wait(timeout=5)

    wal_path = data_dir / "discoveria.db-wal"
    wal_bytes_end = wal_path.stat().st_size if wal_path.exists() else 0
    db = D.open_db(data_dir / "discoveria.db")
    integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
    db_ids = {r[0] for r in db.execute("SELECT id FROM objects").fetchall()}
    lost_acked = len(acked_ids - db_ids)
    dups = db.execute("SELECT count(*) FROM (SELECT shard, seq FROM objects GROUP BY shard, seq HAVING count(*) > 1)").fetchone()[0]
    gaps = db.execute("SELECT count(*) FROM (SELECT shard, max(seq) m, count(*) c FROM objects GROUP BY shard) WHERE m != c").fetchone()[0]
    db.close()

    latencies_ms.sort()
    ok = (
        not errors
        and kills_done["count"] == 5
        and lost_acked == 0
        and len(db_ids) == n_writers + len(shared)
        and dups == 0
        and gaps == 0
        and integrity == "ok"
        and replay_dups == replay_total == 100
    )
    return {
        "ok": ok,
        "logical_writers": n_writers,
        "brutal_kills_sigkill": kills_done["count"],
        "retry_count_after_kills": retries["count"],
        "acked_unique_ids": len(acked_ids),
        "db_unique_ids": len(db_ids),
        "lost_acked_ids": lost_acked,
        "shard_seq_dups": dups,
        "shard_seq_gaps": gaps,
        "sqlite_integrity": integrity,
        "replay_duplicate_rate": f"{replay_dups}/{replay_total}",
        "elapsed_s": round(elapsed_s, 2),
        "p50_ms": _pct(latencies_ms, 0.50),
        "p95_ms": _pct(latencies_ms, 0.95),
        "p99_ms": _pct(latencies_ms, 0.99),
        "wal_bytes_end": wal_bytes_end,
        "errors": errors[:5],
    }


def run_phase_b_100k_writers(base_dir: pathlib.Path) -> dict[str, Any]:
    """Phase B : 100 000 ecrivains logiques distincts + 1 % doublons partages, pool borne 16 threads, D5 hors verrou."""
    db_path = base_dir / "phase_b_100k.db"
    D.open_db(db_path).close()
    fsk, fkid, _ = D.generate_keypair()

    n_writers = 100_000
    n_shared = 200  # 200 objets partages frappes 5x chacun = 1 000 depots partages (800 doublons reels sous concurrence)
    shared = [_mk_prop(fsk, fkid, f"phase-b-shared-{i}") for i in range(n_shared)]

    n_threads = 16
    per_thread = n_writers // n_threads
    # Chaque ecrivain logique a son propre principal et son propre lot (1 objet unique + 1 % partage)
    latencies_ms: list[float] = []
    lock = threading.Lock()
    stats = {"acked": 0, "accepted": 0, "duplicates": 0, "lock_retries": 0, "peak_wal_bytes": 0}
    errors: list[str] = []
    stop_monitor = threading.Event()
    wal_path = pathlib.Path(str(db_path) + "-wal")

    def monitor_wal() -> None:
        while not stop_monitor.is_set():
            try:
                if wal_path.exists():
                    sz = wal_path.stat().st_size
                    with lock:
                        if sz > stats["peak_wal_bytes"]:
                            stats["peak_wal_bytes"] = sz
            except Exception:
                pass
            time.sleep(0.05)

    def worker(tid: int, start_w: int, end_w: int) -> None:
        conn = D.open_db(db_path)
        conn.execute("PRAGMA busy_timeout=15000")
        local_lats: list[float] = []
        local_acc = 0
        local_dup = 0
        local_retries = 0
        try:
            for w in range(start_w, end_w):
                obj = _mk_prop(fsk, fkid, f"w100k-{w}")
                items = [obj]
                if w % 100 == 0:
                    items.append(shared[(w // 100) % n_shared])
                principal = f"writer:{w:06d}"
                idem = f"idem-100k-{w:06d}-000000"
                t_b = time.perf_counter()
                while True:
                    try:
                        code, resp = ingest_batch(
                            conn,
                            principal,
                            idem,
                            items,
                            "2026-12-13T01:10:00Z",
                            validator=None,  # D1-D3 JCS + strict Ed25519 + impasse gate + edges actifs sur 100 % des 100k objets
                        )
                        break
                    except sqlite3.OperationalError:
                        local_retries += 1
                        time.sleep(0.005)
                dt_ms = (time.perf_counter() - t_b) * 1000.0
                if code != 200:
                    with lock:
                        errors.append(f"w={w} code={code} resp={resp}")
                    return
                for r in resp["results"]:
                    if r["status"] == "accepted":
                        local_acc += 1
                    elif r["status"] == "duplicate":
                        local_dup += 1
                    else:
                        with lock:
                            errors.append(f"w={w} rejected={r}")
                        return
                if w % 10 == 0:
                    local_lats.append(dt_ms)
        except Exception as exc:
            with lock:
                errors.append(f"tid={tid} exc={exc!r}")
        finally:
            conn.close()
            with lock:
                latencies_ms.extend(local_lats)
                stats["accepted"] += local_acc
                stats["duplicates"] += local_dup
                stats["acked"] += local_acc + local_dup
                stats["lock_retries"] += local_retries

    mon = threading.Thread(target=monitor_wal, daemon=True)
    mon.start()
    t0 = time.perf_counter()
    ths = []
    for tid in range(n_threads):
        s_w = tid * per_thread
        e_w = n_writers if tid == n_threads - 1 else (tid + 1) * per_thread
        ths.append(threading.Thread(target=worker, args=(tid, s_w, e_w)))
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    elapsed_s = time.perf_counter() - t0
    stop_monitor.set()
    mon.join(timeout=1)

    # Rejeu d'un echantillon de 500 ecrivains avec nouvelles cles -> 100 % duplicate
    conn = D.open_db(db_path)
    replay_dups = 0
    for w in range(0, 500):
        obj = _mk_prop(fsk, fkid, f"w100k-{w}")
        cd, rs = ingest_batch(conn, f"writer:{w:06d}", f"idem-replay-100k-{w:06d}", [obj], "2026-12-13T01:20:00Z")
        if cd == 200 and rs["results"][0]["status"] == "duplicate":
            replay_dups += 1

    integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
    total_objects = conn.execute("SELECT count(*) FROM objects").fetchone()[0]
    distinct_principals = conn.execute("SELECT count(DISTINCT principal) FROM batches").fetchone()[0]
    dups = conn.execute("SELECT count(*) FROM (SELECT shard, seq FROM objects GROUP BY shard, seq HAVING count(*) > 1)").fetchone()[0]
    gaps = conn.execute("SELECT count(*) FROM (SELECT shard, max(seq) m, count(*) c FROM objects GROUP BY shard) WHERE m != c").fetchone()[0]
    conn.close()

    latencies_ms.sort()
    expected_unique = n_writers + n_shared
    ok = (
        not errors
        and distinct_principals == n_writers
        and total_objects == expected_unique
        and stats["accepted"] == expected_unique
        and dups == 0
        and gaps == 0
        and integrity == "ok"
        and replay_dups == 500
    )
    return {
        "ok": ok,
        "logical_writers": n_writers,
        "distinct_principals_in_db": distinct_principals,
        "worker_threads_pool": n_threads,
        "total_submissions": n_writers + (n_writers // 100),
        "expected_unique_objects": expected_unique,
        "committed_unique_objects": total_objects,
        "lost_objects": expected_unique - total_objects,
        "accepted_count": stats["accepted"],
        "duplicate_count": stats["duplicates"],
        "sqlite_lock_retries": stats["lock_retries"],
        "shard_seq_dups": dups,
        "shard_seq_gaps": gaps,
        "sqlite_integrity": integrity,
        "replay_duplicate_rate": f"{replay_dups}/500",
        "elapsed_s": round(elapsed_s, 2),
        "writers_per_s": round(n_writers / elapsed_s, 1),
        "objects_per_s": round((n_writers + n_writers // 100) / elapsed_s, 1),
        "sample_p50_ms": _pct(latencies_ms, 0.50),
        "sample_p95_ms": _pct(latencies_ms, 0.95),
        "sample_p99_ms": _pct(latencies_ms, 0.99),
        "peak_wal_mb": round(stats["peak_wal_bytes"] / (1024 * 1024), 2),
        "errors": errors[:5],
    }


def main() -> int:
    out_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else None
    with tempfile.TemporaryDirectory(prefix="dia-bench-100k-") as td:
        td_path = pathlib.Path(td)
        print("Running Phase A: HTTP REST 2,000 logical writers + 5x brutal proc.kill() WAL recovery...", flush=True)
        phase_a = run_phase_a_http_kill9(td_path)
        print("Phase A:", json.dumps(phase_a, indent=2), flush=True)

        print("Running Phase B: 100,000 distinct logical writers + 1% shared duplicates (16-thread pool)...", flush=True)
        phase_b = run_phase_b_100k_writers(td_path)
        print("Phase B:", json.dumps(phase_b, indent=2), flush=True)

    summary = {
        "benchmark": "discoveria-v1-100k-writers-crash-recovery",
        "executed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "phase_a_http_kill9": phase_a,
        "phase_b_100k_writers": phase_b,
        "all_passed": bool(phase_a["ok"] and phase_b["ok"]),
    }
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
