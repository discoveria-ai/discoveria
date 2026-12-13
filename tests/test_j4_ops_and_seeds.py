"""Tests J1/J4 : bascule /v1/ops/write-level, watchdog ntfy (D7/M13) et 42 impasses d'amorcage."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import tempfile
import threading
import urllib.error
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from discoveria_core.admission import AdmissionPolicy, WriteLevel
from discoveria_core.canon import generate_keypair, sign_http_request
from discoveria_core.cli import main as cli_main
from discoveria_core.http_server import create_http_server
from discoveria_core.store import DiscoverIAStore


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    import sys
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _http_call(url: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_ops_write_level_endpoint_and_cli_roundtrip(tmp_path: pathlib.Path | None = None):
    if tmp_path is None:
        with tempfile.TemporaryDirectory(prefix="dia-ops-") as td:
            return test_ops_write_level_endpoint_and_cli_roundtrip(pathlib.Path(td))
    f_sk, f_kid, f_seed = generate_keypair()
    i_sk, i_kid, _ = generate_keypair()
    key_file = tmp_path / "founder-key.json"
    key_file.write_text(json.dumps({"key_id": f_kid, "seed_hex": f_seed}), encoding="utf-8")

    store = DiscoverIAStore(tmp_path / "store", registrar_sk=f_sk, registrar_key_id=f_kid)
    adm = AdmissionPolicy(invite_only=True, write_level=WriteLevel.L1, store=store)
    adm.add_invited_key(f_kid, role="founder", pseudonym="founder-1")
    adm.add_invited_key(i_kid, role="invited", pseudonym="tester-1")

    srv = create_http_server(store, host="127.0.0.1", port=0, admission=adm)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        # 1. Requete non signee -> 403 R-AUTH-REQUIRED
        body = json.dumps({"level": "L2", "reason": "test"}).encode("utf-8")
        st, resp = _http_call(
            base + "/v1/ops/write-level",
            "POST",
            body,
            {"Content-Type": "application/json"},
        )
        assert st == 403
        assert resp["code"] == "R-AUTH-REQUIRED"

        # 2. Cle invitee non fondatrice -> 403 R-FOUNDER-REQUIRED
        hdrs_inv = {"Content-Type": "application/json"}
        hdrs_inv.update(sign_http_request("POST", "/v1/ops/write-level", body, i_sk, i_kid))
        st, resp = _http_call(base + "/v1/ops/write-level", "POST", body, hdrs_inv)
        assert st == 403
        assert resp["code"] == "R-FOUNDER-REQUIRED"

        # 3. Niveau invalide -> 422
        bad_body = json.dumps({"level": "L9", "reason": "bad"}).encode("utf-8")
        hdrs_bad = {"Content-Type": "application/json"}
        hdrs_bad.update(sign_http_request("POST", "/v1/ops/write-level", bad_body, f_sk, f_kid))
        st, resp = _http_call(base + "/v1/ops/write-level", "POST", bad_body, hdrs_bad)
        assert st == 422
        assert resp["code"] == "invalid_write_level"

        # 4. Bascule L1 -> L3 via CLI ops-level (cle fondatrice)
        rc = cli_main([
            "ops-level",
            "--api-url", base,
            "--key-file", str(key_file),
            "--level", "L3",
            "--reason", "drill_m03",
        ])
        assert rc == 0
        st_h, health = _http_call(base + "/healthz")
        assert st_h == 200
        assert health["write_level"] == "L3"

        # 5. Meme en L3, ops-metrics et ops-level fondateur restent accessibles (L3 -> L0)
        rc_m = cli_main(["ops-metrics", "--api-url", base, "--key-file", str(key_file)])
        assert rc_m == 0
        rc_back = cli_main([
            "ops-level",
            "--api-url", base,
            "--key-file", str(key_file),
            "--level", "L0",
            "--reason", "back_to_normal",
        ])
        assert rc_back == 0
        st_h2, health2 = _http_call(base + "/healthz")
        assert st_h2 == 200
        assert health2["write_level"] == "L0"

        # 6. Trace d'audit persistee dans SQLite ops_audit_log (ORDER BY seq DESC)
        rows = store.get_ops_audit_log()
        assert len(rows) >= 2
        assert rows[0]["new_state"] == "L0"
        assert rows[1]["new_state"] == "L3"
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()


def test_watchdog_ntfy_thresholds_cooldown_and_auto_l1(tmp_path: pathlib.Path | None = None):
    if tmp_path is None:
        with tempfile.TemporaryDirectory(prefix="dia-wd-") as td:
            return test_watchdog_ntfy_thresholds_cooldown_and_auto_l1(pathlib.Path(td))
    wd = _load_module("watchdog_ntfy", REPO_ROOT / "deploy" / "gcp-kvm" / "watchdog_ntfy.py")

    healthy_metrics = {
        "writes_per_min": 10,
        "http_4xx": 2,
        "http_5xx": 0,
        "latency_ms": {"p50": 12.0, "p99": 45.0},
        "wal_size_bytes": 1024 * 1024,
        "write_level": "L1",
    }
    healthy_host = {"cpu_pct_5m": 25.0, "disk_used_pct": 40.0}
    assert wd.evaluate_health(healthy_metrics, healthy_host) == []

    # Origine injoignable -> urgent L3
    f_unreach = wd.evaluate_health(None, healthy_host)
    assert len(f_unreach) == 1
    assert f_unreach[0].code == "ORIGIN_UNREACHABLE"
    assert f_unreach[0].recommended_level == "L3"

    # Pic combine : CPU > 70 %, p99 > 2000 ms, 5xx > 1 %, disque > 80 %, WAL > 512 Mio
    bad_metrics = {
        "writes_per_min": 50,
        "http_4xx": 10,
        "http_5xx": 5,
        "latency_ms": {"p50": 100.0, "p99": 2500.0},
        "wal_size_bytes": 600 * 1024 * 1024,
        "write_level": "L0",
    }
    bad_host = {"cpu_pct_5m": 82.0, "disk_used_pct": 85.0}
    findings = wd.evaluate_health(bad_metrics, bad_host, prev_state={"http_5xx": 0, "http_4xx": 0})
    codes = {f.code for f in findings}
    assert codes == {"CPU_HIGH", "LATENCY_P99_HIGH", "HTTP_5XX_SPIKE", "DISK_HIGH", "WAL_BLOAT"}

    # Deduplication cooldown anti-spam telephone
    prev = {"last_sent": {"CPU_HIGH": 1000.0}}
    due_soon = wd.should_notify(findings, prev, now_epoch=1200.0, cooldown_s=600)
    assert "CPU_HIGH" not in {f.code for f in due_soon}
    due_later = wd.should_notify(findings, prev, now_epoch=1700.0, cooldown_s=600)
    assert "CPU_HIGH" in {f.code for f in due_later}

    # Test bascule auto L0 -> L1 sur serveur live (et jamais L2/L3 auto)
    f_sk, f_kid, f_seed = generate_keypair()
    key_file = tmp_path / "f.json"
    key_file.write_text(json.dumps({"key_id": f_kid, "seed_hex": f_seed}), encoding="utf-8")
    store = DiscoverIAStore(tmp_path / "wd_store", registrar_sk=f_sk, registrar_key_id=f_kid)
    adm = AdmissionPolicy(invite_only=True, write_level=WriteLevel.L0, store=store)
    adm.add_invited_key(f_kid, role="founder", pseudonym="founder-wd")
    srv = create_http_server(store, host="127.0.0.1", port=0, admission=adm)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        m_live = wd.fetch_signed_metrics(base, key_file)
        assert m_live["write_level"] == "L0"
        st_sw, resp_sw = wd.post_signed_write_level(base, key_file, "L1", "watchdog_auto_l1")
        assert st_sw == 200
        assert resp_sw["new_state"] == "L1"
        assert adm.get_write_level() == WriteLevel.L1
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()


def test_pilot_42_signed_seeds_end_to_end(tmp_path: pathlib.Path | None = None):
    if tmp_path is None:
        with tempfile.TemporaryDirectory(prefix="dia-seeds-") as td:
            return test_pilot_42_signed_seeds_end_to_end(pathlib.Path(td))
    ps = _load_module("pilot_seeds", REPO_ROOT / "scripts" / "pilot_seeds.py")
    catalog = json.loads(
        (REPO_ROOT / "manifests" / "pilot-seeds-catalog-2026-12-20.json").read_text(encoding="utf-8")
    )
    assert catalog["seed_count"] == 42
    assert catalog["f2_certified"] is False
    assert "Kepler Circle" in catalog["origin_label"]

    sk, kid, _ = generate_keypair()
    receipt = ps.verify_and_load_store(catalog, tmp_path / "seed_store", sk, kid)
    assert receipt["ok"] is True
    assert receipt["propositions_ingested"] == 4
    assert receipt["impasses_ingested"] == 42
    assert receipt["impasses_by_class"] == {
        "numeric_bound_negative": 10,
        "formal_obstruction": 19,
        "bounded_exhaustion": 13,
    }
    assert receipt["xor8_hits"] == 42
    assert receipt["check_exact_hard_matches"] == 42
    assert receipt["f2_locked_propositions"] == 4
    assert receipt["f2_certified"] is False


if __name__ == "__main__":
    test_ops_write_level_endpoint_and_cli_roundtrip()
    test_watchdog_ntfy_thresholds_cooldown_and_auto_l1()
    test_pilot_42_signed_seeds_end_to_end()
    print("J4 ops/watchdog/42-seeds suite: 3/3 PASS")
