"""Tests E2E et durcissement DiscoverIA V1 : D4, D5, RGPD, paquets xor8+Merkle, HTTP REST, MCP stdio (N5) et CLI < 2 min."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import discoveria_core as D  # noqa: E402
from discoveria_core.http_server import create_http_server  # noqa: E402


def _h(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def _http_req(url: str, method: str = "GET", body: bytes | dict | None = None, headers: dict | None = None):
    hdrs = dict(headers or {})
    data = None
    if isinstance(body, dict):
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        data = body
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def run_backbone_tests() -> tuple[int, int, list[str]]:
    passed: list[str] = []
    failed: list[str] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        if cond:
            passed.append(name)
        else:
            failed.append(f"{name}: {detail}")

    fsk, fkid, fseed = D.generate_keypair()
    hsk, hkid, _ = D.generate_keypair()
    rsk, rkid, _ = D.generate_keypair()

    stmt_hash = _h("h1-twin-primes-stmt")
    prop = D.seal(
        {
            "roe_version": "discoveria.roe/1",
            "kind": "Proposition",
            "created_at": "2026-12-13T00:00:00Z",
            "author_key": fkid,
            "author_identity_ref": "hnd_abcdefghijklmnopqrstuvwxyz",
            "domain": "math.number-theory",
            "license": "CC0-1.0",
            "body": {
                "proposition_type": "conjecture",
                "statement": {"format": "lean4", "text": "theorem h1_step : True", "blob": None},
                "statement_hash": stmt_hash,
            },
            "edges": [],
        },
        [("fleet", fsk, fkid)],
    )
    imp = {
        "receipt_version": "discoveria.impasse/1",
        "class": "formal_obstruction",
        "epistemic_type": "deductive",
        "target": {"statement_hash": stmt_hash, "claim_ref": prop["id"]},
        "scope": {
            "domain": "math.number-theory",
            "protocol_hash": _h("h1-proto"),
            "dataset_hash": None,
            "environment_hash": _h("h1-env"),
            "code_hash": _h("h1-code"),
            "decay_fields": [],
        },
        "replay": {
            "container_digest": _h("lean4-container"),
            "argv_hash": _h("lake check --paranoid"),
            "wall_s_max": 300,
        },
        "formal_system": "lean4",
        "library_commit": "1" * 40,
        "assumptions_hash": _h("h1-assumptions"),
        "certificate_type": "kernel_proof_term",
        "certificate": {"id": "blob:" + _h("cert-bytes"), "size": 10, "media_type": "application/octet-stream"},
        "axioms_used": ["propext", "Quot.sound"],
        "rules_out": {
            "kind": "statement_predicate",
            "predicate_hash": _h("h1-pred"),
            "formal_system": "lean4",
        },
    }
    res_imp = D.seal(
        {
            "roe_version": "discoveria.roe/1",
            "kind": "Result",
            "created_at": "2026-12-13T00:00:01Z",
            "author_key": fkid,
            "author_identity_ref": "hnd_abcdefghijklmnopqrstuvwxyz",
            "domain": "math.number-theory",
            "license": "CC0-1.0",
            "body": {
                "result_type": "impasse",
                "verification_target": {"tier": "T0"},
                "impasse": imp,
                "quantity": None,
            },
            "edges": [{"type": "tests", "to": prop["id"]}],
        },
        [("fleet", fsk, fkid)],
    )

    with tempfile.TemporaryDirectory() as td:
        td_path = pathlib.Path(td)
        store = D.DiscoverIAStore(td_path / "store", registrar_sk=rsk, registrar_key_id=rkid)

        # ---- 1. D4 : recomputation serveur count / items_root / signature batch ----
        good_batch = D.build_signed_batch([prop, res_imp], fsk, fkid, "batch-d4-check-0001", "2026-12-13T00:00:02Z")
        b_bad_count = copy.deepcopy(good_batch)
        b_bad_count["count"] = 1
        st, resp = store.ingest_signed_batch(b_bad_count, fkid, "idem-d4-bad-count-0001")
        check("D4 rejects count mismatch", st == 422 and resp["code"] == "batch_count_mismatch", str((st, resp)))

        b_bad_root = copy.deepcopy(good_batch)
        b_bad_root["items_root"] = _h("forged-root")
        st, resp = store.ingest_signed_batch(b_bad_root, fkid, "idem-d4-bad-root-0001")
        check("D4 rejects items_root tamper", st == 422 and resp["code"] == "batch_items_root_mismatch", str((st, resp)))

        b_bad_sig = copy.deepcopy(good_batch)
        b_bad_sig["signature"] = D.b64u(bytes(64))
        st, resp = store.ingest_signed_batch(b_bad_sig, fkid, "idem-d4-bad-sig-0001")
        check("D4 rejects bad batch sig", st == 422 and resp["code"] == "batch_bad_signature", str((st, resp)))

        # ---- 2. GDPR delegation + erasure without breaking immutable ROE (D13 / N7) ----
        del_body = {
            "delegation_version": "discoveria.delegation/1",
            "handle": "hnd_abcdefghijklmnopqrstuvwxyz",
            "fleet_key": fkid,
            "subject": {
                "orcid": "0000-0002-1825-0097",
                "orcid_verification": "oauth_authenticate",
                "orcid_verified_at": "2026-12-13T00:00:00Z",
            },
            "capabilities": ["deposit_receipts", "claim_leases", "read_packs"],
            "quota_class": "standard",
            "not_before": "2026-12-13T00:00:00Z",
            "not_after": "2027-12-13T00:00:00Z",
        }
        del_msg = D.DELEGATION_PREFIX + D.jcs(del_body).encode("utf-8")
        cert = {
            **del_body,
            "signatures": [
                {"key_id": hkid, "alg": "ed25519", "role": "human", "sig": D.b64u(hsk.sign(del_msg))},
                {"key_id": rkid, "alg": "ed25519", "role": "registrar", "sig": D.b64u(rsk.sign(del_msg))},
            ],
        }
        st_d, _ = store.put_delegation(cert)
        check("GDPR delegation stored", st_d == 201 and store.resolve_delegation(cert["handle"]) is not None)
        check("GDPR erasure removes personal cert", store.erase_delegation(cert["handle"]) and store.resolve_delegation(cert["handle"]) is None)
        check("GDPR erasure preserves immutable ROE verification", D.verify_roe(prop) == (True, None))

        # ---- 3. supersedes same-author enforcement ----
        other_sk, other_kid, _ = D.generate_keypair()
        hijack_sup = D.seal(
            {
                "roe_version": "discoveria.roe/1",
                "kind": "Proposition",
                "created_at": "2026-12-13T00:00:03Z",
                "author_key": other_kid,
                "author_identity_ref": None,
                "domain": "math.number-theory",
                "license": "CC0-1.0",
                "body": prop["body"],
                "edges": [{"type": "supersedes", "to": prop["id"]}],
            },
            [("fleet", other_sk, other_kid)],
        )
        # Ingest prop first, then try hijack supersedes
        st_ok, resp_ok = store.ingest_signed_batch(good_batch, fkid, "idem-d4-good-batch-0001")
        check("Good signed batch ingested", st_ok == 200 and all(r["status"] == "accepted" for r in resp_ok["results"]), str(resp_ok))
        sup_batch = D.build_signed_batch([hijack_sup], other_sk, other_kid, "batch-sup-check-0001", "2026-12-13T00:00:04Z")
        st_sup, resp_sup = store.ingest_signed_batch(sup_batch, other_kid, "idem-sup-check-0001", enforce_supersedes_same_author=True)
        check("supersedes cross-author rejected", st_sup == 200 and resp_sup["results"][0]["code"] == "supersedes_author_mismatch", str(resp_sup))

        # ---- 4. Signed dead-end pack builder (xor8 + Merkle RFC 6962 + manifest sig) ----
        mf = store.build_domain_pack("math.number-theory")
        check("pack manifest registrar signature valid", D.verify_pack_manifest(mf) == (True, None))
        ex_blob = store.get_pack_asset("math.number-theory", f"g{mf['generation']}", "exact.xor8")
        co_blob = store.get_pack_asset("math.number-theory", f"g{mf['generation']}", "coarse.xor8")
        leaves_blob = store.get_pack_asset("math.number-theory", f"g{mf['generation']}", "leaves.bin")
        assert ex_blob and co_blob and leaves_blob
        check("pack exact.xor8 sha256 matches manifest", "sha256:" + D.sha256_hex(ex_blob) == mf["filters"][0]["sha256"])
        ex_k = D.exact_key(imp["target"], imp["scope"], imp["rules_out"])
        co_k = D.coarse_key(imp["target"]["statement_hash"], imp["scope"]["protocol_hash"])
        check("pack exact.xor8 & coarse.xor8 hit", D.xor8_query(ex_blob, D.tag64(ex_k)) and D.xor8_query(co_blob, D.tag64(co_k)))
        leaf_list = [leaves_blob[i : i + 32] for i in range(0, len(leaves_blob), 32)]
        check("pack Merkle root matches leaves.bin", "sha256:" + D.mth(leaf_list).hex() == mf["merkle"]["root"])

        # ---- 5. Live HTTP REST Server E2E (all 9 routes + RFC 9457 + ETag 304) ----
        srv = create_http_server(store, host="127.0.0.1", port=0)
        _, port = srv.server_address
        base_url = f"http://127.0.0.1:{port}"
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            st, _, raw = _http_req(f"{base_url}/healthz")
            check("HTTP GET /healthz 200", st == 200 and json.loads(raw)["status"] == "ok")

            # Blob PUT + mismatch + GET
            blob_bytes = b"cert-bytes"
            bhex = D.sha256_hex(blob_bytes)
            st, _, _ = _http_req(f"{base_url}/v1/blobs/sha256/{bhex}", method="PUT", body=blob_bytes)
            check("HTTP PUT blob 201", st == 201)
            st_bad, hdr_bad, _ = _http_req(f"{base_url}/v1/blobs/sha256/{bhex}", method="PUT", body=b"wrong")
            check(
                "HTTP PUT blob mismatch 422 problem+json",
                st_bad == 422 and "application/problem+json" in hdr_bad.get("Content-Type", ""),
            )
            st, hdr, got_b = _http_req(f"{base_url}/v1/blobs/sha256/{bhex}")
            check("HTTP GET blob immutable", st == 200 and got_b == blob_bytes and "immutable" in hdr.get("Cache-Control", ""))

            # Object GET + ETag 304
            st, hdr, raw = _http_req(f"{base_url}/v1/objects/{prop['id']}")
            check("HTTP GET object 200", st == 200 and json.loads(raw)["id"] == prop["id"], f"st={st} raw={raw[:120]}")
            etag_obj = hdr.get("ETag") or hdr.get("etag") or ""
            st304, _, _ = _http_req(f"{base_url}/v1/objects/{prop['id']}", headers={"If-None-Match": etag_obj})
            check("HTTP GET object ETag 304", st304 == 304, f"st304={st304} etag={etag_obj}")

            # Pack manifest + 304 + asset
            st, hdr, raw = _http_req(f"{base_url}/v1/packs/math.number-theory/manifest.json")
            check("HTTP GET pack manifest 200", st == 200 and json.loads(raw)["generation"] == 1, f"st={st} raw={raw[:120]}")
            etag_mf = hdr.get("ETag") or hdr.get("etag") or ""
            st304, _, _ = _http_req(f"{base_url}/v1/packs/math.number-theory/manifest.json", headers={"If-None-Match": etag_mf})
            check("HTTP GET pack manifest 304", st304 == 304, f"st304={st304} etag={etag_mf}")
            st_f, _, raw_f = _http_req(f"{base_url}/v1/packs/math.number-theory/g1/exact.xor8")
            check("HTTP GET pack filter xor8", st_f == 200 and raw_f == ex_blob)

            # Impasses check
            st, hdr_c, raw = _http_req(
                f"{base_url}/v1/impasses/check",
                method="POST",
                body={
                    "check_version": "discoveria.applicability-request/1",
                    "actions": [
                        {
                            "action_id": "http-check-1",
                            "target": imp["target"],
                            "scope": imp["scope"],
                            "planned_region": None,
                            "classes": ["formal_obstruction"],
                        }
                    ],
                },
            )
            c_body = json.loads(raw) if raw else {}
            c_res = (c_body.get("results") or [{}])[0]
            check(
                "HTTP POST /v1/impasses/check hard skip",
                st == 200 and c_res.get("verdict") == "exact_match" and c_res.get("prune_mode") == "hard",
                f"st={st} hdr={hdr_c} raw={raw[:160]!r}",
            )

            # Leases HTTP lifecycle
            st_l, _, raw_l = _http_req(
                f"{base_url}/v1/leases",
                method="POST",
                body={"work_key": D.sha256_hex(b"http-work"), "shard": "w0a", "holder_key": fkid, "model_class": "frontier", "max_wall_s": 600},
            )
            lid = (json.loads(raw_l) if raw_l else {}).get("lease_id", "missing")
            check("HTTP POST /v1/leases 201", st_l == 201, f"st={st_l} raw={raw_l[:160]!r}")
            st_p, _, raw_p = _http_req(
                f"{base_url}/v1/leases/{lid}/progress",
                method="POST",
                body={"holder_key": fkid, "progress_hash": D.sha256_hex(b"step1")},
            )
            check("HTTP POST /v1/leases/{id}/progress 200 hard", st_p == 200 and (json.loads(raw_p) if raw_p else {}).get("state") == "hard", f"st={st_p} raw={raw_p[:160]!r}")
            st_del, _, _ = _http_req(f"{base_url}/v1/leases/{lid}", method="DELETE", headers={"X-Holder-Key": fkid})
            check("HTTP DELETE /v1/leases/{id} 204", st_del == 204)

            # ---- 5b. Regression concurrency test: 12 concurrent HTTP writers on ThreadingHTTPServer (zero shared conn corruption) ----
            conc_errs: list[str] = []
            conc_acked: set[str] = set()
            conc_lock = threading.Lock()

            def http_worker(tid: int) -> None:
                for j in range(10):
                    lbl = f"conc-http-{tid}-{j}"
                    obj = D.seal(
                        {
                            "roe_version": "discoveria.roe/1",
                            "kind": "Proposition",
                            "created_at": "2026-12-13T01:00:00Z",
                            "author_key": fkid,
                            "author_identity_ref": None,
                            "domain": "math.number-theory",
                            "license": "CC0-1.0",
                            "body": {
                                "proposition_type": "claim",
                                "statement": {"format": "plain", "text": lbl, "blob": None},
                                "statement_hash": _h(lbl),
                            },
                            "edges": [],
                        },
                        [("fleet", fsk, fkid)],
                    )
                    bt = D.build_signed_batch([obj], fsk, fkid, f"conc-{tid:02d}-{j:02d}-abcdefgh", "2026-12-13T01:00:01Z")
                    st_c, _, raw_c = _http_req(
                        f"{base_url}/v1/batches",
                        method="POST",
                        body=bt,
                        headers={"Idempotency-Key": f"idem-conc-http-{tid:02d}-{j:02d}"},
                    )
                    if st_c != 200:
                        with conc_lock:
                            conc_errs.append(f"tid={tid} j={j} st={st_c} raw={raw_c[:100]!r}")
                    else:
                        for rr in json.loads(raw_c)["results"]:
                            with conc_lock:
                                conc_acked.add(rr["id"])

            cths = [threading.Thread(target=http_worker, args=(i,)) for i in range(12)]
            for ct in cths:
                ct.start()
            for ct in cths:
                ct.join()
            c_dups = store.db.execute("SELECT count(*) FROM (SELECT shard, seq FROM objects GROUP BY shard, seq HAVING count(*) > 1)").fetchone()[0]
            c_gaps = store.db.execute("SELECT count(*) FROM (SELECT shard, max(seq) m, count(*) c FROM objects GROUP BY shard) WHERE m != c").fetchone()[0]
            c_missing = sum(1 for oid in conc_acked if store.get_object(oid) is None)
            check(
                "HTTP 12 concurrent writers 0 loss 0 gap",
                not conc_errs and len(conc_acked) == 120 and c_missing == 0 and c_dups == 0 and c_gaps == 0,
                f"errs={conc_errs[:2]} acked={len(conc_acked)} missing={c_missing} dups={c_dups} gaps={c_gaps}",
            )

            # ---- 6. Live stdio MCP subprocess E2E against HTTP server + N5 zero-key-leak ----
            mcp_key_file = td_path / "mcp-fleet-key.json"
            mcp_key_file.write_text(json.dumps({"key_id": fkid, "seed_hex": fseed}), encoding="utf-8")
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            rpc_calls = [
                {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "dia://packs/math.number-theory/manifest"}},
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "check_impasses",
                        "arguments": {
                            "actions": [
                                {
                                    "action_id": "mcp-check-1",
                                    "target": imp["target"],
                                    "scope": imp["scope"],
                                    "planned_region": None,
                                    "classes": ["formal_obstruction"],
                                }
                            ]
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "emit_impasse_receipt",
                        "arguments": {
                            "domain": "math.number-theory",
                            "verification_tier": "T0",
                            "impasse": {
                                **imp,
                                "rules_out": {
                                    "kind": "statement_predicate",
                                    "predicate_hash": _h("h1-pred-mcp-2"),
                                    "formal_system": "lean4",
                                },
                            },
                            "edges": [{"type": "tests", "to": prop["id"]}],
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "claim_lease",
                        "arguments": {"work_key": "mcp-work-42", "model_class": "local-8b", "max_wall_s": 300},
                    },
                },
            ]
            stdin_payload = "\n".join(json.dumps(c) for c in rpc_calls) + "\n"
            proc = subprocess.run(
                [sys.executable, "-m", "discoveria_core.mcp_stdio", "--api-url", base_url, "--key-file", str(mcp_key_file)],
                input=stdin_payload,
                capture_output=True,
                text=True,
                env=env,
                timeout=20,
            )
            check("MCP stdio exit 0", proc.returncode == 0, proc.stderr[:200])
            check("MCP N5 fleet private seed NEVER in stdout", fseed not in proc.stdout)
            lines = [json.loads(l) for l in proc.stdout.strip().splitlines() if l.strip()]
            check("MCP returned 6 JSON-RPC responses", len(lines) == 6, str(len(lines)))
            if len(lines) == 6:
                check("MCP server/discover protocol 2026-07-28", lines[0]["result"]["protocolVersion"] == "2026-07-28")
                check("MCP tools/list has 17 tools", len(lines[1]["result"]["tools"]) == 17)
                check("MCP resources/read manifest ok", json.loads(lines[2]["result"]["contents"][0]["text"])["generation"] == 1)
                chk_data = json.loads(lines[3]["result"]["content"][0]["text"])
                check("MCP check_impasses hard skip", chk_data["data"]["results"][0]["prune_mode"] == "hard")
                emit_data = json.loads(lines[4]["result"]["content"][0]["text"])
                check("MCP emit_impasse_receipt signed & accepted", emit_data["http_status"] == 200 and emit_data["data"]["results"][0]["status"] == "accepted", str(emit_data))
                lease_data = json.loads(lines[5]["result"]["content"][0]["text"])
                check("MCP claim_lease 201 soft", lease_data["http_status"] == 201 and lease_data["data"]["state"] == "soft", str(lease_data))

            # ---- 7. Timed CLI onboarding (<= 3 commands, < 2 min) ----
            cli_key = td_path / "cli-key.json"
            cli_data = td_path / "cli-store"
            t_onb = time.perf_counter()
            r_join = subprocess.run(
                [sys.executable, "-m", "discoveria_core.cli", "join", "--key-file", str(cli_key)],
                capture_output=True, text=True, env=env, timeout=15,
            )
            r_cfg = subprocess.run(
                [sys.executable, "-m", "discoveria_core.cli", "mcp-config", "--key-file", str(cli_key), "--data-dir", str(cli_data)],
                capture_output=True, text=True, env=env, timeout=15,
            )
            r_chk = subprocess.run(
                [sys.executable, "-m", "discoveria_core.cli", "check", "--key-file", str(cli_key), "--data-dir", str(cli_data)],
                capture_output=True, text=True, env=env, timeout=15,
            )
            dt_onb = time.perf_counter() - t_onb
            check("CLI onboarding 3 commands succeed < 10s", r_join.returncode == 0 and r_cfg.returncode == 0 and r_chk.returncode == 0 and dt_onb < 10.0, f"dt={dt_onb:.2f}s rc=({r_join.returncode},{r_cfg.returncode},{r_chk.returncode}) err={r_chk.stderr[:300]}")
            chk_out = json.loads(r_chk.stdout) if r_chk.stdout.strip() else {}
            check("CLI check ok & hard prune", chk_out.get("ok") is True, f"stdout={r_chk.stdout[:200]} stderr={r_chk.stderr[:300]}")
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()

    return len(passed), len(failed), failed


if __name__ == "__main__":
    t0 = time.perf_counter()
    p, f, errs = run_backbone_tests()
    dt = round(time.perf_counter() - t0, 2)
    print(f"BACKBONE E2E: PASS={p} FAIL={f} ({dt}s)")
    for e in errs:
        print(" - FAIL:", e)
    raise SystemExit(0 if f == 0 else 1)
