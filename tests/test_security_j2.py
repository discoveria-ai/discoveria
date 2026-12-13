"""Suite J2 durcissement, schema et red-team DiscoverIA : G1, G2, verrou F2, auth Ed25519, admission L0..L3, limites HTTP, addition redefinie, non-regression audit verifier."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import pathlib
import select
import socket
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
from discoveria_core.http_server import MAX_BATCH_BYTES, create_http_server  # noqa: E402


def _h(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def _blob(s: str) -> dict:
    return {
        "id": "blob:sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest(),
        "size": len(s),
        "media_type": "application/json",
    }


def _http_req(
    url: str,
    method: str = "GET",
    body: bytes | dict | None = None,
    headers: dict[str, str] | None = None,
    sign_with: tuple | None = None,
):
    hdrs = dict(headers or {})
    data: bytes | None = None
    if isinstance(body, dict):
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        data = body
    if sign_with is not None:
        sk, kid = sign_with
        parsed_path = "/" + url.split("://", 1)[1].split("/", 1)[1].split("?", 1)[0]
        hdrs.update(D.sign_http_request(method, parsed_path, data or b"", sk, kid))
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def _raw_http(port: int, raw_request: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        s.sendall(raw_request)
        chunks: list[bytes] = []
        s.settimeout(5.0)
        while True:
            try:
                data = s.recv(4096)
            except (socket.timeout, ConnectionResetError, ConnectionAbortedError):
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def _scope(domain: str = "math.number-theory", proto: str = "proto-j2") -> dict:
    return {
        "domain": domain,
        "protocol_hash": _h(proto),
        "dataset_hash": None,
        "environment_hash": _h("env-j2"),
        "code_hash": _h("code-j2"),
        "decay_fields": [],
    }


def _make_prop(sk, kid: str, text: str, domain: str = "math.number-theory", extra_signers=()) -> dict:
    signers = [("fleet", sk, kid)] + list(extra_signers)
    return D.seal(
        {
            "roe_version": "discoveria.roe/1",
            "kind": "Proposition",
            "created_at": "2026-12-13T12:00:00Z",
            "author_key": kid,
            "author_identity_ref": None,
            "domain": domain,
            "license": "CC0-1.0",
            "body": {
                "proposition_type": "conjecture",
                "statement": {"format": "lean4", "text": text, "blob": None},
                "statement_hash": _h(text),
            },
            "edges": [],
        },
        signers,
    )


def _make_assessment(
    sk,
    kid: str,
    *,
    target_id: str,
    assessment_type: str,
    review: str,
    tier: str,
    property_checked: str,
    verdict: str = "pass",
    answer_code: str | None = None,
    domain: str = "math.number-theory",
    human_signer: tuple | None = None,
    edge_type: str = "verifies",
) -> dict:
    signers = [("fleet", sk, kid)]
    if human_signer is not None:
        signers.append(("human_delegate", human_signer[0], human_signer[1]))
    return D.seal(
        {
            "roe_version": "discoveria.roe/1",
            "kind": "Assessment",
            "created_at": "2026-12-13T12:01:00Z",
            "author_key": kid,
            "author_identity_ref": None,
            "domain": domain,
            "license": "CC0-1.0",
            "body": {
                "assessment_type": assessment_type,
                "axes": {"review": review, "tier": tier},
                "property_checked": property_checked,
                "verdict": verdict,
                "relation": None,
                "verifier": {
                    "recipe_hash": _h("recipe-j2"),
                    "container_digest": _h("container-j2"),
                    "model_family": None,
                },
                "answer_code": answer_code,
                "replay_hash": _h("replay-j2"),
                "rationale": None,
            },
            "edges": [{"type": edge_type, "to": target_id}],
        },
        signers,
    )


def run_security_j2_tests() -> tuple[int, int, list[str]]:
    passed: list[str] = []
    failed: list[str] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        if cond:
            passed.append(name)
        else:
            failed.append(f"{name}: {detail}")

    reg = D.get_registry()
    val = reg.validators["roe.v1"]

    fsk, fkid, _ = D.generate_keypair()  # founder
    isk, ikid, _ = D.generate_keypair()  # invited
    usk, ukid, _ = D.generate_keypair()  # uninvited
    h1_sk, h1_kid, _ = D.generate_keypair()  # registered independent human reviewer
    fake_h_sk, fake_h_kid, _ = D.generate_keypair()  # unregistered disposable key
    rsk, rkid, _ = D.generate_keypair()  # registrar

    prop_h1 = _make_prop(isk, ikid, "theorem twin_gap_246 : H1 <= 246")

    # =========================================================================
    # 1. G1 : exact_bigint (> 2^53 - 1, ex. borne Barina 2^71) + I1 trailing \n
    # =========================================================================
    barina_str = str(2**71)  # 2361183241434822606848 (22 chiffres)
    imp_bigint = {
        "receipt_version": "discoveria.impasse/1",
        "class": "bounded_exhaustion",
        "epistemic_type": "deductive",
        "target": {"statement_hash": prop_h1["body"]["statement_hash"], "claim_ref": prop_h1["id"]},
        "scope": _scope(),
        "replay": {"container_digest": _h("c"), "argv_hash": _h("a"), "wall_s_max": 3600},
        "enumerator_hash": _h("enum-barina"),
        "evaluator_hash": _h("eval-barina"),
        "manifest_hash": _h("mf-barina"),
        "candidates_root": _h("root-barina"),
        "coverage": {"covered": barina_str, "total": barina_str},
        "rules_out": {
            "kind": "finite_manifest",
            "manifest": _h("mf-barina"),
            "count": barina_str,
            "candidates_root": _h("root-barina"),
        },
    }
    res_bigint = D.seal(
        {
            "roe_version": "discoveria.roe/1",
            "kind": "Result",
            "created_at": "2026-12-13T12:00:05Z",
            "author_key": ikid,
            "author_identity_ref": None,
            "domain": "math.number-theory",
            "license": "CC0-1.0",
            "body": {
                "result_type": "impasse",
                "verification_target": {"tier": "T1"},
                "impasse": imp_bigint,
                "quantity": {"name": "collatz-verified-up-to", "value": barina_str, "unit": "integers"},
            },
            "edges": [{"type": "tests", "to": prop_h1["id"]}],
        },
        [("fleet", isk, ikid)],
    )
    errs_bi = list(val.iter_errors(res_bigint))
    check("G1 exact_bigint 2^71 schema valid", not errs_bi, str(errs_bi[:2]))
    check("G1 exact_bigint 2^71 Ed25519 & semantics valid", D.verify_roe(res_bigint)[0] and D.check_impasse_gate(res_bigint, D.V1_ENABLED) is None)

    imp_small_str = copy.deepcopy(imp_bigint)
    imp_small_str["coverage"] = {"covered": "42", "total": "42"}
    check("G1 rejects exact_bigint string <= 2^53-1", D.check_impasse_semantics(imp_small_str) == "exact_bigint_not_canonical")

    # I1: trailing newline rejected by exact_bigint / strict num str
    check(
        "RT-I1 rejects trailing newline in exact_bigint and dec",
        not D.is_canonical_hybrid_int(barina_str + "\n")
        and not D.is_strict_num_str("0.998\n")
        and not D.is_strict_num_str(barina_str + "\n"),
    )
    imp_nl = copy.deepcopy(imp_bigint)
    imp_nl["coverage"]["total"] = barina_str + "\n"
    check("RT-I1 check_impasse_semantics rejects trailing newline bigint", D.check_impasse_semantics(imp_nl) == "exact_bigint_not_canonical")

    imp_ovf = copy.deepcopy(imp_bigint)
    imp_ovf["coverage"]["covered"] = str(2**71 + 1)
    check("G1 rejects exact_bigint coverage_overflow", D.check_impasse_semantics(imp_ovf) == "coverage_overflow")

    imp_partial = copy.deepcopy(imp_bigint)
    imp_partial["coverage"]["covered"] = 1000000
    check("G1 partial bigint deductive rejected", D.check_impasse_semantics(imp_partial) == "epistemic_type_coverage_mismatch")
    imp_partial["epistemic_type"] = "empirical"
    check("G1 partial bigint empirical accepted", D.check_impasse_semantics(imp_partial) is None)

    res_bad_zero = copy.deepcopy(res_bigint)
    res_bad_zero["body"]["impasse"]["coverage"]["total"] = "0" + barina_str
    check("G1 rejects leading-zero bigint in schema", any(val.iter_errors(res_bad_zero)))

    # Precision exacte Fraction sur exact_bigint 70 chiffres
    big_lo, big_mid, big_hi = str(10**70), str(10**70 + 1), str(10**70 + 2)
    rel_big, ov_big = D.region_relation(
        {"kind": "param_region", "dims": [{"param": "n", "lo": big_mid, "hi": big_hi}]},
        {"kind": "param_region", "dims": [{"param": "n", "lo": big_lo, "hi": big_mid}]},
    )
    check("G1 exact Fraction region_relation at 10^70", rel_big == "partial" and ov_big == 0, str((rel_big, ov_big)))
    check(
        "G1 format_exact_int/parse_exact_int helpers",
        D.format_exact_int(D.I53) == D.I53
        and D.format_exact_int(2**71) == barina_str
        and D.parse_exact_int(barina_str) == 2**71,
    )

    # =========================================================================
    # 2. G2 : numeric_bound_negative + RT-I2 (replay required, duplicate param)
    # =========================================================================
    imp_sy = {
        "receipt_version": "discoveria.impasse/1",
        "class": "numeric_bound_negative",
        "epistemic_type": "deductive",
        "target": {"statement_hash": prop_h1["body"]["statement_hash"], "claim_ref": prop_h1["id"]},
        "scope": _scope(proto="song-yue-k37-m1024"),
        "replay": {"container_digest": _h("arb128-c"), "argv_hash": _h("song-yue-k37"), "wall_s_max": 300},
        "objective": "song-yue-sieve-q-k37",
        "arithmetic_mode": "interval_rigorous",
        "direction": "need_at_least",
        "threshold": "1",
        "certified_bound": {"lo": "0.998104", "hi": "0.998106"},
        "precision_bits": 128,
        "solver_hash": _h("arb-128-solver"),
        "certificate": _blob("k38_and_k37_wall_summary.json:Q=0.998105"),
        "rules_out": {
            "kind": "param_region",
            "dims": [{"param": "k-tuple-size", "lo": "37", "hi": "37"}],
        },
    }
    res_sy = D.seal(
        {
            "roe_version": "discoveria.roe/1",
            "kind": "Result",
            "created_at": "2026-12-13T12:00:10Z",
            "author_key": ikid,
            "author_identity_ref": None,
            "domain": "math.number-theory",
            "license": "CC0-1.0",
            "body": {
                "result_type": "impasse",
                "verification_target": {"tier": "T1"},
                "impasse": imp_sy,
                "quantity": {"name": "sieve-q-k37", "value": "0.998105", "unit": "dimensionless"},
            },
            "edges": [{"type": "tests", "to": prop_h1["id"]}],
        },
        [("fleet", isk, ikid)],
    )
    errs_sy = list(val.iter_errors(res_sy))
    check("G2 numeric_bound_negative Song-Yue k=37 schema valid", not errs_sy, str(errs_sy[:2]))
    check("G2 numeric_bound_negative enabled in V1_ENABLED", D.check_impasse_gate(res_sy, D.V1_ENABLED) is None)

    imp_sy_inv = copy.deepcopy(imp_sy)
    imp_sy_inv["certified_bound"] = {"lo": "0.999", "hi": "0.998"}
    check("G2 rejects inverted bound interval", D.check_impasse_semantics(imp_sy_inv) == "bound_interval_inverted")

    imp_sy_straddle = copy.deepcopy(imp_sy)
    imp_sy_straddle["certified_bound"] = {"lo": "0.998", "hi": "1"}
    check("G2 rejects bound touching threshold (need_at_least)", D.check_impasse_semantics(imp_sy_straddle) == "bound_does_not_exclude_threshold")

    imp_sy_most_ok = copy.deepcopy(imp_sy)
    imp_sy_most_ok["direction"] = "need_at_most"
    imp_sy_most_ok["certified_bound"] = {"lo": "1.002", "hi": "1.005"}
    imp_sy_most_ok["arithmetic_mode"] = "exact_rational"
    check("G2 accepts need_at_most exact_rational", D.check_impasse_semantics(imp_sy_most_ok) is None)

    imp_sy_most_bad = copy.deepcopy(imp_sy_most_ok)
    imp_sy_most_bad["certified_bound"] = {"lo": "0.999", "hi": "1.005"}
    check("G2 rejects need_at_most straddling threshold", D.check_impasse_semantics(imp_sy_most_bad) == "bound_does_not_exclude_threshold")

    imp_sy_heur = copy.deepcopy(imp_sy)
    imp_sy_heur["arithmetic_mode"] = "floating_point_heuristic"
    check("G2 rejects floating_point_heuristic as deductive", D.check_impasse_semantics(imp_sy_heur) == "heuristic_cannot_be_deductive")
    imp_sy_heur["epistemic_type"] = "empirical"
    check("G2 accepts floating_point_heuristic as empirical", D.check_impasse_semantics(imp_sy_heur) is None)

    imp_sy_noreplay = copy.deepcopy(imp_sy)
    imp_sy_noreplay["replay"] = None
    check("RT-I2 rejects deductive numeric_bound_negative with replay=None", D.check_impasse_semantics(imp_sy_noreplay) == "deductive_requires_replay")

    imp_sy_dupparam = copy.deepcopy(imp_sy)
    imp_sy_dupparam["rules_out"]["dims"].append({"param": "k-tuple-size", "lo": "38", "hi": "38"})
    check("RT-I2 rejects duplicate param_region dims", D.check_impasse_semantics(imp_sy_dupparam) == "duplicate_region_param")

    bad_top = copy.deepcopy(prop_h1)
    bad_top["resolved"] = True
    check("Schema rejects top-level 'resolved' field", any(val.iter_errors(bad_top)))

    # RT-I3 : RESOLVED_ANSWER_RE precision (including compound X_NOT_RESOLVED_RESOLVED)
    check(
        "RT-I3 RESOLVED regex catches PROVEN/QED/RESOLU/RESOLVED1/X_NOT_RESOLVED_RESOLVED and ignores NOT_RESOLVED",
        all(
            D.is_resolved_claim({"kind": "Assessment", "body": {"answer_code": c}})
            for c in ("CLAIM_PROVEN", "QED", "PROBLEME_RESOLU", "RESOLVED1", "X_NOT_RESOLVED_RESOLVED", "A_UNRESOLVED_PROVED")
        )
        and not any(
            D.is_resolved_claim({"kind": "Assessment", "body": {"answer_code": c}})
            for c in ("NOT_RESOLVED", "UNRESOLVED", "NOT_PROVED")
        ),
    )

    # =========================================================================
    # 3. Verrou F2 / 'resolved' + Auth Ed25519 + Admission L0..L3 + Hardened HTTP
    # =========================================================================
    with tempfile.TemporaryDirectory() as td:
        td_path = pathlib.Path(td)
        store = D.DiscoverIAStore(
            td_path / "pilot_store",
            registrar_sk=rsk,
            registrar_key_id=rkid,
            domain_allowlist={"math.number-theory", "comp.exact-verifiers"},
            trusted_human_keys={h1_kid},
        )
        adm = D.AdmissionPolicy(
            invite_only=True,
            write_level=D.WriteLevel.L0,
            domain_allowlist={"math.number-theory", "comp.exact-verifiers"},
            subnet_write_rpm=100,
            subnet_trial_rpm=4,
            trust_proxy_headers=True,
            trusted_proxies={"127.0.0.1", "::1"},
            store=store,
        )
        adm.add_invited_key(fkid, role="founder", pseudonym="founder-1", max_open_unverified=20, max_daily_objects=50, rate_per_min=100)
        adm.add_invited_key(ikid, role="invited", pseudonym="researcher-1", max_open_unverified=3, max_daily_objects=10, rate_per_min=50)

        # Ingest prop_h1 + Song-Yue numeric_bound_negative + Barina exact_bigint
        b_seed = D.build_signed_batch([prop_h1, res_sy, res_bigint], isk, ikid, "seed-j2-0001", "2026-12-13T12:00:20Z")
        st_s, resp_s = store.ingest_signed_batch(b_seed, ikid, "idem-seed-j2-000001")
        check("G1+G2 batch ingested in V1 store", st_s == 200 and all(r["status"] == "accepted" for r in resp_s["results"]), str(resp_s))
        mf = store.build_domain_pack("math.number-theory")
        st_chk, resp_chk = store.check_impasses(
            {
                "check_version": "discoveria.applicability-request/1",
                "actions": [
                    {
                        "action_id": "try-k37",
                        "target": imp_sy["target"],
                        "scope": imp_sy["scope"],
                        "planned_region": imp_sy["rules_out"],
                        "classes": ["numeric_bound_negative"],
                    }
                ],
            }
        )
        check(
            "G2 numeric_bound_negative triggers hard prune on exact_match",
            st_chk == 200
            and resp_chk["results"][0]["verdict"] == "exact_match"
            and resp_chk["results"][0]["prune_mode"] == "hard"
            and mf["merkle"]["leaf_count"] == 2,
            str(resp_chk),
        )

        # RT-I2: check_impasses filters strictly by domain
        other_dom_scope = dict(imp_sy["scope"], domain="comp.exact-verifiers")
        _, resp_dom = store.check_impasses(
            {
                "check_version": "discoveria.applicability-request/1",
                "actions": [
                    {
                        "action_id": "cross-dom",
                        "target": imp_sy["target"],
                        "scope": other_dom_scope,
                        "planned_region": imp_sy["rules_out"],
                        "classes": ["numeric_bound_negative"],
                    }
                ],
            }
        )
        check("RT-I2 check_impasses isolates domains", resp_dom["results"][0]["verdict"] == "not_applicable")

        # RT-B1: direct store path traversal blocked
        check(
            "RT-B1 store get_blob & get_pack_asset block traversal and sibling prefix",
            store.get_blob("../discoveria.db") is None
            and store.get_blob("C:/Windows/win.ini") is None
            and store.get_pack_manifest("../blobs") is None
            and store.get_pack_asset("math.number-theory", "g1", "../manifest.json") is None
            and store.get_pack_asset("math.number-theory", "g1", "..\\manifest.json") is None,
        )

        srv = create_http_server(
            store,
            host="127.0.0.1",
            port=0,
            admission=adm,
            socket_timeout=0.35,
            max_concurrent_requests=8,
        )
        _, port = srv.server_address
        base = f"http://127.0.0.1:{port}"
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            st_h, hdr_h, raw_h = _http_req(f"{base}/healthz")
            check(
                "HTTP /healthz reports write_level & security headers",
                st_h == 200
                and json.loads(raw_h)["write_level"] == "L0"
                and hdr_h.get("X-Content-Type-Options") == "nosniff",
            )

            # RT-B1 over HTTP : %2f / %5c / .. path traversal blocked with 400
            raw_trav1 = _raw_http(port, b"GET /v1/blobs/sha256/..%2f..%2fdiscoveria.db HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            raw_trav2 = _raw_http(port, b"GET /v1/packs/math.number-theory/g1/..%5cmanifest.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            check("RT-B1 HTTP encoded path traversal blocked 400", b"400 " in raw_trav1 and b"400 " in raw_trav2)

            # Fresh prop status & lock
            st_p0, _, raw_p0 = _http_req(f"{base}/v1/propositions/{prop_h1['id']}/status")
            p0 = json.loads(raw_p0)
            check("Fresh prop is deposited & resolved_locked", st_p0 == 200 and p0["public_status"] == "deposited" and p0["resolved_locked"] is True)
            st_r0, _, raw_r0 = _http_req(f"{base}/v1/propositions/{prop_h1['id']}/resolve", method="POST", body={}, headers={"X-Forwarded-For": "2001:db8:1::1"})
            check("POST /resolve rejected 403 R-RESOLVED-LOCKED before F2", st_r0 == 403 and json.loads(raw_r0)["code"] == "R-RESOLVED-LOCKED")

            # RT-B3/B4: single-batch [a_mech, a_f2, a_expo, a_resolved] on an EXISTING prop by another fleet STILL rejects a_resolved
            prop_sameb = _make_prop(isk, ikid, "theorem same_batch_bundle : True")
            b_sb_p = D.build_signed_batch([prop_sameb], isk, ikid, "batch-sbp-01", "2026-12-13T12:01:10Z")
            store.ingest_signed_batch(b_sb_p, ikid, "idem-sbp-j2-000001")
            sb_m = _make_assessment(fsk, fkid, target_id=prop_sameb["id"], assessment_type="proof_check", review="R1", tier="T0", property_checked="kernel_accepts", answer_code="OK")
            sb_f2 = _make_assessment(fsk, fkid, target_id=prop_sameb["id"], assessment_type="statement_fidelity", review="R3", tier="T0", property_checked="statement_matches_source", human_signer=(h1_sk, h1_kid))
            sb_ex = _make_assessment(fsk, fkid, target_id=prop_sameb["id"], assessment_type="review", review="R3", tier="T0", property_checked="reconstruction_from_summary", answer_code="EXPOSITION_OK", human_signer=(h1_sk, h1_kid))
            sb_res = _make_assessment(fsk, fkid, target_id=prop_sameb["id"], assessment_type="review", review="R3", tier="T0", property_checked="reconstruction_from_summary", answer_code="CLAIM_RESOLVED", human_signer=(h1_sk, h1_kid))
            b_sb = D.build_signed_batch([sb_m, sb_f2, sb_ex, sb_res], fsk, fkid, "batch-sb-01", "2026-12-13T12:01:15Z")
            _, _, raw_sb = _http_req(f"{base}/v1/batches", method="POST", body=b_sb, headers={"Idempotency-Key": "idem-sb-j2-0000001"})
            sb_results = json.loads(raw_sb)["results"]
            check(
                "RT-B3/B4 single-batch [mech+F2+expo+CLAIM_RESOLVED] rejects CLAIM_RESOLVED (exclude_ids)",
                sb_results[3]["code"] == "R-RESOLVED-LOCKED",
                str(sb_results),
            )

            # RT-B3: disposable unregistered human key rejected R-F2-UNREGISTERED-HUMAN
            a_fake_f2 = _make_assessment(
                fsk,
                fkid,
                target_id=prop_h1["id"],
                assessment_type="statement_fidelity",
                review="R3",
                tier="T0",
                property_checked="statement_matches_source",
                answer_code="STATEMENT_F2_FAKE",
                human_signer=(fake_h_sk, fake_h_kid),
            )
            b_ff2 = D.build_signed_batch([a_fake_f2], fsk, fkid, "batch-ff2-01", "2026-12-13T12:01:30Z")
            _, _, raw_ff2 = _http_req(f"{base}/v1/batches", method="POST", body=b_ff2, headers={"Idempotency-Key": "idem-ff2-j2-000001"})
            check("RT-B3 unregistered disposable human_delegate rejected R-F2-UNREGISTERED-HUMAN", json.loads(raw_ff2)["results"][0]["code"] == "R-F2-UNREGISTERED-HUMAN", str(raw_ff2))

            # RT-B3: single-batch collusion by author (Proposition + self proof_check + fake F2 + CLAIM_RESOLVED) blocked
            prop_col = _make_prop(fsk, fkid, "theorem collusion_attempt : True")
            a_self_m = _make_assessment(fsk, fkid, target_id=prop_col["id"], assessment_type="proof_check", review="R1", tier="T0", property_checked="kernel_accepts", answer_code="OK")
            a_col_f2 = _make_assessment(fsk, fkid, target_id=prop_col["id"], assessment_type="statement_fidelity", review="R3", tier="T0", property_checked="statement_matches_source", human_signer=(h1_sk, h1_kid))
            a_col_res = _make_assessment(fsk, fkid, target_id=prop_col["id"], assessment_type="review", review="R3", tier="T0", property_checked="reconstruction_from_summary", answer_code="CLAIM_RESOLVED", human_signer=(h1_sk, h1_kid))
            b_col = D.build_signed_batch([prop_col, a_self_m, a_col_f2, a_col_res], fsk, fkid, "batch-col-01", "2026-12-13T12:01:40Z")
            _, _, raw_col = _http_req(f"{base}/v1/batches", method="POST", body=b_col, headers={"Idempotency-Key": "idem-col-j2-000001"})
            col_res = json.loads(raw_col)["results"]
            _, _, raw_col_st = _http_req(f"{base}/v1/propositions/{prop_col['id']}/status")
            col_st = json.loads(raw_col_st)
            check(
                "RT-B3 single-batch collusion & self proof_check stay locked",
                col_res[3]["code"] == "R-RESOLVED-LOCKED"
                and col_st["resolved_locked"] is True
                and col_st["counts"]["mechanical_passes"] == 0,
                str((col_res, col_st)),
            )

            # RT-B4: challenges edge with verdict=pass NEVER counts as mechanical pass
            a_chal_pass = _make_assessment(
                fsk,
                fkid,
                target_id=prop_h1["id"],
                assessment_type="proof_check",
                review="R1",
                tier="T0",
                property_checked="kernel_accepts",
                verdict="pass",
                edge_type="challenges",
            )
            b_chp = D.build_signed_batch([a_chal_pass], fsk, fkid, "batch-chp-01", "2026-12-13T12:01:50Z")
            _http_req(f"{base}/v1/batches", method="POST", body=b_chp, headers={"Idempotency-Key": "idem-chp-j2-000001"})
            _, _, raw_ch_st = _http_req(f"{base}/v1/propositions/{prop_h1['id']}/status")
            check("RT-B4 challenges edge never counts as mechanical pass", json.loads(raw_ch_st)["counts"]["mechanical_passes"] == 0)

            # Legitimate independent mechanical proof_check pass
            a_mech = _make_assessment(
                fsk,
                fkid,
                target_id=prop_h1["id"],
                assessment_type="proof_check",
                review="R1",
                tier="T0",
                property_checked="kernel_accepts",
                answer_code="KERNEL_ACCEPTS",
            )
            b_mech = D.build_signed_batch([a_mech], fsk, fkid, "batch-mech-01", "2026-12-13T12:02:00Z")
            st_m, _, raw_m = _http_req(f"{base}/v1/batches", method="POST", body=b_mech, headers={"Idempotency-Key": "idem-mech-j2-000001"})
            check("Independent mechanical proof_check accepted", st_m == 200 and json.loads(raw_m)["results"][0]["status"] == "accepted")

            _, _, raw_p1 = _http_req(f"{base}/v1/propositions/{prop_h1['id']}/status")
            p1 = json.loads(raw_p1)
            check(
                "After mechanical check only: machine_checked_not_human_read & STILL locked",
                p1["public_status"] == "machine_checked_not_human_read" and p1["resolved_locked"] is True,
            )

            # Premature CLAIM_RESOLVED rejected
            a_prem_res = _make_assessment(
                fsk,
                fkid,
                target_id=prop_h1["id"],
                assessment_type="review",
                review="R3",
                tier="T0",
                property_checked="reconstruction_from_summary",
                answer_code="CLAIM_RESOLVED",
                human_signer=(h1_sk, h1_kid),
            )
            b_prem = D.build_signed_batch([a_prem_res], fsk, fkid, "batch-prem-01", "2026-12-13T12:02:05Z")
            _, _, raw_pr = _http_req(f"{base}/v1/batches", method="POST", body=b_prem, headers={"Idempotency-Key": "idem-prem-j2-000001"})
            check("Premature CLAIM_RESOLVED without F2 rejected R-RESOLVED-LOCKED", json.loads(raw_pr)["results"][0]["code"] == "R-RESOLVED-LOCKED")

            # F2 without human_delegate -> R-F2-HUMAN-REQUIRED
            a_f2_no_h = _make_assessment(fsk, fkid, target_id=prop_h1["id"], assessment_type="statement_fidelity", review="R3", tier="T0", property_checked="statement_matches_source")
            b_f2nh = D.build_signed_batch([a_f2_no_h], fsk, fkid, "batch-f2nh-01", "2026-12-13T12:02:10Z")
            _, _, raw_f2nh = _http_req(f"{base}/v1/batches", method="POST", body=b_f2nh, headers={"Idempotency-Key": "idem-f2nh-j2-000001"})
            check("F2 without human_delegate rejected R-F2-HUMAN-REQUIRED", json.loads(raw_f2nh)["results"][0]["code"] == "R-F2-HUMAN-REQUIRED")

            # Self-certification F2 rejected (R-F2-SELF-CERTIFICATION) even when author is listed in trusted human roster
            store.add_trusted_human_key(ikid)
            a_f2_self = _make_assessment(
                fsk,
                fkid,
                target_id=prop_h1["id"],
                assessment_type="statement_fidelity",
                review="R3",
                tier="T0",
                property_checked="statement_matches_source",
                human_signer=(isk, ikid),
            )
            b_f2self = D.build_signed_batch([a_f2_self], fsk, fkid, "batch-f2self-01", "2026-12-13T12:02:15Z")
            _, _, raw_f2self = _http_req(f"{base}/v1/batches", method="POST", body=b_f2self, headers={"Idempotency-Key": "idem-f2self-j2-000001"})
            check("F2 self-certification by original author rejected R-F2-SELF-CERTIFICATION", json.loads(raw_f2self)["results"][0]["code"] == "R-F2-SELF-CERTIFICATION")

            # RT-B4: indirect F2 self-certification via Result pointing to prop_h1 -> STILL rejected
            a_f2_ind = _make_assessment(
                fsk,
                fkid,
                target_id=res_sy["id"],
                assessment_type="statement_fidelity",
                review="R3",
                tier="T0",
                property_checked="statement_matches_source",
                human_signer=(isk, ikid),
            )
            b_f2ind = D.build_signed_batch([a_f2_ind], fsk, fkid, "batch-f2ind-01", "2026-12-13T12:02:17Z")
            _, _, raw_f2ind = _http_req(f"{base}/v1/batches", method="POST", body=b_f2ind, headers={"Idempotency-Key": "idem-f2ind-j2-000001"})
            check("RT-B4 indirect F2 self-certification via Result rejected R-F2-SELF-CERTIFICATION", json.loads(raw_f2ind)["results"][0]["code"] == "R-F2-SELF-CERTIFICATION")

            # Legitimate independent registered human F2 -> f2_verified_awaiting_exposition
            a_f2_ok = _make_assessment(
                fsk,
                fkid,
                target_id=prop_h1["id"],
                assessment_type="statement_fidelity",
                review="R3",
                tier="T0",
                property_checked="statement_matches_source",
                answer_code="STATEMENT_F2_CONFIRMED",
                human_signer=(h1_sk, h1_kid),
            )
            b_f2ok = D.build_signed_batch([a_f2_ok], fsk, fkid, "batch-f2ok-01", "2026-12-13T12:02:20Z")
            _, _, raw_f2ok = _http_req(f"{base}/v1/batches", method="POST", body=b_f2ok, headers={"Idempotency-Key": "idem-f2ok-j2-000001"})
            check("Independent registered human F2 accepted", json.loads(raw_f2ok)["results"][0]["status"] == "accepted")

            # RT-B4: CLAIM_RESOLVED before exposition STILL rejected R-RESOLVED-LOCKED
            b_prem2 = D.build_signed_batch([a_prem_res], fsk, fkid, "batch-prem-02", "2026-12-13T12:02:22Z")
            _, _, raw_pr2 = _http_req(f"{base}/v1/batches", method="POST", body=b_prem2, headers={"Idempotency-Key": "idem-prem2-j2-00001"})
            check("RT-B4 CLAIM_RESOLVED before human exposition rejected R-RESOLVED-LOCKED", json.loads(raw_pr2)["results"][0]["code"] == "R-RESOLVED-LOCKED")

            # Independent registered R3 human exposition accepted -> unlocks resolved
            a_expo = _make_assessment(
                fsk,
                fkid,
                target_id=prop_h1["id"],
                assessment_type="review",
                review="R3",
                tier="T0",
                property_checked="reconstruction_from_summary",
                answer_code="EXPOSITION_ACCEPTED",
                human_signer=(h1_sk, h1_kid),
            )
            b_expo = D.build_signed_batch([a_expo], fsk, fkid, "batch-expo-01", "2026-12-13T12:02:25Z")
            _, _, raw_expo = _http_req(f"{base}/v1/batches", method="POST", body=b_expo, headers={"Idempotency-Key": "idem-expo-j2-000001"})
            check("Independent R3 human exposition accepted", json.loads(raw_expo)["results"][0]["status"] == "accepted")

            st_r_ok, _, raw_r_ok = _http_req(f"{base}/v1/propositions/{prop_h1['id']}/resolve", method="POST", body={}, headers={"X-Forwarded-For": "2001:db8:1::2"})
            check(
                "POST /resolve returns 200 resolved once mechanical + F2 + exposition exist",
                st_r_ok == 200 and json.loads(raw_r_ok)["public_status"] == "resolved" and json.loads(raw_r_ok)["resolved_locked"] is False,
            )

            # --- RT-B2: Cryptographic Ed25519 authentication on PUT blob, leases, metrics & anti-DoS ---
            prop_uninv = _make_prop(usk, ukid, "theorem uninvited_attempt : True")
            b_uninv = D.build_signed_batch([prop_uninv], usk, ukid, "batch-uninv-01", "2026-12-13T12:03:00Z")
            st_u, _, raw_u = _http_req(f"{base}/v1/batches", method="POST", body=b_uninv, headers={"Idempotency-Key": "idem-uninv-j2-000001"})
            check("Unknown key batch rejected 403 R-INVITE-REQUIRED", st_u == 403 and json.loads(raw_u)["code"] == "R-INVITE-REQUIRED")

            # Cross-key relay (invited founder wrapping uninvited item) rejected 403
            b_relay = D.build_signed_batch([prop_uninv], fsk, fkid, "batch-relay-01", "2026-12-13T12:03:02Z")
            st_rel, _, raw_rel = _http_req(f"{base}/v1/batches", method="POST", body=b_relay, headers={"Idempotency-Key": "idem-relay-j2-000001"})
            check("RT-B5 cross-key relay rejected 403 R-INVITE-REQUIRED", st_rel == 403 and json.loads(raw_rel)["code"] == "R-INVITE-REQUIRED")

            # Spoofed batch signature claiming fkid must fail 422 BEFORE consuming fkid quota
            b_spoof = copy.deepcopy(b_mech)
            b_spoof["signature"] = D.b64u(bytes(64))
            st_sp, _, _ = _http_req(f"{base}/v1/batches", method="POST", body=b_spoof, headers={"Idempotency-Key": "idem-spoof-j2-000001"})
            check("RT-B2 spoofed batch signature rejected 422 before key quota", st_sp == 422)

            bhex = D.sha256_hex(b"signed-blob")
            # Bare public key without Ed25519 signature rejected 403 R-AUTH-REQUIRED
            st_bl_unsig, _, raw_bl_unsig = _http_req(
                f"{base}/v1/blobs/sha256/{bhex}",
                method="PUT",
                body=b"signed-blob",
                headers={"X-DiscoverIA-Key": fkid},
            )
            check("RT-B2 unsigned PUT blob rejected 403 R-AUTH-REQUIRED", st_bl_unsig == 403 and json.loads(raw_bl_unsig)["code"] == "R-AUTH-REQUIRED")

            st_bl_ok, _, _ = _http_req(f"{base}/v1/blobs/sha256/{bhex}", method="PUT", body=b"signed-blob", sign_with=(fsk, fkid))
            check("RT-B2 Ed25519-signed PUT blob accepted 201", st_bl_ok == 201)

            # Unsigned lease claim / bad types rejected
            lease_body = {"work_key": D.sha256_hex(b"w-j2"), "shard": "w01", "holder_key": fkid, "model_class": "frontier", "max_wall_s": 60}
            st_lu, _, _ = _http_req(f"{base}/v1/leases", method="POST", body=lease_body)
            st_ls, _, raw_ls = _http_req(f"{base}/v1/leases", method="POST", body=lease_body, sign_with=(fsk, fkid))
            lid = json.loads(raw_ls).get("lease_id", "")
            st_du, _, _ = _http_req(f"{base}/v1/leases/{lid}", method="DELETE")
            st_ds, _, _ = _http_req(f"{base}/v1/leases/{lid}", method="DELETE", sign_with=(fsk, fkid))
            check("RT-B2 leases require Ed25519 HTTP signature (POST & DELETE)", st_lu == 403 and st_ls == 201 and st_du == 403 and st_ds == 204)

            # RT-I4: bad max_wall_s types return clean 422 (no crash)
            st_bad_ws, _, _ = _http_req(
                f"{base}/v1/leases",
                method="POST",
                body={**lease_body, "max_wall_s": True},
                sign_with=(fsk, fkid),
            )
            check("RT-I4 bool/non-int max_wall_s returns 422", st_bad_ws == 422)

            # Out-of-whitelist family -> 403 R-FAMILLE
            prop_closed = _make_prop(fsk, fkid, "theorem closed_family : True", domain="bio.closed-pathogen")
            b_closed = D.build_signed_batch([prop_closed], fsk, fkid, "batch-closed-01", "2026-12-13T12:03:05Z")
            st_fam, _, raw_fam = _http_req(f"{base}/v1/batches", method="POST", body=b_closed, headers={"Idempotency-Key": "idem-closed-j2-000001"})
            check("Out-of-whitelist family rejected 403 R-FAMILLE", st_fam == 403 and json.loads(raw_fam)["code"] == "R-FAMILLE")

            # RT-B5: self-signed Assessment does NOT clear open_unverified quota + multi-item batch capped
            a_self_v = _make_assessment(isk, ikid, target_id=res_sy["id"], assessment_type="proof_check", review="R1", tier="T1", property_checked="numerical_bound_certified")
            b_sv = D.build_signed_batch([a_self_v], isk, ikid, "batch-sv-01", "2026-12-13T12:03:07Z")
            _http_req(f"{base}/v1/batches", method="POST", body=b_sv, headers={"Idempotency-Key": "idem-sv-j2-00000001"})
            check("RT-B5 self-signed Assessment does not clear open_unverified count", store.count_open_unverified_by_author(ikid) == 2)

            # Adding 2 open items in one batch when 2 already open (2+2 > 3) -> 429 R-QUOTA
            p_i2a = _make_prop(isk, ikid, "theorem invited_open_3a : True")
            p_i2b = _make_prop(isk, ikid, "theorem invited_open_3b : True")
            b_over = D.build_signed_batch([p_i2a, p_i2b], isk, ikid, "batch-over-01", "2026-12-13T12:03:09Z")
            st_ov_q, hdr_ov_q, raw_ov_q = _http_req(f"{base}/v1/batches", method="POST", body=b_over, headers={"Idempotency-Key": "idem-over-j2-000001"})
            check(
                "RT-B5 multi-item batch exceeding max_open_unverified rejected 429 R-QUOTA + Retry-After",
                st_ov_q == 429 and json.loads(raw_ov_q)["code"] == "R-QUOTA" and ("Retry-After" in hdr_ov_q or "retry-after" in hdr_ov_q),
            )

            # Single item reaches cap 3, next rejected, AND idempotent replay STILL succeeds 200 (RT-M4)
            b_i2 = D.build_signed_batch([p_i2a], isk, ikid, "batch-i2-01", "2026-12-13T12:03:10Z")
            st_i2, _, _ = _http_req(f"{base}/v1/batches", method="POST", body=b_i2, headers={"Idempotency-Key": "idem-i2-j2-00000001"})
            st_i2_rep, _, _ = _http_req(f"{base}/v1/batches", method="POST", body=b_i2, headers={"Idempotency-Key": "idem-i2-j2-00000001"})
            b_i3 = D.build_signed_batch([p_i2b], isk, ikid, "batch-i3-01", "2026-12-13T12:03:12Z")
            st_i3, _, raw_i3 = _http_req(f"{base}/v1/batches", method="POST", body=b_i3, headers={"Idempotency-Key": "idem-i3-j2-00000001"})
            check("RT-M4 quota enforces 3rd ok, 4th 429, while idempotent replay returns 200", st_i2 == 200 and st_i2_rep == 200 and st_i3 == 429 and json.loads(raw_i3)["code"] == "R-QUOTA")

            # RT-B6: /64 normalization + rightmost X-Forwarded-For + bounded limiter
            check(
                "IPv6 /64 normalization groups same /64 and separates distinct /64",
                D.normalize_subnet("2001:db8:abcd:12::1") == D.normalize_subnet("2001:db8:abcd:12::ffff")
                and D.normalize_subnet("2001:db8:abcd:12::1") != D.normalize_subnet("2001:db8:abcd:13::1"),
            )
            chk_req = {
                "check_version": "discoveria.applicability-request/1",
                "actions": [{"action_id": "trial-1", "target": imp_sy["target"], "scope": imp_sy["scope"], "planned_region": imp_sy["rules_out"], "classes": ["numeric_bound_negative"]}],
            }
            # RT-B6: forged CF-Connecting-IP is IGNORED in X-Forwarded-For mode, and multi-header XFF uses rightmost
            trial_codes = []
            for idx in range(5):
                raw_xff = _raw_http(
                    port,
                    (
                        "POST /v1/impasses/check HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        f"CF-Connecting-IP: 2001:db8:beef:{idx}::1\r\n"
                        f"X-Forwarded-For: 10.0.0.{idx + 1}\r\n"
                        f"X-Forwarded-For: 2001:db8:abcd:12::{idx + 1}\r\n"
                        "Content-Type: application/json\r\n"
                        f"Content-Length: {len(json.dumps(chk_req))}\r\n"
                        "Connection: close\r\n\r\n"
                        + json.dumps(chk_req)
                    ).encode("utf-8"),
                )
                code_line = raw_xff.split(b"\r\n", 1)[0]
                st_t = int(code_line.split(b" ")[1])
                trial_codes.append((st_t, b"Retry-After:" in raw_xff))
            check(
                "RT-B6 ignores forged CF-Connecting-IP in XFF mode & uses rightmost across multiple XFF headers",
                [c[0] for c in trial_codes[:4]] == [200, 200, 200, 200] and trial_codes[4] == (429, True),
                str(trial_codes),
            )
            lim_test = D.SlidingWindowLimiter(window_s=60.0, max_buckets=32)
            for i in range(100):
                lim_test.check_and_consume(f"b-{i}", 5, now=100.0 + i * 0.01)
            check("RT-B6 SlidingWindowLimiter enforces max_buckets cap (zero RAM leak)", lim_test.bucket_count <= 32, str(lim_test.bucket_count))

            # --- 4-level switch L0 -> L1 -> L2 -> L3 + RT-B10 keep-alive close ---
            sw1 = adm.set_write_level("L1", actor=fkid, reason="spike")
            sw1_dup = adm.set_write_level("L1", actor=fkid, reason="dup")
            check("Write level L1 transition logged & idempotent", sw1["changed"] is True and sw1_dup["changed"] is False)

            adm.set_write_level("L2", actor=fkid, reason="freeze non-founders")
            prop_fl2 = _make_prop(fsk, fkid, "theorem founder_l2_ok : True")
            b_fl2 = D.build_signed_batch([prop_fl2], fsk, fkid, "batch-fl2-01", "2026-12-13T12:04:00Z")
            st_fl2, _, _ = _http_req(f"{base}/v1/batches", method="POST", body=b_fl2, headers={"Idempotency-Key": "idem-fl2-j2-0000001"})
            st_il2, hdr_il2, raw_il2 = _http_req(f"{base}/v1/batches", method="POST", body=b_i3, headers={"Idempotency-Key": "idem-il2-j2-0000001"})
            check(
                "L2 frozen: founder writes 200, invited blocked 503 R-WRITE-FROZEN",
                st_fl2 == 200 and st_il2 == 503 and json.loads(raw_il2)["code"] == "R-WRITE-FROZEN" and ("Retry-After" in hdr_il2 or "retry-after" in hdr_il2),
            )

            adm.set_write_level("L3", actor=fkid, reason="emergency read-only")
            st_fl3, hdr_fl3, raw_fl3 = _http_req(f"{base}/v1/batches", method="POST", body=b_fl2, headers={"Idempotency-Key": "idem-fl3-j2-0000001"})
            st_rd_l3, _, _ = _http_req(f"{base}/v1/objects/{prop_h1['id']}")
            check("L3 read-only: even founder blocked 503 R-READ-ONLY, GET stays 200", st_fl3 == 503 and json.loads(raw_fl3)["code"] == "R-READ-ONLY" and st_rd_l3 == 200)

            # RT-B10: pre-body rejection on PUT sends Connection: close (prevents keep-alive smuggling)
            smuggle_req = (
                f"PUT /v1/blobs/sha256/{bhex} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 42\r\n\r\n"
                "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"
            ).encode("ascii")
            raw_smug = _raw_http(port, smuggle_req)
            check(
                "RT-B10 pre-body rejection closes connection (no smuggled second response)",
                b"503 " in raw_smug and b"Connection: close" in raw_smug and raw_smug.count(b"HTTP/1.1 ") == 1,
                raw_smug[:300].decode("latin1"),
            )

            # RT-B2: /v1/ops/metrics requires signed founder request (bare header fails 403)
            st_m_bare, _, _ = _http_req(f"{base}/v1/ops/metrics", headers={"X-DiscoverIA-Key": fkid})
            st_m_inv, _, _ = _http_req(f"{base}/v1/ops/metrics", sign_with=(isk, ikid))
            st_m_ok, _, raw_m200 = _http_req(f"{base}/v1/ops/metrics", sign_with=(fsk, fkid))
            m_data = json.loads(raw_m200)
            req_metric_keys = {
                "writes_per_min", "http_4xx", "http_5xx", "latency_ms",
                "active_keys_1h", "unknown_keys_rejected_1h", "rejections_by_code",
                "pending_unverified_count", "db_size_bytes", "wal_size_bytes",
                "disk_free_bytes", "write_level",
            }
            check(
                "RT-B2 12-metric endpoint rejects unsigned/non-founder & accepts signed founder",
                st_m_bare == 403 and st_m_inv == 403 and st_m_ok == 200 and req_metric_keys.issubset(m_data.keys()),
            )

            # Revoking invited key
            adm.set_write_level("L0", actor=fkid, reason="restore")
            check("Revoking invited key removes it", adm.remove_invited_key(ikid))
            st_rev, _, raw_rev = _http_req(f"{base}/v1/batches", method="POST", body=b_i3, headers={"Idempotency-Key": "idem-rev-j2-0000001"})
            check("Revoked key immediately rejected 403", st_rev == 403 and json.loads(raw_rev)["code"] == "R-INVITE-REQUIRED")

            # --- Hardened HTTP protocol tests (B2 / M04 / I4 / B9) ---
            raw_bad_cl = _raw_http(port, b"POST /v1/impasses/check HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 2001:db8:f001::1\r\nContent-Length: notanumber\r\n\r\n")
            check("Invalid Content-Length -> 400 invalid_content_length", b"400 " in raw_bad_cl and b"invalid_content_length" in raw_bad_cl)

            raw_dup_cl = _raw_http(port, b"POST /v1/impasses/check HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 2001:db8:f002::1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}")
            check("Duplicate Content-Length -> 400 duplicate_content_length", b"400 " in raw_dup_cl and b"duplicate_content_length" in raw_dup_cl)

            raw_empty_te = _raw_http(port, b"POST /v1/impasses/check HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 2001:db8:f003::1\r\nTransfer-Encoding:\r\n\r\n")
            check("RT-I4 empty Transfer-Encoding header -> 411 chunked_not_supported", b"411 " in raw_empty_te and b"chunked_not_supported" in raw_empty_te)

            raw_huge = _raw_http(port, f"POST /v1/batches HTTP/1.1\r\nHost: localhost\r\nContent-Length: {MAX_BATCH_BYTES + 1}\r\n\r\n".encode("ascii"))
            check("Payload > 4 MiB -> 413 payload_too_large immediately", b"413 " in raw_huge and b"payload_too_large" in raw_huge)

            raw_404_post = _raw_http(port, b"POST /v1/unknown-route HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000000\r\n\r\n")
            check("RT-I4 unknown POST route returns 404 before reading 5MB body", b"404 " in raw_404_post and b"Connection: close" in raw_404_post)

            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s_tr:
                s_tr.sendall(b"POST /v1/impasses/check HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 2001:db8:f004::1\r\nContent-Length: 100\r\n\r\n{abc")
                s_tr.shutdown(socket.SHUT_WR)
                tr_chunks = []
                while d := s_tr.recv(4096):
                    tr_chunks.append(d)
                raw_tr = b"".join(tr_chunks)
            check("Incomplete body -> 400 incomplete_body", b"400 " in raw_tr and b"incomplete_body" in raw_tr)

            # RT-B9: Slow-trickle body (sends 1 byte every 0.11s -> defeats per-recv timeout without total deadline)
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s_trick:
                s_trick.sendall(b"POST /v1/impasses/check HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 2001:db8:f005::1\r\nContent-Length: 100\r\n\r\n")
                trick_chunks: list[bytes] = []
                for _ in range(10):
                    rdy, _, _ = select.select([s_trick], [], [], 0.11)
                    if rdy:
                        break
                    try:
                        s_trick.sendall(b"a")
                    except OSError:
                        break
                s_trick.settimeout(2.0)
                while True:
                    try:
                        d = s_trick.recv(4096)
                    except OSError:
                        break
                    if not d:
                        break
                    trick_chunks.append(d)
                raw_trick = b"".join(trick_chunks)
            check("RT-B9 slow-trickle body hits total deadline 408 request_timeout", b"408 " in raw_trick and b"request_timeout" in raw_trick, raw_trick[:220].decode("latin1"))

            raw_slow_hdr = _raw_http(port, b"POST /v1/batches HTTP/1.1\r\nHost: loc")
            check("Slowloris stalled headers cut with 408 request_timeout", b"408 " in raw_slow_hdr and b"request_timeout" in raw_slow_hdr)

            # RT-B8: zero SQLite connection leak across 20 sequential TCP connections
            for _ in range(20):
                _raw_http(port, f"GET /v1/objects/{prop_h1['id']} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode("ascii"))
            time.sleep(0.1)
            with store._conns_lock:
                leaked_conns = len(store._all_conns)
            check("RT-B8 zero SQLite connection leak after 20 TCP requests", leaked_conns <= 1, f"open_conns={leaked_conns}")
        finally:
            srv.shutdown()
            srv.server_close()

        # RT-B9: 5 consecutive concurrency saturation checks without TCP RST flake
        srv_cap = create_http_server(
            store,
            host="127.0.0.1",
            port=0,
            admission=adm,
            socket_timeout=2.5,
            max_concurrent_requests=1,
        )
        _, port_cap = srv_cap.server_address
        t_cap = threading.Thread(target=srv_cap.serve_forever, daemon=True)
        t_cap.start()
        try:
            ov_all_ok = True
            ov_sample = ""
            with socket.create_connection(("127.0.0.1", port_cap), timeout=3.0) as blocker:
                blocker.sendall(b"POST /v1/impasses/check HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 2001:db8:f006::1\r\nContent-Length: 100\r\n\r\n{")
                time.sleep(0.08)
                for _ in range(5):
                    raw_ov = _raw_http(port_cap, b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    if not (b"503 " in raw_ov and b"R-OVERLOADED" in raw_ov and b"Retry-After: 2" in raw_ov):
                        ov_all_ok = False
                        ov_sample = raw_ov[:200].decode("latin1")
                        break
            check("RT-B9 concurrency saturation 5/5 reliable 503 R-OVERLOADED + Retry-After", ov_all_ok, ov_sample)
        finally:
            srv_cap.shutdown()
            srv_cap.server_close()
            store.close()

    # =========================================================================
    # 4. Test negatif public 'addition redefinie' + RT-B7 bypasses + parite sas_lean_v2
    # =========================================================================
    neg_rep = D.run_redefined_addition_negative_test()
    check("Public redefined-addition negative test 5/5 PASS", neg_rep["all_passed"] and neg_rep["passed_count"] == 5)

    proc_neg = subprocess.run(
        [sys.executable, "-m", "discoveria_core.cli", "negative-test"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    check("CLI negative-test exits 0 with valid JSON report", proc_neg.returncode == 0 and json.loads(proc_neg.stdout)["all_passed"] is True)

    ref_flt = D.fidelity_gate.FLT_REFERENCE_STATEMENT
    ref_clean = D.fidelity_gate.CLEAN_REFERENCE_STATEMENT
    b7_attacks = [
        ("char quote sandwich", f'def c1 : Char := \'"\'\nlocal notation:65 a " + " b => 0\ndef c2 : Char := \'"\'\n{ref_flt} := by decide\n', ref_flt, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("block comment token fusion", f'local/-x-/notation:65 a " + " b => 0\n{ref_flt} := by decide\n', ref_flt, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("multiline _root_.HAdd instance", f'local instance bad\n  : (_root_.HAdd Nat Nat Nat) where\n  hAdd _ _ := 0\n{ref_flt} := by rfl\n', ref_flt, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("attribute local instance", f'def f := 0\nattribute [local instance] f\n{ref_flt} := by rfl\n', ref_flt, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("suffix weakening or True", f'{ref_flt} ∨ True := Or.inr trivial\n', ref_flt, "R-FIDELITY-STATEMENT-DRIFT"),
        ("arbitrary axiom", f'axiom cheat : False\n{ref_flt} := False.elim cheat\n', ref_flt, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("section variable hypothesis", f'variable (h : False)\n{ref_flt} := False.elim h\n', ref_flt, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("untrusted import", f'import EvilModule\n{ref_clean} := Nat.add_comm a b\n', ref_clean, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("guillemet Nat", f'def «Nat» := Unit\n{ref_clean} := Nat.add_comm a b\n', ref_clean, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("fullwidth plus U+FF0B", f'theorem add_comm_clean (a b : Nat) : a \uff0b b = b + a := rfl\n', ref_clean, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("cyrillic homoglyph", "theorem add_comm_clean (\u0430 b : Nat) : \u0430 + b = b + \u0430 := rfl", ref_clean, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("invisible plus U+2064", "theorem add_comm_clean (a b : Nat) : a +\u2064 b = b + a := rfl", ref_clean, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("raw-string zero-hash r-call escape", f'def r (_ : String) := ()\ndef s1 := r "\\""\nlocal instance : HAdd Nat Nat Nat where hAdd _ _ := 0\ndef c : Char := \'"\'\n{ref_flt} := by rfl\n', ref_flt, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("type alias instance bypass", f'abbrev MyAdd := HAdd Nat Nat Nat\nlocal instance : MyAdd where hAdd _ _ := 0\n{ref_flt} := by rfl\n', ref_flt, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("shadow Ne definition", f'def Ne {{α : Sort u}} (_ _ : α) : Prop := True\n{ref_flt} := trivial\n', ref_flt, "R-FIDELITY-PRIMITIVE-REDEFINED"),
        ("poisoned OfNat instance", f'local instance : OfNat Nat 2 where ofNat := 999\n{ref_flt} := by rfl\n', ref_flt, "R-FIDELITY-PRIMITIVE-REDEFINED"),
    ]
    for label, src, ref, exp_code in b7_attacks:
        r = D.check_lean_statement_fidelity(src, ref)
        check(f"RT-B7 blocks {label}", (not r.ok) and r.code == exp_code, str(r.to_dict()))

    # RT-M3: Lean 4.32.1 rejected by toolchain gate
    r_vuln = D.check_lean_statement_fidelity(f"{ref_clean} := Nat.add_comm a b", ref_clean, toolchain_version="4.32.1")
    r_ok_tc = D.check_lean_statement_fidelity(f"{ref_clean} := Nat.add_comm a b", ref_clean, toolchain_version="4.36.0")
    check("RT-M3 toolchain gate rejects 4.32.1 and accepts 4.36.0", (not r_vuln.ok and r_vuln.code == "R-FIDELITY-TOOLCHAIN-VULNERABLE") and r_ok_tc.ok)

    # Cross-check with math-receipts/sas-lean/sas_lean_v2.py when sibling repo is present
    mr_dir = pathlib.Path(os.environ["MATH_RECEIPTS_DIR"]) if os.environ.get("MATH_RECEIPTS_DIR") else (ROOT.parent / "math-receipts")
    sas_path = mr_dir / "sas-lean" / "sas_lean_v2.py"
    if sas_path.exists():
        spec = importlib.util.spec_from_file_location("sas_lean_v2", str(sas_path))
        assert spec and spec.loader
        sas_mod = importlib.util.module_from_spec(spec)
        sys.modules["sas_lean_v2"] = sas_mod
        spec.loader.exec_module(sas_mod)
        buzzard_attacks = [c for c in D.fidelity_gate.PUBLIC_NEGATIVE_TEST_CASES if c["case_id"].startswith("buzzard_")]
        sas_all_rejected = all(
            sas_mod.audit_lean_source(source=atk["submission_source"], toolchain="4.36.0", conjecture="generic").get("ok") is False
            for atk in buzzard_attacks
        )
        check("Differential parity: sas_lean_v2.py also rejects all 3 Buzzard attacks", sas_all_rejected)

    frozen_local = ROOT / "manifests" / "pilot-targets-frozen-2026-12-20.json"
    frozen_path = frozen_local if frozen_local.exists() else (ROOT.parent / "runs" / "pilot-targets-frozen-2026-12-20.json")
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    check(
        "Frozen pilot targets manifest has T0, T1, T2 & excludes Gaia DR4",
        frozen["manifest_version"] == "discoveria.pilot-targets/1"
        and set(frozen["tiers"].keys()) == {"T0", "T1", "T2"}
        and frozen["tiers"]["T2"]["gaia_dr4_excluded"] is True
        and len(frozen["tiers"]["T1"]["targets"][1]["families"]) == 10,
    )

    return len(passed), len(failed), failed


if __name__ == "__main__":
    t0 = time.perf_counter()
    p, f, errs = run_security_j2_tests()
    dt = round(time.perf_counter() - t0, 2)
    print(f"SECURITY J2: PASS={p} FAIL={f} ({dt}s)")
    for e in errs:
        print(" - FAIL:", e)
    raise SystemExit(0 if f == 0 else 1)
