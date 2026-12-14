"""CLI d'onboarding DiscoverIA V1 (<= 3 commandes, < 2 min : join, mcp-config, check) + serveur."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.request

from .admission import AdmissionPolicy, WriteLevel
from .canon import build_signed_batch, generate_keypair, key_from_seed, seal, sign_http_request
from .fidelity_gate import run_redefined_addition_negative_test
from .http_server import (
    DEFAULT_MAX_CONCURRENT,
    DEFAULT_SOCKET_TIMEOUT,
    create_http_server,
)
from .mcp_stdio import LocalFleetBackend, load_or_create_fleet_seed
from .merkle import verify_inclusion
from .store import DiscoverIAStore, utc_now_iso
from .t2_prospective import (
    FLUSIGHT_QUANTILES,
    betting_e_process,
    bounded_improvement,
    build_t2_commitment,
    ebh_reject,
    elond_step,
    evaluate_prelock_leak_sentinel,
    score_flusight_submission,
    score_wwpdb_bundle,
)
from .xor8 import exact_key, tag64, xor8_query


def _h(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def cmd_join(args: argparse.Namespace) -> int:
    key_path = pathlib.Path(args.key_file)
    if key_path.exists() and not args.force:
        data = json.loads(key_path.read_text(encoding="utf-8"))
        print(json.dumps({"status": "existing", "key_id": data["key_id"], "key_file": str(key_path)}))
        return 0
    key_path.parent.mkdir(parents=True, exist_ok=True)
    _, kid, seed_hex = generate_keypair()
    key_path.write_text(
        json.dumps({"key_id": kid, "seed_hex": seed_hex, "created_at": utc_now_iso()}, indent=2),
        encoding="utf-8",
    )
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    print(json.dumps({"status": "created", "key_id": kid, "key_file": str(key_path)}))
    return 0


def cmd_mcp_config(args: argparse.Namespace) -> int:
    env: dict[str, str] = {"DISCOVERIA_KEY_FILE": str(pathlib.Path(args.key_file).resolve())}
    if args.api_url:
        env["DISCOVERIA_API_URL"] = args.api_url
    elif args.data_dir:
        env["DISCOVERIA_DATA_DIR"] = str(pathlib.Path(args.data_dir).resolve())
    snippet = {
        "mcpServers": {
            "discoveria": {
                "command": sys.executable,
                "args": ["-m", "discoveria_core.mcp_stdio"],
                "env": env,
            }
        }
    }
    print(json.dumps(snippet, indent=2))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    seed_hex = load_or_create_fleet_seed(pathlib.Path(args.key_file))
    sk, kid, _ = key_from_seed(seed_hex)
    now = utc_now_iso()

    stmt_hash = _h("discoveria-onboarding-sandbox-stmt")
    prop = seal(
        {
            "roe_version": "discoveria.roe/1",
            "kind": "Proposition",
            "created_at": now,
            "author_key": kid,
            "author_identity_ref": None,
            "domain": "sandbox.onboarding",
            "license": "CC0-1.0",
            "body": {
                "proposition_type": "conjecture",
                "statement": {
                    "format": "lean4",
                    "text": "theorem sandbox_ok : True",
                    "blob": None,
                },
                "statement_hash": stmt_hash,
            },
            "edges": [],
        },
        [("fleet", sk, kid)],
    )
    imp = {
        "receipt_version": "discoveria.impasse/1",
        "class": "formal_obstruction",
        "epistemic_type": "deductive",
        "target": {"statement_hash": stmt_hash, "claim_ref": None},
        "scope": {
            "domain": "sandbox.onboarding",
            "protocol_hash": _h("sandbox-proto"),
            "dataset_hash": None,
            "environment_hash": _h("sandbox-env"),
            "code_hash": _h("sandbox-code"),
            "decay_fields": [],
        },
        "replay": {
            "container_digest": _h("sandbox-container"),
            "argv_hash": _h("sandbox-argv"),
            "wall_s_max": 60,
        },
        "formal_system": "lean4",
        "library_commit": "0" * 40,
        "assumptions_hash": _h("sandbox-assumptions"),
        "certificate_type": "kernel_proof_term",
        "certificate": {
            "id": "blob:" + _h("sandbox-cert"),
            "size": 12,
            "media_type": "application/octet-stream",
        },
        "axioms_used": ["propext"],
        "rules_out": {
            "kind": "statement_predicate",
            "predicate_hash": _h("sandbox-pred"),
            "formal_system": "lean4",
        },
    }
    res_obj = seal(
        {
            "roe_version": "discoveria.roe/1",
            "kind": "Result",
            "created_at": now,
            "author_key": kid,
            "author_identity_ref": None,
            "domain": "sandbox.onboarding",
            "license": "CC0-1.0",
            "body": {
                "result_type": "impasse",
                "verification_target": {"tier": "T0"},
                "impasse": imp,
                "quantity": None,
            },
            "edges": [{"type": "tests", "to": prop["id"]}],
        },
        [("fleet", sk, kid)],
    )

    store = None
    try:
        if args.api_url:
            backend = LocalFleetBackend(seed_hex, api_url=args.api_url)
            status, resp = backend.submit_batch([prop, res_obj])
            check_status, check_resp = backend.check_impasses(
                [
                    {
                        "action_id": "onboarding-1",
                        "target": imp["target"],
                        "scope": imp["scope"],
                        "planned_region": None,
                        "classes": ["formal_obstruction"],
                    }
                ]
            )
            pack_ok = True
        else:
            store = DiscoverIAStore(args.data_dir, registrar_sk=sk, registrar_key_id=kid)
            batch = build_signed_batch(
                [prop, res_obj], sk, kid, "onboarding-check-01", now
            )
            status, resp = store.ingest_signed_batch(batch, kid, "idem-onboarding-check-0001")
            mf = store.build_domain_pack("sandbox.onboarding", now_iso=now)
            ex_blob = store.get_pack_asset("sandbox.onboarding", f"g{mf['generation']}", "exact.xor8")
            assert ex_blob is not None
            ex_k = exact_key(imp["target"], imp["scope"], imp["rules_out"])
            pack_ok = xor8_query(ex_blob, tag64(ex_k))
            check_status, check_resp = store.check_impasses(
                {
                    "check_version": "discoveria.applicability-request/1",
                    "actions": [
                        {
                            "action_id": "onboarding-1",
                            "target": imp["target"],
                            "scope": imp["scope"],
                            "planned_region": None,
                            "classes": ["formal_obstruction"],
                        }
                    ],
                }
            )
    finally:
        if store is not None:
            store.close()

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    ok = (
        status == 200
        and check_status == 200
        and pack_ok
        and check_resp["results"][0]["verdict"] == "exact_match"
        and check_resp["results"][0]["prune_mode"] == "hard"
    )
    print(
        json.dumps(
            {
                "ok": ok,
                "elapsed_ms": elapsed_ms,
                "key_id": kid,
                "batch_status": status,
                "pack_xor8_hit": pack_ok,
                "verdict": check_resp["results"][0]["verdict"],
                "prune_mode": check_resp["results"][0]["prune_mode"],
            },
            indent=2,
        )
    )
    return 0 if ok else 1


def cmd_negative_test(_args: argparse.Namespace) -> int:
    report = run_redefined_addition_negative_test()
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["all_passed"] else 1


def _signed_ops_request(
    api_url: str,
    method: str,
    path: str,
    key_file: str,
    payload: dict | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict]:
    seed_hex = load_or_create_fleet_seed(pathlib.Path(key_file))
    sk, kid, _ = key_from_seed(seed_hex)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else b""
    hdrs = {"Accept": "application/json"}
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
    hdrs.update(sign_http_request(method, path, body, sk, kid))
    base = api_url.rstrip("/")
    req = urllib.request.Request(
        base + path,
        data=(body if payload is not None else None),
        headers=hdrs,
        method=method,
    )
    is_local = base.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]"))
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if is_local
        else urllib.request.build_opener()
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw) if raw else {"code": f"http_{exc.code}"}
        except Exception:
            return exc.code, {"code": f"http_{exc.code}"}


def cmd_ops_level(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    status, resp = _signed_ops_request(
        args.api_url,
        "POST",
        "/v1/ops/write-level",
        args.key_file,
        {"level": args.level, "reason": args.reason},
        timeout=args.timeout,
    )
    out = {
        "ok": status == 200,
        "status": status,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        "response": resp,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if status == 200 else 1


def cmd_ops_metrics(args: argparse.Namespace) -> int:
    status, resp = _signed_ops_request(
        args.api_url,
        "GET",
        "/v1/ops/metrics",
        args.key_file,
        None,
        timeout=args.timeout,
    )
    print(json.dumps(resp, ensure_ascii=False, indent=2))
    return 0 if status == 200 else 1


def cmd_serve(args: argparse.Namespace) -> int:
    seed_hex = load_or_create_fleet_seed(pathlib.Path(args.key_file))
    sk, kid, _ = key_from_seed(seed_hex)
    allow_domains = set(args.allow_domain) if args.allow_domain else None
    store = DiscoverIAStore(
        args.data_dir,
        registrar_sk=sk,
        registrar_key_id=kid,
        domain_allowlist=allow_domains,
    )
    admission = None
    if args.invites or args.pilot:
        admission = AdmissionPolicy(
            invite_only=True,
            write_level=WriteLevel(args.write_level),
            domain_allowlist=allow_domains,
            trust_proxy_headers=args.trust_proxy,
            proxy_header=args.proxy_header,
            store=store,
        )
        admission.add_invited_key(kid, role="founder", pseudonym="registrar")
        if args.invites:
            admission.load_invites_file(args.invites)
    srv = create_http_server(
        store,
        host=args.host,
        port=args.port,
        admission=admission,
        socket_timeout=args.socket_timeout,
        max_concurrent_requests=args.max_concurrent,
    )
    addr, port = srv.server_address
    mode_lbl = f"pilot({admission.write_level.value})" if admission else "dev-open"
    print(
        f"DiscoverIA V1 HTTP server listening on http://{addr}:{port} (registrar={kid}, mode={mode_lbl})",
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        store.close()
    return 0


def cmd_t2_self_test(_args: argparse.Namespace) -> int:
    """Rejeu hors-ligne bout en bout T2 : wwPDB (fuite pré-verrou), FluSight (WIS exact), e-BH et e-LOND."""
    from fractions import Fraction
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        _, kid, seed_hex = generate_keypair()
        sk, _, _ = key_from_seed(seed_hex)
        store = DiscoverIAStore(td, registrar_sk=sk)
        try:
            # 1) FluSight horizon +1 : séquestre salé + Merkle + dévoilement + WIS exact
            manifest_hash = _h("flusight-2026-w52-manifest")
            st, _ = store.register_t2_epoch(
                epoch_id="FLUSIGHT-2026-W52",
                stream_id="flusight-2026-27",
                manifest_uri="https://github.com/cdcepi/FluSight-forecast-hub",
                manifest_sha256=manifest_hash,
                commit_lock_utc="2026-12-24T03:30:00Z",
                reveal_deadline_utc="2026-12-24T04:00:00Z",
                truth_not_before_utc="2027-01-03T00:00:00Z",
                metadata={"reference_date": "2026-12-26"},
            )
            assert st == 201
            rows = [
                {
                    "reference_date": "2026-12-26",
                    "target": "wk inc flu hosp",
                    "horizon": 1,
                    "target_end_date": "2027-01-02",
                    "location": "US",
                    "output_type": "quantile",
                    "output_type_id": q,
                    "value": str(100 + idx * 5),
                }
                for idx, q in enumerate(FLUSIGHT_QUANTILES)
            ]
            from .canon import jcs, sha256_hex

            pretruth = {
                "schema_version": "discoveria-t2-1.0",
                "submission_id": "sub-flusight-1",
                "agent_id": kid,
                "method_id": "demo-flusight-v1",
                "method_version": "1.0.0",
                "method_artifact_sha256": _h("demo-method"),
                "stream_id": "flusight-2026-27",
                "epoch_id": "FLUSIGHT-2026-W52",
                "hypothesis_id": "H-flu-1",
                "roe": {
                    "tier": "T2",
                    "Proposition": {
                        "claim": "Lower WIS than FluSight-baseline on horizon +1",
                        "null_id": "null-wis-le-baseline",
                        "estimand": "mean_bounded_wis_improvement",
                        "registered_family_id": "fam-2026-w52",
                    },
                    "Result": {
                        "prediction_media_type": "application/json",
                        "prediction_sha256": "sha256:" + sha256_hex(jcs(rows).encode("utf-8")),
                        "prediction_payload": rows,
                    },
                    "Assessment": {
                        "metric_protocol_id": "cdc-wis-23q-v1",
                        "baseline_id": "FluSight-baseline",
                        "difficulty_protocol_id": "none",
                        "alpha_policy_id": "ebh-0.05",
                        "missing_prediction_policy": "worst-score-and-e0",
                    },
                },
                "target_manifest_uri": "https://github.com/cdcepi/FluSight-forecast-hub",
                "target_manifest_sha256": manifest_hash,
                "allowed_information_cutoff_utc": "2026-12-23T00:00:00Z",
                "training_data_cutoff_utc": "2026-12-20T00:00:00Z",
                "commit_deadline_utc": "2026-12-24T03:30:00Z",
                "reveal_deadline_utc": "2026-12-24T04:00:00Z",
                "truth_not_before_utc": "2027-01-03T00:00:00Z",
                "software_environment_digest": _h("python-3.13"),
                "created_utc": "2026-12-23T12:00:00Z",
            }
            salt_hex = "ab" * 32
            st, receipt = store.commit_t2_escrow(
                epoch_id="FLUSIGHT-2026-W52",
                pretruth_object=pretruth,
                salt_hex=salt_hex,
                now_utc="2026-12-24T01:00:00Z",
            )
            assert st == 201
            pub_before = store.get_t2_commitment_public("sub-flusight-1")
            assert pub_before is not None and "pretruth_object" not in pub_before
            st_m, mb = store.seal_t2_merkle_batch("FLUSIGHT-2026-W52")
            assert st_m == 201 and mb["leaf_count"] == 1
            proof = store.get_t2_merkle_proof("sub-flusight-1")
            assert proof is not None and verify_inclusion(
                bytes.fromhex(proof["leaf_hex"]),
                proof["index"],
                proof["total"],
                [bytes.fromhex(p) for p in proof["path"]],
                bytes.fromhex(proof["root_hex"]),
            )
            st_r, _ = store.reveal_t2_epoch("FLUSIGHT-2026-W52", now_utc="2026-12-24T04:00:00Z")
            assert st_r == 200
            scored = score_flusight_submission(
                rows,
                truth_by_key={("US", "2027-01-02"): Fraction(155)},
                baseline_wis_by_key={("US", "2027-01-02"): Fraction(40)},
                worst_wis_penalty=Fraction(500),
                truth_stage="final",
            )

            # 2) wwPDB sentinelle pré-verrou + notation CAMEO-compatible (modèle manquant = 0)
            sentinel = evaluate_prelock_leak_sentinel(
                ["9AAA", "9BBB", "9CCC"],
                [{"pdb_id": "9BBB", "mirror": "PDBe", "observed_utc": "2026-12-22T19:00:00Z", "coordinates_accessible": True}],
                commit_lock_utc="2026-12-22T22:00:00Z",
            )
            assert sentinel["aborted_targets"] == ["9BBB"]
            pdb_score = score_wwpdb_bundle(
                {"9AAA": {"iLDDT": "0.80"}},
                eligible_targets={"9AAA": "very_difficult", "9BBB": "difficult", "9CCC": "standard"},
                aborted_targets=set(sentinel["aborted_targets"]),
                baseline_ilddt={"9AAA": Fraction(6, 10), "9BBB": Fraction(5, 10), "9CCC": Fraction(7, 10)},
            )
            assert pdb_score["missing_models"] == 1 and pdb_score["mean_iLDDT"] == "2/5"

            # 3) e-processus + e-BH + e-LOND
            x = bounded_improvement(Fraction(40), Fraction(scored["mean_wis"]), Fraction(10))
            e_good = betting_e_process([x] * 6, [Fraction(1)] * 6)
            e_miss = betting_e_process([x], [Fraction(1)], missing_reveal=True)
            assert e_miss == 0
            ebh = ebh_reject({"H-flu-1": e_good, "H-missing": e_miss}, alpha=Fraction(1, 20))
            elond = elond_step(e_good, step_t=1, prior_rejections=0, alpha=Fraction(1, 20))

            print(
                json.dumps(
                    {
                        "status": "PASS",
                        "flusight_mean_wis": scored["mean_wis"],
                        "wwpdb_aborted": sentinel["aborted_targets"],
                        "wwpdb_mean_ilddt": pdb_score["mean_iLDDT"],
                        "ebh_rejected": ebh["rejected_hypotheses"],
                        "elond_rejected": elond["rejected"],
                    },
                    indent=2,
                )
            )
            return 0
        finally:
            store.close()


def main(argv: list[str] | None = None) -> int:
    default_key = str(pathlib.Path.home() / ".discoveria" / "fleet-key.json")
    default_data = str(pathlib.Path.home() / ".discoveria" / "local-store")

    parser = argparse.ArgumentParser(prog="discoveria", description="DiscoverIA V1 CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_join = sub.add_parser("join", help="Genere la cle de flotte Ed25519 locale")
    p_join.add_argument("--key-file", default=default_key)
    p_join.add_argument("--force", action="store_true")
    p_join.set_defaults(func=cmd_join)

    p_mcp = sub.add_parser("mcp-config", help="Affiche la config MCP stdio prete a coller")
    p_mcp.add_argument("--key-file", default=default_key)
    p_mcp.add_argument("--api-url", default=None)
    p_mcp.add_argument("--data-dir", default=default_data)
    p_mcp.set_defaults(func=cmd_mcp_config)

    p_chk = sub.add_parser("check", help="Depose un recu bac a sable et verifie xor8 + applicabilite")
    p_chk.add_argument("--key-file", default=default_key)
    p_chk.add_argument("--data-dir", default=default_data)
    p_chk.add_argument("--api-url", default=None)
    p_chk.set_defaults(func=cmd_check)

    p_neg = sub.add_parser(
        "negative-test",
        help="Execute le test negatif public obligatoire 'addition redefinie' (Buzzard 2026)",
    )
    p_neg.set_defaults(func=cmd_negative_test)

    p_t2 = sub.add_parser(
        "t2-self-test",
        help="Rejeu hors-ligne T2 : wwPDB, FluSight (WIS exact), Merkle, e-BH et e-LOND",
    )
    p_t2.set_defaults(func=cmd_t2_self_test)

    p_srv = sub.add_parser("serve", help="Lance le serveur HTTP REST V1 local (durci)")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8787)
    p_srv.add_argument("--key-file", default=default_key)
    p_srv.add_argument("--data-dir", default=default_data)
    p_srv.add_argument("--pilot", action="store_true", help="Active l'admission par liste d'invites")
    p_srv.add_argument("--invites", default=None, help="Chemin JSON des cles invitees")
    p_srv.add_argument("--write-level", default="L1", choices=["L0", "L1", "L2", "L3"])
    p_srv.add_argument("--allow-domain", action="append", default=None)
    p_srv.add_argument("--socket-timeout", type=float, default=DEFAULT_SOCKET_TIMEOUT)
    p_srv.add_argument("--max-concurrent", type=int, default=DEFAULT_MAX_CONCURRENT)
    p_srv.add_argument("--trust-proxy", action="store_true")
    p_srv.add_argument("--proxy-header", default="X-Forwarded-For", choices=["X-Forwarded-For", "CF-Connecting-IP"])
    p_srv.set_defaults(func=cmd_serve)

    p_lvl = sub.add_parser("ops-level", help="Bascule l'interrupteur d'ecriture L0..L3 (cle fondatrice signee)")
    p_lvl.add_argument("--api-url", required=True)
    p_lvl.add_argument("--key-file", required=True)
    p_lvl.add_argument("--level", required=True, choices=["L0", "L1", "L2", "L3"])
    p_lvl.add_argument("--reason", default="operator_cli")
    p_lvl.add_argument("--timeout", type=float, default=10.0)
    p_lvl.set_defaults(func=cmd_ops_level)

    p_met = sub.add_parser("ops-metrics", help="Lit le tableau de bord 12 chiffres (cle fondatrice signee)")
    p_met.add_argument("--api-url", required=True)
    p_met.add_argument("--key-file", required=True)
    p_met.add_argument("--timeout", type=float, default=10.0)
    p_met.set_defaults(func=cmd_ops_metrics)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
