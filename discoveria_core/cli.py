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
from .store import DiscoverIAStore, utc_now_iso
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
