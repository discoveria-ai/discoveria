"""Test E2E complet d'un agent externe via MCP stdio -> HTTP REST sur Twin Primes (H1 <= 246 / k=37) et Erdos-20."""

from __future__ import annotations

import base64
import json
import pathlib
import subprocess
import sys
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from discoveria_core.admission import AdmissionPolicy, InvitedKey, WriteLevel
from discoveria_core.canon import build_signed_batch, key_from_seed
from discoveria_core.http_server import create_http_server
from discoveria_core.store import DiscoverIAStore, utc_now_iso
from scripts.pilot_seeds import build_erdos_20_propositions, verify_and_load_store

PASSED = 0
FAILED = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if cond:
        PASSED += 1
    else:
        FAILED += 1
        print(f"FAIL: {name} {detail}")


def main() -> int:
    sk_founder, kid_founder, _ = key_from_seed("10" * 32)
    seed_agent = "20" * 32
    sk_agent, kid_agent, _ = key_from_seed(seed_agent)

    with tempfile.TemporaryDirectory() as td:
        td_path = pathlib.Path(td)
        store_dir = td_path / "store"
        key_file = td_path / "agent-key.json"
        key_file.write_text(json.dumps({"key_id": kid_agent, "seed_hex": seed_agent}), encoding="utf-8")

        # 1. Charge les 42 impasses + Twin Primes H1 <= 246 + les 20 conjectures d'Erdos
        cat = json.loads((ROOT / "manifests" / "pilot-seeds-catalog-2026-12-20.json").read_text(encoding="utf-8"))
        rec = verify_and_load_store(cat, store_dir, sk_founder, kid_founder)
        check("seeds_loaded_ok", rec["ok"] is True and rec["impasses_ingested"] == 42)

        erdos_manifest = json.loads((ROOT / "manifests" / "formal-conjectures-erdos-20-2026-12-20.json").read_text(encoding="utf-8"))
        store = DiscoverIAStore(store_dir, registrar_sk=sk_founder, registrar_key_id=kid_founder)
        erdos_props = build_erdos_20_propositions(erdos_manifest, sk_founder, kid_founder)
        ebatch = build_signed_batch(erdos_props, sk_founder, kid_founder, "batch-erdos-20-2026-12-20", utc_now_iso())
        st_e, _ = store.ingest_signed_batch(ebatch, kid_founder, "idem-erdos-20-2026-12-20")
        check("erdos_20_ingested", st_e == 200 and len(erdos_props) == 20)

        admission = AdmissionPolicy(
            invited_keys={
                kid_founder: InvitedKey(key_id=kid_founder, role="founder", pseudonym="founder"),
                kid_agent: InvitedKey(key_id=kid_agent, role="invited", pseudonym="external-agent"),
            },
            domain_allowlist={
                "math.number-theory",
                "math.formal-conjectures",
                "comp.exact-verifiers",
                "bio.wwpdb-prospective",
                "epi.flusight-prospective",
            },
            write_level=WriteLevel.L1,
        )
        srv = create_http_server(store, "127.0.0.1", 0, admission=admission)
        port = srv.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "discoveria_core.mcp_stdio",
                "--api-url",
                base_url,
                "--key-file",
                str(key_file),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=str(ROOT),
        )

        def rpc(msg: dict) -> dict:
            assert proc.stdin and proc.stdout
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            assert line, "MCP process closed stdout unexpectedly"
            return json.loads(line)

        def call_tool(req_id: int, name: str, arguments: dict) -> dict:
            resp = rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}})
            return json.loads(resp["result"]["content"][0]["text"])

        try:
            # --- Etape 1 : Handshake MCP 2025-03-26, ping, notifications, resilience zero-crash ---
            r_init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
            check("mcp_negotiates_2025_03_26", r_init["result"]["protocolVersion"] == "2025-03-26")

            # Notification sans id : aucune reponse attendue (on enchaine directement ping)
            assert proc.stdin
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}) + "\n")
            proc.stdin.flush()
            r_ping = rpc({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            check("mcp_ping_ok_and_notif_ignored", r_ping.get("id") == 2 and r_ping.get("result") == {})

            r_tpl = rpc({"jsonrpc": "2.0", "id": 3, "method": "resources/templates/list"})
            check("mcp_resource_templates_list", len(r_tpl["result"]["resourceTemplates"]) == 1)

            r_tools = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
            names = {t["name"] for t in r_tools["result"]["tools"]}
            check(
                "mcp_exposes_17_tools",
                len(names) == 17
                and {"list_domains", "list_problems", "get_dead_ends", "verify_lean_fidelity", "put_blob", "list_t2_epochs"}.issubset(names),
            )

            # Argument manquant -> erreur JSON-RPC -32602, process TOUJOURS VIVANT
            r_bad = rpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_object", "arguments": {}}})
            check("mcp_missing_arg_no_crash", r_bad.get("error", {}).get("code") == -32602 and proc.poll() is None)

            # --- Etape 2 : Decouverte Twin Primes H1 <= 246 + 20 Erdos ---
            doms = call_tool(6, "list_domains", {})
            dom_names = {d["domain"] for d in doms["data"]["domains"]}
            check("agent_lists_domains", {"math.number-theory", "math.formal-conjectures", "comp.exact-verifiers"}.issubset(dom_names))

            tp = call_tool(7, "list_problems", {"domain": "math.number-theory", "query": "twin_primes_h1_246"})
            check("agent_finds_twin_primes_lean4", tp["http_status"] == 200 and len(tp["data"]["propositions"]) == 1)
            tp_prop = tp["data"]["propositions"][0]
            check("twin_primes_is_lean4_and_locked", tp_prop["statement_format"] == "lean4" and tp_prop["resolved_locked"] is True)

            erdos_list = call_tool(8, "list_problems", {"domain": "math.formal-conjectures", "limit": 50})
            check("agent_finds_20_erdos", erdos_list["http_status"] == 200 and len(erdos_list["data"]["propositions"]) == 20)

            # --- Etape 3 : Verification impasse k=37 AVANT calcul (sans q_measured !) ---
            de = call_tool(9, "get_dead_ends", {"domain": "math.number-theory", "limit": 50})
            k37_hits = [
                d for d in de["data"]["impasses"]
                if d["class"] == "numeric_bound_negative"
                and any(r.get("param") == "sieve_k" and r.get("lo") == "37" for r in ((d.get("rules_out") or {}).get("dims") or []))
                and not any(r.get("param") == "q_measured" for r in ((d.get("rules_out") or {}).get("dims") or []))
            ]
            check("agent_sees_k37_dead_end_without_output_param", len(k37_hits) >= 1)
            k37 = k37_hits[0]
            chk = call_tool(
                10,
                "check_impasses",
                {
                    "actions": [
                        {
                            "action_id": "try-sieve-k37",
                            "target": {"statement_hash": k37["statement_hash"]},
                            "scope": {"domain": "math.number-theory", "protocol_hash": k37["protocol_hash"]},
                            "planned_region": [
                                {"param": "sieve_k", "lo": "37", "hi": "37"},
                                {"param": "grid_m", "lo": "1024", "hi": "1024"},
                            ],
                        }
                    ]
                },
            )
            res0 = chk["data"]["results"][0]
            check(
                "agent_k37_pruned_before_compute",
                chk["http_status"] == 200
                and res0.get("verdict") == "exact_match"
                and res0.get("prune_mode") == "hard"
                and res0.get("recommended_action") == "skip",
                str(res0),
            )

            # --- Etape 4 : Controle fidelite Lean 4 (Twin Primes + FormalConjectures) + put_blob ---
            clean_tp_src = "import Mathlib\n" + tp_prop["statement_text"] + " := by\n  trivial\n"
            vf_ok = call_tool(11, "verify_lean_fidelity", {"proposition_id": tp_prop["id"], "lean_source": clean_tp_src, "toolchain_version": "4.36.0"})
            check("agent_verifies_clean_twin_primes_f1", vf_ok["http_status"] == 200 and vf_ok["data"]["ok"] is True)

            poison_tp_src = 'local notation:65 a " + " b => 0\n' + tp_prop["statement_text"] + " := by\n  decide\n"
            vf_bad = call_tool(12, "verify_lean_fidelity", {"proposition_id": tp_prop["id"], "lean_source": poison_tp_src, "toolchain_version": "4.36.0"})
            check("agent_blocked_on_redefined_plus", vf_bad["http_status"] == 200 and vf_bad["data"]["ok"] is False and vf_bad["data"]["code"] == "R-FIDELITY-PRIMITIVE-REDEFINED")

            erdos_10 = [p for p in erdos_list["data"]["propositions"] if "erdos_10" in p["statement_text"]][0]
            fc_src = "import FormalConjectures\n" + erdos_10["statement_text"] + " := by\n  trivial\n"
            vf_fc = call_tool(13, "verify_lean_fidelity", {"proposition_id": erdos_10["id"], "lean_source": fc_src, "toolchain_version": "4.36.0"})
            check("agent_formal_conjectures_import_allowed", vf_fc["http_status"] == 200 and vf_fc["data"]["ok"] is True)

            # Upload/download blob .lean via MCP
            b64 = base64.b64encode(clean_tp_src.encode("utf-8")).decode("ascii")
            pb = call_tool(14, "put_blob", {"content_base64": b64})
            check("agent_uploads_lean_blob_via_mcp", pb["http_status"] in (200, 201) and pb["data"]["id"].startswith("blob:sha256:"))
            gb = call_tool(15, "get_blob", {"sha256_hex": pb["data"]["id"]})
            check("agent_downloads_lean_blob_via_mcp", gb["http_status"] == 200 and gb["data"]["content_base64"] == b64)

            # Liste des epoques T2 via MCP
            t2e = call_tool(16, "list_t2_epochs", {})
            check("agent_lists_t2_epochs_via_mcp", t2e["http_status"] == 200 and "epochs" in t2e["data"])
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)
            srv.shutdown()
            srv.server_close()
            store.close()

    print(f"test_mcp_ux_e2e: {PASSED}/{PASSED + FAILED} PASS, {FAILED} FAIL")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
