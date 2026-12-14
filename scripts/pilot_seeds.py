#!/usr/bin/env python3
"""Generateur et chargeur des 42 impasses d'amorcage signees du pilote DiscoverIA (J4 / J7).

Toutes les graines proviennent de depots audites maison (Kepler Circle) et portent
explicitement la mention « origine maison Kepler Circle, jamais certifiee » (F2 en attente).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import tempfile
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from discoveria_core.canon import (  # noqa: E402
    build_signed_batch,
    generate_keypair,
    key_from_seed,
    seal,
    verify_roe,
)
from discoveria_core.mcp_stdio import LocalFleetBackend, load_or_create_fleet_seed  # noqa: E402
from discoveria_core.schemas import get_registry  # noqa: E402
from discoveria_core.store import DiscoverIAStore, utc_now_iso  # noqa: E402
from discoveria_core.xor8 import exact_key, tag64, xor8_query  # noqa: E402

DEFAULT_CATALOG = REPO_ROOT / "manifests" / "pilot-seeds-catalog-2026-12-20.json"
DEFAULT_ERDOS_20 = REPO_ROOT / "manifests" / "formal-conjectures-erdos-20-2026-12-20.json"
PILOT_ALLOWLIST = {
    "math.number-theory",
    "math.formal-conjectures",
    "comp.exact-verifiers",
    "bio.wwpdb-prospective",
    "epi.flusight-prospective",
}


def _h(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def build_seed_objects(
    catalog: dict[str, Any],
    sk: Any,
    kid: str,
    created_at: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Construit (propositions, resultats_impasses, actions_de_controle) conformes roe.v1."""
    now = created_at or utc_now_iso()
    props_by_key: dict[str, dict[str, Any]] = {}
    props_list: list[dict[str, Any]] = []

    for ap in catalog["anchor_propositions"]:
        anchor_id = ap["anchor_id"]
        stmt_hash = _h(f"kepler-circle-house-seed:{anchor_id}:{ap['statement_text']}")
        prop = seal(
            {
                "roe_version": "discoveria.roe/1",
                "kind": "Proposition",
                "created_at": now,
                "author_key": kid,
                "author_identity_ref": None,
                "domain": ap["domain"],
                "license": "CC0-1.0",
                "body": {
                    "proposition_type": ap["proposition_type"],
                    "statement": {
                        "format": ap["statement_format"],
                        "text": ap["statement_text"],
                        "blob": None,
                    },
                    "statement_hash": stmt_hash,
                },
                "edges": [],
            },
            [("fleet", sk, kid)],
        )
        props_by_key[anchor_id] = prop
        props_list.append(prop)

    results_list: list[dict[str, Any]] = []
    check_actions: list[dict[str, Any]] = []

    for seed in catalog["seeds"]:
        anchor = props_by_key[seed["anchor_prop"]]
        stmt_hash = anchor["body"]["statement_hash"]
        domain = seed["domain"]
        scope = {
            "domain": domain,
            "protocol_hash": _h(f"kepler-house-seed-proto:{seed['protocol_tag']}"),
            "dataset_hash": None,
            "environment_hash": _h(f"kepler-house-seed-env:{seed['source_repo']}@{seed['source_commit']}"),
            "code_hash": _h(f"kepler-house-seed-code:{seed['source_commit']}:{seed['source_artifact']}"),
            "decay_fields": [],
        }
        target = {
            "statement_hash": stmt_hash,
            "claim_ref": anchor["id"],
        }
        replay = {
            "container_digest": _h(f"kepler-house-seed-container:{seed['tier']}:no-exec-j7"),
            "argv_hash": _h(f"kepler-house-seed-argv:{seed['seed_id']}"),
            "wall_s_max": 300,
        }

        cls = seed["class"]
        if cls == "numeric_bound_negative":
            rules_out = {
                "kind": "param_region",
                "dims": seed["param_region"],
            }
            imp = {
                "receipt_version": "discoveria.impasse/1",
                "class": "numeric_bound_negative",
                "epistemic_type": seed["epistemic_type"],
                "target": target,
                "scope": scope,
                "replay": replay,
                "objective": seed["objective"],
                "arithmetic_mode": seed["arithmetic_mode"],
                "direction": seed["direction"],
                "threshold": seed["threshold"],
                "certified_bound": seed["certified_bound"],
                "precision_bits": int(seed["precision_bits"]),
                "solver_hash": _h(f"solver:{seed['source_repo']}@{seed['source_commit']}"),
                "certificate": {
                    "id": "blob:" + seed["certificate_sha256"],
                    "size": int(seed["certificate_size"]),
                    "media_type": "application/json",
                },
                "rules_out": rules_out,
            }
        elif cls == "formal_obstruction":
            rules_out = {
                "kind": "statement_predicate",
                "predicate_hash": _h(f"kepler-house-seed-pred:{seed['seed_id']}:{seed['certificate_sha256']}"),
                "formal_system": seed["formal_system"],
            }
            imp = {
                "receipt_version": "discoveria.impasse/1",
                "class": "formal_obstruction",
                "epistemic_type": "deductive",
                "target": target,
                "scope": scope,
                "replay": replay,
                "formal_system": seed["formal_system"],
                "library_commit": seed["library_commit"],
                "assumptions_hash": _h(f"assumptions:{seed['seed_id']}"),
                "certificate_type": seed["certificate_type"],
                "certificate": {
                    "id": "blob:" + seed["certificate_sha256"],
                    "size": int(seed["certificate_size"]),
                    "media_type": "text/plain",
                },
                "axioms_used": list(seed["axioms_used"]),
                "rules_out": rules_out,
            }
        elif cls == "bounded_exhaustion":
            cand_root = _h(f"candidates-root:{seed['seed_id']}:{seed['manifest_sha256']}")
            rules_out = {
                "kind": "finite_manifest",
                "manifest": seed["manifest_sha256"],
                "count": int(seed["total"]),
                "candidates_root": cand_root,
            }
            imp = {
                "receipt_version": "discoveria.impasse/1",
                "class": "bounded_exhaustion",
                "epistemic_type": seed["epistemic_type"],
                "target": target,
                "scope": scope,
                "replay": replay,
                "enumerator_hash": _h(f"enumerator:{seed['source_repo']}@{seed['source_commit']}"),
                "evaluator_hash": _h(f"evaluator:{seed['source_artifact']}"),
                "manifest_hash": seed["manifest_sha256"],
                "candidates_root": cand_root,
                "coverage": {
                    "covered": int(seed["covered"]),
                    "total": int(seed["total"]),
                },
                "rules_out": rules_out,
            }
        else:
            raise ValueError(f"Unsupported seed class: {cls!r}")

        res = seal(
            {
                "roe_version": "discoveria.roe/1",
                "kind": "Result",
                "created_at": now,
                "author_key": kid,
                "author_identity_ref": None,
                "domain": domain,
                "license": "CC0-1.0",
                "body": {
                    "result_type": "impasse",
                    "verification_target": {"tier": seed["tier"]},
                    "impasse": imp,
                    "quantity": None,
                },
                "edges": [{"type": "tests", "to": anchor["id"]}],
            },
            [("fleet", sk, kid)],
        )
        results_list.append(res)
        check_actions.append(
            {
                "action_id": seed["seed_id"].lower(),
                "target": target,
                "scope": scope,
                "planned_region": rules_out,
                "classes": [cls],
            }
        )

    return props_list, results_list, check_actions


def verify_and_load_store(
    catalog: dict[str, Any],
    data_dir: pathlib.Path,
    sk: Any,
    kid: str,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Signe, ingere, construit les paquets xor8 et contre-verifie 100 % des graines + verrou F2."""
    now = created_at or utc_now_iso()
    props, results, actions = build_seed_objects(catalog, sk, kid, created_at=now)
    all_items = props + results

    # 1. Validation schema + signature Ed25519 sur 100 % des objets
    reg = get_registry()
    for obj in all_items:
        ok_sig, sig_err = verify_roe(obj)
        if not ok_sig:
            raise RuntimeError(f"Signature error on {obj['id']}: {sig_err}")
        errs = reg.validate_details("roe.v1", obj)
        if errs:
            raise RuntimeError(f"Schema error on {obj['id']}: {errs}")

    # 2. Ingestion dans DiscoverIAStore avec liste blanche pilote active
    store = DiscoverIAStore(
        data_dir,
        registrar_sk=sk,
        registrar_key_id=kid,
        domain_allowlist=PILOT_ALLOWLIST,
    )
    try:
        batch = build_signed_batch(all_items, sk, kid, "pilot-house-seeds-2026-12-20", now)
        status, resp = store.ingest_signed_batch(batch, kid, "idem-pilot-house-seeds-2026-12-20")
        if status != 200:
            raise RuntimeError(f"Seed batch rejected: status={status} resp={resp}")

        # 3. Construction et verification des paquets xor8 par domaine
        domains = sorted({r["domain"] for r in results})
        packs_summary: dict[str, Any] = {}
        xor8_hits = 0
        for dom in domains:
            mf = store.build_domain_pack(dom, now_iso=now)
            ex_blob = store.get_pack_asset(dom, f"g{mf['generation']}", "exact.xor8")
            if ex_blob is None:
                raise RuntimeError(f"Missing exact.xor8 pack for {dom}")
            dom_results = [r for r in results if r["domain"] == dom]
            dom_hits = 0
            for r in dom_results:
                imp = r["body"]["impasse"]
                ek = exact_key(imp["target"], imp["scope"], imp["rules_out"])
                if xor8_query(ex_blob, tag64(ek)):
                    dom_hits += 1
                    xor8_hits += 1
            packs_summary[dom] = {
                "generation": mf["generation"],
                "impasse_count": len(dom_results),
                "xor8_bytes": len(ex_blob),
                "xor8_hits": dom_hits,
                "pack_manifest_sha256": _h(json.dumps(mf, sort_keys=True)),
            }

        # 4. Controle POST /v1/impasses/check sur 100 % des 42 actions
        chk_status, chk_resp = store.check_impasses(
            {
                "check_version": "discoveria.applicability-request/1",
                "actions": actions,
            }
        )
        if chk_status != 200:
            raise RuntimeError(f"check_impasses failed: {chk_status} {chk_resp}")
        exact_matches = sum(
            1
            for r in chk_resp["results"]
            if r["verdict"] == "exact_match" and r["prune_mode"] == "hard"
        )

        # 5. Controle verrou F2 : AUCUNE proposition maison ne peut etre marquee 'resolved'
        locked_props = 0
        for p in props:
            rst, rbody = store.attempt_resolve_proposition(p["id"])
            if rst == 403 and rbody.get("code") == "R-RESOLVED-LOCKED":
                locked_props += 1
            else:
                raise RuntimeError(f"F2 lock bypass on {p['id']}: {rst} {rbody}")

        by_class: dict[str, int] = {}
        for r in results:
            c = r["body"]["impasse"]["class"]
            by_class[c] = by_class.get(c, 0) + 1

        return {
            "ok": (
                xor8_hits == len(results)
                and exact_matches == len(results)
                and locked_props == len(props)
            ),
            "origin_label": catalog["origin_label"],
            "f2_certified": False,
            "registrar_key_id": kid,
            "batch_items_root": batch["items_root"],
            "propositions_ingested": len(props),
            "impasses_ingested": len(results),
            "impasses_by_class": by_class,
            "xor8_hits": xor8_hits,
            "check_exact_hard_matches": exact_matches,
            "f2_locked_propositions": locked_props,
            "packs": packs_summary,
        }
    finally:
        store.close()


def build_erdos_20_propositions(
    erdos_manifest: dict[str, Any],
    sk: Any,
    kid: str,
    created_at: str | None = None,
) -> list[dict[str, Any]]:
    """Construit les 20 objets Proposition Lean 4 depuis formal-conjectures-erdos-20-2026-12-20.json."""
    now = created_at or utc_now_iso()
    props: list[dict[str, Any]] = []
    for t in erdos_manifest.get("targets", []):
        prop = seal(
            {
                "roe_version": "discoveria.roe/1",
                "kind": "Proposition",
                "created_at": now,
                "author_key": kid,
                "author_identity_ref": None,
                "domain": erdos_manifest.get("domain", "math.formal-conjectures"),
                "license": "CC0-1.0",
                "body": {
                    "proposition_type": "conjecture",
                    "statement": {
                        "format": "lean4",
                        "text": t["statement_preview"],
                        "blob": None,
                    },
                    "statement_hash": t["statement_sha256"],
                },
                "edges": [],
            },
            [("fleet", sk, kid)],
        )
        props.append(prop)
    return props


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Genere, signe et charge les 42 impasses d'amorcage DiscoverIA")
    parser.add_argument("--catalog", default=str(DEFAULT_CATALOG))
    parser.add_argument("--include-erdos-20", action="store_true", help="Ingere aussi les 20 conjectures d'Erdos ouvertes")
    parser.add_argument("--key-file", default=None, help="Cle Ed25519 fondatrice/registrar (ephemere si omise)")
    parser.add_argument("--load-into", default=None, help="Dossier DiscoverIAStore local cible")
    parser.add_argument("--push-api", default=None, help="URL API HTTP distante pour soumettre le lot signe")
    parser.add_argument("--export-receipt", default=None, help="Fichier JSON ou ecrire le recu de verification")
    args = parser.parse_args(argv)

    catalog = json.loads(pathlib.Path(args.catalog).read_text(encoding="utf-8"))
    if args.key_file:
        seed_hex = load_or_create_fleet_seed(pathlib.Path(args.key_file))
        sk, kid, _ = key_from_seed(seed_hex)
    else:
        sk, kid, seed_hex = generate_keypair()

    if args.push_api:
        props, results, _ = build_seed_objects(catalog, sk, kid)
        if args.include_erdos_20 and DEFAULT_ERDOS_20.is_file():
            props = props + build_erdos_20_propositions(
                json.loads(DEFAULT_ERDOS_20.read_text(encoding="utf-8")), sk, kid
            )
        backend = LocalFleetBackend(seed_hex, api_url=args.push_api)
        st, resp = backend.submit_batch(props + results, idem_key="idem-pilot-house-seeds-2026-12-20")
        out = {"ok": st == 200, "api_url": args.push_api, "status": st, "response": resp}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if st == 200 else 1

    if args.load_into:
        receipt = verify_and_load_store(catalog, pathlib.Path(args.load_into), sk, kid)
        if args.include_erdos_20 and DEFAULT_ERDOS_20.is_file():
            erdos_props = build_erdos_20_propositions(
                json.loads(DEFAULT_ERDOS_20.read_text(encoding="utf-8")), sk, kid
            )
            st_store = DiscoverIAStore(pathlib.Path(args.load_into), registrar_sk=sk, registrar_key_id=kid)
            try:
                ebatch = build_signed_batch(erdos_props, sk, kid, "batch-erdos-20-2026-12-20", utc_now_iso())
                st_e, _ = st_store.ingest_signed_batch(ebatch, kid, "idem-erdos-20-2026-12-20")
                receipt["erdos_20_ingested"] = len(erdos_props) if st_e == 200 else 0
            finally:
                st_store.close()
    else:
        with tempfile.TemporaryDirectory(prefix="discoveria-seeds-") as td:
            receipt = verify_and_load_store(catalog, pathlib.Path(td), sk, kid)

    if args.export_receipt:
        ep = pathlib.Path(args.export_receipt)
        ep.parent.mkdir(parents=True, exist_ok=True)
        ep.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(receipt, ensure_ascii=False, indent=2))
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
