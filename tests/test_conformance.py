"""Suite de conformite DiscoverIA V1 (142 vecteurs normatifs DR2-02 §5.3)."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import discoveria_core as D  # noqa: E402
from discoveria_core.store import ingest_batch, lease_claim, lease_progress  # noqa: E402

TESTS_DIR = pathlib.Path(__file__).resolve().parent
REG = D.get_registry()
VAL = REG.validators


def h(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def blob(s: str) -> dict:
    return {
        "id": "blob:sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest(),
        "size": len(s),
        "media_type": "application/octet-stream",
    }


def run_conformance() -> tuple[int, int, list[str]]:
    passed: list[str] = []
    failed: list[str] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        if cond:
            passed.append(name)
        else:
            failed.append(f"{name}: {detail}")

    # RFC 8032 section 7.1 TEST 1 & TEST 2 (cles de test publiques uniquement)
    fleet_seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    human_seed = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
    fsk, fkid, fpub = D.key_from_seed(fleet_seed)
    hsk, hkid, hpub = D.key_from_seed(human_seed)
    check(
        "RFC8032 test1 pubkey",
        fpub.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        fpub.hex(),
    )
    check(
        "RFC8032 test2 pubkey",
        hpub.hex() == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        hpub.hex(),
    )

    def base(kind, body, edges=(), domain="math.number-theory"):
        return {
            "roe_version": "discoveria.roe/1",
            "kind": kind,
            "created_at": "2026-12-12T12:00:00Z",
            "author_key": fkid,
            "author_identity_ref": None,
            "domain": domain,
            "license": "CC0-1.0",
            "body": body,
            "edges": list(edges),
        }

    def scope(**kw):
        return {
            "domain": "math.number-theory",
            "protocol_hash": h("protocol-1"),
            "dataset_hash": None,
            "environment_hash": h("env-1"),
            "code_hash": h("code-1"),
            "decay_fields": [],
            **kw,
        }

    target = {"statement_hash": h("stmt-1"), "claim_ref": None}

    def seal_one(o):
        return D.seal(o, [("fleet", fsk, fkid)])

    def impasse_result(imp, edges=()):
        return seal_one(
            base(
                "Result",
                {
                    "result_type": "impasse",
                    "verification_target": {"tier": "T0"},
                    "impasse": imp,
                    "quantity": None,
                },
                edges,
            )
        )

    P = seal_one(
        base(
            "Proposition",
            {
                "proposition_type": "conjecture",
                "statement": {"format": "lean4", "text": "theorem t : True", "blob": None},
                "statement_hash": target["statement_hash"],
            },
        )
    )
    A = seal_one(
        base(
            "Artifact",
            {
                "artifact_type": "code",
                "blob": blob("code-1"),
                "environment_hash": h("env-1"),
                "swhid": None,
            },
        )
    )
    tests_p = [{"type": "tests", "to": P["id"]}]
    region = {
        "kind": "param_region",
        "dims": [
            {"param": "lr", "lo": "0.001", "hi": "0.1"},
            {"param": "depth", "lo": "2", "hi": "8"},
        ],
    }

    IMP = {
        "formal_obstruction": {
            "receipt_version": "discoveria.impasse/1",
            "class": "formal_obstruction",
            "epistemic_type": "deductive",
            "target": target,
            "scope": scope(dataset_hash=None),
            "replay": {
                "container_digest": h("lean-container"),
                "argv_hash": h("lake build"),
                "wall_s_max": 600,
            },
            "formal_system": "lean4",
            "library_commit": "a" * 40,
            "assumptions_hash": h("assumptions-1"),
            "certificate_type": "kernel_proof_term",
            "certificate": blob("proof-term"),
            "axioms_used": ["propext", "Quot.sound"],
            "rules_out": {
                "kind": "statement_predicate",
                "predicate_hash": h("pred-1"),
                "formal_system": "lean4",
            },
        },
        "bounded_exhaustion": {
            "receipt_version": "discoveria.impasse/1",
            "class": "bounded_exhaustion",
            "epistemic_type": "deductive",
            "target": target,
            "scope": scope(),
            "replay": {
                "container_digest": h("py-container"),
                "argv_hash": h("python enum.py"),
                "wall_s_max": 3600,
            },
            "enumerator_hash": h("enum"),
            "evaluator_hash": h("eval"),
            "manifest_hash": h("manifest"),
            "candidates_root": h("root"),
            "coverage": {"covered": 1000000, "total": 1000000},
            "rules_out": {
                "kind": "finite_manifest",
                "manifest": h("manifest"),
                "count": 1000000,
                "candidates_root": h("root"),
            },
        },
        "empirical_null": {
            "receipt_version": "discoveria.impasse/1",
            "class": "empirical_null",
            "epistemic_type": "empirical",
            "target": target,
            "scope": scope(dataset_hash=h("data-1")),
            "replay": None,
            "estimand": "mean-diff-accuracy",
            "preregistered": True,
            "prereg_hash": h("prereg"),
            "sample_size": 4000,
            "seeds": [1, 2, 3],
            "power_bp": 9000,
            "sesoi": "0.02",
            "equivalence_bounds": {"lo": "-0.02", "hi": "0.02"},
            "interval": {"level_bp": 9500, "lo": "-0.011", "hi": "0.009"},
            "decision": "equivalent_within_sesoi",
            "multiplicity_policy": "holm",
            "exclusions_hash": None,
            "raw_data": blob("raw"),
            "analysis_hash": h("analysis"),
            "replay_hash": h("replay"),
            "rules_out": region,
        },
        "failed_replication": {
            "receipt_version": "discoveria.impasse/1",
            "class": "failed_replication",
            "epistemic_type": "empirical",
            "target": target,
            "scope": scope(dataset_hash=h("data-2")),
            "replay": None,
            "target_claim": P["id"],
            "original_effect": {
                "estimand": "accuracy-gain",
                "value": "0.12",
                "lo": "0.08",
                "hi": "0.16",
            },
            "replication_effect": {"value": "0.01", "lo": "-0.03", "hi": "0.05"},
            "protocol_diff_hash": h("diff"),
            "independent_data_hash": h("data-2"),
            "materials_env_hash": h("env-2"),
            "outcome": "not_replicated",
            "rules_out": {
                "kind": "effect_interval",
                "estimand": "accuracy-gain",
                "lo": "0.08",
                "hi": "0.16",
            },
        },
        "negative_experiment": {
            "receipt_version": "discoveria.impasse/1",
            "class": "negative_experiment",
            "epistemic_type": "empirical",
            "target": target,
            "scope": scope(),
            "replay": None,
            "inputs_hash": h("in"),
            "conditions_hash": h("cond"),
            "setup_hash": h("setup"),
            "observation_hash": h("obs"),
            "outcome_code": "no_effect_observed",
            "instrument_hashes": [h("inst-1")],
            "lot_hashes": [h("lot-1")],
            "rules_out": {"kind": "protocol_tuple", "tuple_hash": h("tuple")},
        },
        "execution_failure": {
            "receipt_version": "discoveria.impasse/1",
            "class": "execution_failure",
            "epistemic_type": "none",
            "target": target,
            "scope": scope(),
            "replay": None,
            "failure_code": "oom",
            "resource_limit": {"kind": "memory_mb", "value": 8192},
            "exit_code": 137,
            "environment_hash": h("env-1"),
            "scientific_evidence": False,
        },
    }

    V = {"Proposition": P, "Artifact": A}
    for c, imp in IMP.items():
        V["Result." + c] = impasse_result(
            imp,
            tests_p if c != "failed_replication" else tests_p + [{"type": "derives_from", "to": A["id"]}],
        )
    V["Assessment"] = seal_one(
        base(
            "Assessment",
            {
                "assessment_type": "proof_check",
                "axes": {"review": "R1", "tier": "T0"},
                "property_checked": "kernel_accepts",
                "verdict": "pass",
                "relation": None,
                "verifier": {
                    "recipe_hash": h("recipe"),
                    "container_digest": h("lean-container"),
                    "model_family": None,
                },
                "answer_code": "KERNEL_ACCEPTS_OBSTRUCTION",
                "replay_hash": h("replay-1"),
                "rationale": None,
            },
            [{"type": "verifies", "to": V["Result.formal_obstruction"]["id"]}],
        )
    )
    V["Plan"] = seal_one(
        base(
            "Plan",
            {"plan_type": "experiment_plan", "non_authoritative": True, "blob": blob("plan")},
            [{"type": "requires", "to": P["id"]}],
        )
    )

    # Vecteurs fixes DR2-02 §5.3
    check(
        "fixed-vector Proposition id",
        P["id"] == "roe:sha256:24321f4103ddafa60d4f9710c9d679c0280c4e924d86e6eebcdb42379b65789c",
        P["id"],
    )
    check(
        "fixed-vector Proposition sig",
        P["signatures"][0]["sig"]
        == "MqenutJJcDl3xg0NSZjXriA6zcMoFy2BTgUE-Pg33ciaZqguVNeoZs1v5VgkuF-SFZk3c6_NubwTuqi5HJjzCA",
        P["signatures"][0]["sig"],
    )

    # Schema positifs (30)
    for n, o in V.items():
        errs = list(VAL["roe.v1"].iter_errors(o))
        check(f"schema-ok {n}", not errs, str([e.message[:120] for e in errs[:2]]))
        ok, code = D.verify_roe(o)
        check(f"signature-ok {n}", ok, str(code))
        check(f"id-stable {n}", D.roe_id(o) == o["id"])

    # Codes barrieres theoriques V1 (Vague 11 A2 : formal_obstruction + certificate_type dedie)
    for bcode in ("barrier_relativization", "barrier_natural_proofs", "barrier_algebrization", "other_structured"):
        bimp = copy.deepcopy(IMP["formal_obstruction"])
        bimp["certificate_type"] = bcode
        bobj = impasse_result(bimp, tests_p)
        errs = list(VAL["roe.v1"].iter_errors(bobj))
        ok_b, code_b = D.verify_roe(bobj)
        check(f"barrier-code-ok {bcode}", (not errs) and ok_b and D.check_impasse_gate(bobj, D.V1_ENABLED) is None, f"{errs[:1]} {code_b}")

    # Schema negatifs (19)
    def mut(k, fn):
        o = copy.deepcopy(V[k])
        fn(o)
        return o

    NEG = {
        "N-01": mut("Result.empirical_null", lambda o: o["body"]["impasse"].__setitem__("comment", "pas d'effet")),
        "N-02": mut("Result.execution_failure", lambda o: o["body"]["impasse"].__setitem__("rules_out", region)),
        "N-03": mut("Result.formal_obstruction", lambda o: o["body"]["impasse"].__setitem__("axioms_used", ["sorryAx"])),
        "N-04": mut("Assessment", lambda o: o["body"]["axes"].__setitem__("tier", "R1")),
        "N-05": mut("Assessment", lambda o: o.__setitem__("level", "R1-T0")),
        "N-06": mut("Result.empirical_null", lambda o: o["body"]["impasse"].__setitem__("sample_size", 10.5)),
        "N-07": mut("Result.empirical_null", lambda o: o["body"]["impasse"].__setitem__("p_value", "0.4")),
        "N-08": mut("Result.empirical_null", lambda o: o["body"].__setitem__("axes", {"review": "R1", "tier": "T0"})),
        "N-09": mut("Result.formal_obstruction", lambda o: o["body"]["impasse"].__setitem__("timed_out", True)),
        "N-10": mut("Plan", lambda o: o["edges"].append({"type": "related_to", "to": P["id"]})),
        "N-13": mut("Proposition", lambda o: o["signatures"][0].__setitem__("role", "registrar")),
        "N-14": mut("Proposition", lambda o: o.__setitem__("status", "verified")),
        "N-16": mut("Result.empirical_null", lambda o: o["body"]["impasse"].__setitem__("epistemic_type", "deductive")),
        "N-17": mut("Plan", lambda o: o["body"].__setitem__("non_authoritative", False)),
        "N-18": mut("Proposition", lambda o: o.__setitem__("license", "All-Rights-Reserved")),
        "N-19": mut("Result.empirical_null", lambda o: o["body"]["impasse"].__setitem__("sesoi", "2e-2")),
        "N-20": mut("Result.empirical_null", lambda o: o["body"]["impasse"].__setitem__("sesoi", "0.10")),
        "N-21": mut("Result.empirical_null", lambda o: o["body"]["impasse"].__setitem__("sesoi", "-0")),
        "N-22": mut("Result.empirical_null", lambda o: o["body"]["impasse"].__setitem__("sesoi", "+0.2")),
    }
    for n, o in NEG.items():
        check(f"schema-rejette {n}", any(VAL["roe.v1"].iter_errors(o)))

    # Batch (4 + fixed sig vector)
    B3 = D.build_signed_batch(
        [P, A, V["Result.formal_obstruction"]],
        fsk,
        fkid,
        "bench-0001-abcdefgh",
        "2026-12-12T12:00:01Z",
    )
    check(
        "fixed-vector batch3 sig",
        B3["signature"]
        == "jLcKw1tZrq2OCUERrrxqjbq8U-ldpetXzrltE2yPEE2SKyMLoU09tWrBaeoEtOudWBwIJ5KUzHH35LI3IbQHDg",
        B3["signature"],
    )
    check("batch-ok 3 items", not list(VAL["batch.v1"].iter_errors(B3)))
    check("batch-rejette 0 item", any(VAL["batch.v1"].iter_errors({**B3, "items": [], "count": 0})))
    check("batch-rejette 1001 items", any(VAL["batch.v1"].iter_errors({**B3, "items": [P] * 1001, "count": 1001})))
    check("batch-accepte 1000 items", not list(VAL["batch.v1"].iter_errors({**B3, "items": [P] * 1000, "count": 1000})))

    # JCS / canon/1 parity
    check("JCS tri UTF-16", D.jcs({"\ue000": 1, "\U0001F600": 2}) == '{"\U0001F600":2,"\ue000":1}')
    check("JCS ordre independant", D.jcs({"b": 1, "a": 2}) == D.jcs({"a": 2, "b": 1}) == '{"a":2,"b":1}')
    for bad, why in ((1.5, "float"), (2**53, "int>2^53-1"), ("\ud800", "lone-surrogate")):
        try:
            D.jcs({"x": bad})
            check(f"JCS rejette {why}", False)
        except (ValueError, TypeError):
            check(f"JCS rejette {why}", True)
    check("JCS controles", D.jcs("a/b\u0001\n\u007f") == '"a/b\\u0001\\n\u007f"')

    with tempfile.TemporaryDirectory() as td:
        td_path = pathlib.Path(td)
        tv = [
            {"\ue000": 1, "\U0001F600": 2},
            {"b": [1, 2, {"z": None, "a": True}], "a": "x\u0001\n\"\\/\u007fé€\U0001F600"},
            V["Proposition"]["body"],
            V["Result.empirical_null"]["body"],
            D.signable(V["Result.formal_obstruction"]),
        ]
        cin = td_path / "canon_in.json"
        cin.write_text(json.dumps([[json.dumps(x, ensure_ascii=False), D.jcs(x)] for x in tv], ensure_ascii=False), encoding="utf-8")
        mr_dir = pathlib.Path(os.environ["MATH_RECEIPTS_DIR"]) if os.environ.get("MATH_RECEIPTS_DIR") else (ROOT.parent / "math-receipts")
        validator_mjs = mr_dir / "scripts" / "validate_receipt.mjs"
        if validator_mjs.exists() and shutil.which("node"):
            node = subprocess.run(["node", str(TESTS_DIR / "canon_check.mjs"), str(cin), str(validator_mjs)], capture_output=True, text=True)
            check("canon/1 parity with math-receipts", node.returncode == 0 and "ALL_EQUAL" in node.stdout, node.stdout + node.stderr)
        else:
            check(
                "canon/2 standalone JCS round-trip & UTF-16 key order",
                all(json.loads(D.jcs(x)) == x for x in tv) and D.jcs({"\ue000": 1, "\U0001F600": 2}) == '{"\U0001F600":2,"\ue000":1}',
            )

        # Signatures / Ed25519 strict
        t = copy.deepcopy(P)
        t["body"]["proposition_type"] = "lemma"
        check("tamper body -> id_mismatch", D.verify_roe(t) == (False, "id_mismatch"))
        t2 = copy.deepcopy(t)
        t2["id"] = D.roe_id(t2)
        check("tamper body + recompute id -> bad_signature", D.verify_roe(t2) == (False, "bad_signature"))
        t3 = copy.deepcopy(P)
        t3["signatures"][0]["sig"] = D.b64u(bytes(64))
        check("zero sig -> bad_signature", D.verify_roe(t3) == (False, "bad_signature"))
        co = D.seal(D.signable(P), [("fleet", fsk, fkid), ("human_delegate", hsk, hkid)])
        check("co-signature preserves id", co["id"] == P["id"] and D.verify_roe(co)[0])
        check("ed25519 deterministic", P["signatures"][0]["sig"] == seal_one(D.signable(P))["signatures"][0]["sig"])

        sg = D.unb64u(P["signatures"][0]["sig"])
        S = int.from_bytes(sg[32:], "little")
        t4 = copy.deepcopy(P)
        t4["signatures"][0]["sig"] = D.b64u(sg[:32] + (S + D.L_ORDER).to_bytes(32, "little"))
        check("Ed25519 S+L rejected", D.verify_roe(t4) == (False, "sig_not_canonical"))
        t5 = copy.deepcopy(P)
        t5["signatures"][0]["sig"] = D.b64u(b"\xff" * 31 + b"\x7f" + sg[32:])
        check("Ed25519 non-canonical R rejected", D.verify_roe(t5) == (False, "sig_not_canonical"))
        t6 = copy.deepcopy(P)
        badpk = b"\xff" * 31 + b"\x7f"
        t6["author_key"] = "ed25519:" + D.b64u(badpk)
        t6["signatures"][0]["key_id"] = t6["author_key"]
        t6["id"] = D.roe_id(t6)
        check("Ed25519 non-canonical pk rejected", D.verify_roe(t6) == (False, "sig_not_canonical"))
        check("Ed25519 63-byte sig rejected", not D.strict_ed25519_encoding(fpub, sg[:63]))

        # Edges & impasse semantics
        kinds = {P["id"]: "Proposition", A["id"]: "Artifact", V["Result.formal_obstruction"]["id"]: "Result"}
        check("edge Result->Proposition tests ok", D.check_edges(V["Result.formal_obstruction"], kinds) is None)
        bad_e = copy.deepcopy(V["Plan"])
        bad_e["edges"] = [{"type": "supports", "to": P["id"]}]
        check("edge Plan supports forbidden", D.check_edges(bad_e, kinds) == "edge_kind_forbidden")
        bad_e = copy.deepcopy(P)
        bad_e["edges"] = [{"type": "supersedes", "to": A["id"]}]
        check("edge supersedes cross-kind forbidden", D.check_edges(bad_e, kinds) == "edge_kind_forbidden")
        bad_e = copy.deepcopy(P)
        bad_e["edges"] = [{"type": "derives_from", "to": "roe:sha256:" + "0" * 64}]
        check("edge unknown target forbidden", D.check_edges(bad_e, kinds) == "edge_target_unknown")

        imp_b = copy.deepcopy(IMP["bounded_exhaustion"])
        imp_b["coverage"]["covered"] = 10
        check("partial bounded deductive rejected", D.check_impasse_semantics(imp_b) == "epistemic_type_coverage_mismatch")
        imp_b["epistemic_type"] = "empirical"
        check("partial bounded empirical ok", D.check_impasse_semantics(imp_b) is None)
        imp_n = copy.deepcopy(IMP["empirical_null"])
        imp_n["interval"]["hi"] = "0.05"
        check("empirical_null out of bounds rejected", D.check_impasse_semantics(imp_n) == "interval_not_within_equivalence_bounds")
        imp_n = copy.deepcopy(IMP["empirical_null"])
        imp_n["power_bp"] = 5000
        check("empirical_null low power rejected", D.check_impasse_semantics(imp_n) == "power_below_policy")
        imp_f = copy.deepcopy(IMP["failed_replication"])
        imp_f["replication_effect"] = {"value": "0.1", "lo": "0.05", "hi": "0.15"}
        check("failed_replication contradicts interval", D.check_impasse_semantics(imp_f) == "outcome_contradicts_interval")

        # Xor8 exact fixed vector (79 bytes, sha256 24c2426b...f0af)
        tkeys = [D.tag64("sha256:" + hashlib.sha256(f"dia-test-key-{i}".encode()).hexdigest()) for i in range(16)]
        seed, bl, bv, _ = D.build_xor8(np.array(tkeys, dtype=np.uint64))
        buf = D.serialize_xor8(seed, 16, bl, bv)
        seed2, bl2, bv2, _ = D.build_xor8(np.array(tkeys[::-1], dtype=np.uint64))
        buf2 = D.serialize_xor8(seed2, 16, bl2, bv2)
        check("xor8-dia1 deterministic", buf == buf2)
        check(
            "xor8-dia1 fixed sha256 vector",
            len(buf) == 79 and hashlib.sha256(buf).hexdigest() == "24c2426b7a9086a68ad530c5012b5458189b4ad45a56d0dca5c566b0f8a3f0af",
            hashlib.sha256(buf).hexdigest(),
        )
        check("xor8-dia1 0 FN", all(D.xor8_query(buf, k) for k in tkeys))
        negs = [D.tag64("sha256:" + hashlib.sha256(f"absent-{i}".encode()).hexdigest()) for i in range(500)]
        check(
            "xor8-dia1 scalar == numpy",
            all(D.xor8_query(buf, k) == bool(D.query_xor8_np(np.array([k], dtype=np.uint64), seed, bl, bv)[0]) for k in negs),
        )

        # Merkle RFC 6962 fixed root aa89eef9...
        leaves = sorted(hashlib.sha256(f"receipt-{i}".encode()).digest() for i in range(7))
        root = D.mth(leaves)
        path3 = D.merkle_path(leaves, 3)
        check("merkle fixed root", root.hex() == "aa89eef994ac7640e5fc39ed740621adde8e5b633a0a0b7a81e9bd76e5b65da1", root.hex())
        check("merkle inclusion 3/7", D.verify_inclusion(leaves[3], 3, 7, path3, root))
        check("merkle tampered leaf rejected", not D.verify_inclusion(leaves[4], 3, 7, path3, root))
        check("merkle 1 leaf", D.mth(leaves[:1]) == hashlib.sha256(b"\x00" + leaves[0]).digest())
        L1000 = [hashlib.sha256(bytes([i % 256, i // 256])).digest() for i in range(1000)]
        r1000 = D.mth(L1000)
        check(
            "merkle all inclusions n=7 & n=1000",
            all(D.verify_inclusion(leaves[i], i, 7, D.merkle_path(leaves, i), root) for i in range(7))
            and all(D.verify_inclusion(L1000[i], i, 1000, D.merkle_path(L1000, i), r1000) for i in (0, 1, 499, 500, 998, 999)),
        )

        # HRW fixed vector w0a, wfb, wd6 + churn
        wk = hashlib.sha256(b"work-1").digest()
        rank = D.hrw_rank(wk, [f"w{i:02x}" for i in range(256)])
        check("HRW fixed top3", rank[:3] == ["w0a", "wfb", "wd6"], str(rank[:3]))
        c10 = [f"c{i}" for i in range(10)]
        hkeys = [hashlib.sha256(f"k{i}".encode()).digest() for i in range(5000)]
        own1 = [D.hrw_rank(k, c10)[0] for k in hkeys]
        own2 = [D.hrw_rank(k, [c for c in c10 if c != "c3"])[0] for k in hkeys]
        check("HRW minimal churn", sum(a != b for a, b in zip(own1, own2)) == sum(a == "c3" for a in own1))

        # Applicability A1..A14
        def rec(rid, cls, ep, status, tier, sc, rules_out, stmt="stmt-1"):
            return {
                "receipt_id": "roe:sha256:" + hashlib.sha256(rid.encode()).hexdigest(),
                "class": cls,
                "epistemic_type": ep,
                "status": status,
                "tier": tier,
                "statement_hash": h(stmt),
                "scope": sc,
                "rules_out": rules_out,
            }

        s_emp = scope(dataset_hash=h("data-1"))
        recs = [
            rec("emp", "empirical_null", "empirical", "active", 2, s_emp, region),
            rec("emp-decay", "empirical_null", "empirical", "active", 2, {**s_emp, "decay_fields": ["environment_hash"]}, region, stmt="stmt-decay"),
            rec("ded", "formal_obstruction", "deductive", "active", 3, scope(protocol_hash=h("assumptions-1")), {"kind": "statement_predicate", "predicate_hash": h("pred-1"), "formal_system": "lean4"}, stmt="stmt-ded"),
            rec("exf", "execution_failure", "none", "active", 1, scope(), None, stmt="stmt-exf"),
            {**rec("exr", "execution_failure", "none", "active", 1, scope(), None, stmt="stmt-exr"), "replayable": True},
            rec("cont", "empirical_null", "empirical", "contested", 2, s_emp, region, stmt="stmt-cont"),
            rec("retr", "empirical_null", "empirical", "retracted", 2, s_emp, region, stmt="stmt-retr"),
        ]

        def rg(lr, dp=("3", "6")):
            return {"kind": "param_region", "dims": [{"param": "lr", "lo": lr[0], "hi": lr[1]}, {"param": "depth", "lo": dp[0], "hi": dp[1]}]}

        def act(stmt, sc, reg):
            return {"action_id": "act-1", "target": {"statement_hash": h(stmt), "claim_ref": None}, "scope": sc, "planned_region": reg}

        cases = [
            ("A1", act("stmt-1", s_emp, rg(("0.01", "0.05"))), "exact_match", "soft", "skip"),
            ("A2", act("stmt-1", {**s_emp, "environment_hash": h("env-2")}, rg(("0.01", "0.05"))), "likely_transfer", "soft", "run_with_warning"),
            ("A3", act("stmt-decay", {**s_emp, "environment_hash": h("env-2")}, rg(("0.01", "0.05"))), "context_drift", "none", "run_with_warning"),
            ("A4", act("stmt-1", {**s_emp, "dataset_hash": h("data-2")}, rg(("0.01", "0.05"))), "context_drift", "none", "run_with_warning"),
            ("A5", act("stmt-1", s_emp, rg(("0.05", "0.2"))), "context_drift", "none", "run_delta_only"),
            ("A6", act("stmt-zzz", s_emp, rg(("0.01", "0.05"))), "not_applicable", "none", "run"),
            ("A7", act("stmt-1", s_emp, rg(("0.2", "0.5"))), "not_applicable", "none", "run"),
            ("A8", act("stmt-ded", scope(protocol_hash=h("assumptions-1"), environment_hash=h("env-9")), None), "exact_match", "hard", "skip"),
            ("A13", act("stmt-exr", scope(), None), "exact_match", "none", "run_with_warning"),
            ("A14", act("stmt-exr", scope(environment_hash=h("env-9")), None), "context_drift", "none", "run_with_warning"),
            ("A9", act("stmt-exf", scope(), None), "not_applicable", "none", "run"),
            ("A10", act("stmt-cont", s_emp, rg(("0.01", "0.05"))), "context_drift", "none", "run_with_warning"),
            ("A11", act("stmt-retr", s_emp, rg(("0.01", "0.05"))), "not_applicable", "none", "run"),
            ("A12", act("stmt-ded", scope(protocol_hash=h("assumptions-2")), None), "context_drift", "none", "run_with_warning"),
        ]
        for cname, a_in, v_exp, pm_exp, ra_exp in cases:
            out = D.applicability(a_in, recs)
            check(f"applicability {cname}", (out["verdict"], out["prune_mode"], out["recommended_action"]) == (v_exp, pm_exp, ra_exp), str(out))
            resp_doc = {"check_version": "discoveria.applicability-response/1", "pack_generation": 1, "results": [out]}
            check(f"applicability schema {cname}", not list(VAL["applicability.v1"].iter_errors(resp_doc)))
        r5 = D.applicability(cases[4][1], recs)
        check("A5 overlap_bp == 3333", r5["matches"][0]["overlap_bp"] == 3333, str(r5["matches"]))
        req_doc = {
            "check_version": "discoveria.applicability-request/1",
            "actions": [{"action_id": "act-1", "target": target, "scope": scope(), "planned_region": region, "classes": ["empirical_null"]}],
        }
        check("applicability request schema", not list(VAL["applicability.v1"].iter_errors(req_doc)))

        # SQLite WAL, idempotence, V1 profile, 8-writer concurrency
        db = D.open_db(td_path / "t.db")
        check("SQLite WAL", db.execute("PRAGMA journal_mode").fetchone()[0] == "wal")
        seq_items = [P, A, *[V[k] for k in V if k.startswith("Result.")], V["Assessment"], V["Plan"]]
        _, resp0 = ingest_batch(db, "human:1", "z" * 64, [V["Result.empirical_null"]], "2026-12-12T12:00:01Z")
        check("V1 gate rejects empirical_null", resp0["results"][0]["code"] == "class_not_enabled" and db.execute("SELECT count(*) FROM objects").fetchone()[0] == 0)
        db.execute("DELETE FROM batches")
        cd, resp = ingest_batch(db, "human:1", "k" * 64, seq_items, "2026-12-12T12:00:02Z", enabled=D.ALL_CLASSES)
        check("batch 10 objects accepted", cd == 200 and all(r["status"] == "accepted" for r in resp["results"]), str(resp))
        n1 = db.execute("SELECT count(*) FROM objects").fetchone()[0]
        cd2, resp2 = ingest_batch(db, "human:1", "k" * 64, seq_items, "2026-12-12T12:00:09Z", enabled=D.ALL_CLASSES)
        check("idempotent replay", cd2 == 200 and resp2 == resp and db.execute("SELECT count(*) FROM objects").fetchone()[0] == n1)
        cd3, resp3 = ingest_batch(db, "human:1", "k" * 64, seq_items[:3], "2026-12-12T12:00:10Z", enabled=D.ALL_CLASSES)
        check("idempotency key reuse 422", cd3 == 422 and resp3["code"] == "idempotency_key_reuse")
        _, resp4 = ingest_batch(db, "human:1", "j" * 64, seq_items, "2026-12-12T12:00:11Z", enabled=D.ALL_CLASSES)
        check("new key duplicate 0 writes", all(r["status"] == "duplicate" for r in resp4["results"]) and db.execute("SELECT count(*) FROM objects").fetchone()[0] == n1)
        check(
            "impasse_index excludes non-replayable execution_failure",
            db.execute("SELECT count(*) FROM impasse_index").fetchone()[0] == 5
            and db.execute("SELECT count(*) FROM impasse_index WHERE class='execution_failure'").fetchone()[0] == 0,
        )
        bad_obj = copy.deepcopy(P)
        bad_obj["body"]["proposition_type"] = "lemma"
        _, resp5 = ingest_batch(db, "human:1", "m" * 64, [bad_obj], "2026-12-12T12:00:12Z")
        check("tampered object rejected in batch", resp5["results"][0]["code"] == "id_mismatch")
        check("shard seq format", resp["results"][0]["seq"].startswith("s"))
        db.close()

        # 8 concurrent writers (8,010 objects)
        def mk_obj(i, tag):
            return seal_one(
                base(
                    "Proposition",
                    {
                        "proposition_type": "claim",
                        "statement": {"format": "plain", "text": f"{tag}-{i}", "blob": None},
                        "statement_hash": h(f"{tag}-{i}"),
                    },
                )
            )

        shared = [mk_obj(i, "shared") for i in range(10)]
        threads, batches, per = 8, 25, 40
        errs, lock = [], threading.Lock()
        D.open_db(td_path / "c.db").close()

        def worker(tid):
            c = D.open_db(td_path / "c.db")
            try:
                for b in range(batches):
                    its = [mk_obj(tid * 100000 + b * 100 + i, "w") for i in range(per)] + (shared if b == 0 else [])
                    code_w, _ = ingest_batch(c, f"human:{tid}", f"{tid:02d}{b:02d}".ljust(64, "0"), its, "2026-12-12T12:01:00Z")
                    assert code_w == 200
            except Exception as exc:
                with lock:
                    errs.append(repr(exc))
            finally:
                c.close()

        ths = [threading.Thread(target=worker, args=(t,)) for t in range(threads)]
        for x in ths:
            x.start()
        for x in ths:
            x.join()
        cdb = D.open_db(td_path / "c.db")
        cnt = cdb.execute("SELECT count(*) FROM objects").fetchone()[0]
        dups = cdb.execute("SELECT count(*) FROM (SELECT shard, seq FROM objects GROUP BY shard, seq HAVING count(*) > 1)").fetchone()[0]
        gaps = cdb.execute("SELECT count(*) FROM (SELECT shard, max(seq) m, count(*) c FROM objects GROUP BY shard) WHERE m != c").fetchone()[0]
        check("8 writers 8010 objects 0 loss", cnt == threads * batches * per + 10 and not errs, f"{cnt} {errs[:2]}")
        check("shard seq gapless & unique", dups == 0 and gaps == 0, f"dups={dups} gaps={gaps}")
        cdb.close()

        # Leases + 16-thread contention
        db2 = D.open_db(td_path / "l.db")
        W = D.sha256_hex(b"work-1")
        T0 = 1_000_000
        r0 = lease_claim(db2, W, "w1a", "A", "frontier", 3600, T0)
        check("lease soft 201", r0[0] == 201 and r0[1]["state"] == "soft")
        check("lease idempotent 200", lease_claim(db2, W, "w1a", "A", "frontier", 3600, T0 + 1)[0] == 200)
        check("lease same model_class 409", lease_claim(db2, W, "w1a", "B", "frontier", 600, T0 + 1)[1].get("code") == "capability_class_taken")
        rb = lease_claim(db2, W, "w1a", "B", "local-8b", 600, T0 + 1)
        rc = lease_claim(db2, W, "w1a", "C", "hpc", 600, T0 + 1)
        rd = lease_claim(db2, W, "w1a", "D", "other", 600, T0 + 1)
        check("lease max 3 soft", rb[0] == 201 and rc[0] == 201 and rd[1].get("code") == "soft_limit")
        pa = lease_progress(db2, r0[1]["lease_id"], "A", D.sha256_hex(b"p1"), T0 + 30)
        check("lease hard promotion", pa[0] == 200 and pa[1]["state"] == "hard" and pa[1]["expires_at"] == T0 + 930)
        check("lease drops sibling softs", lease_progress(db2, rb[1]["lease_id"], "B", D.sha256_hex(b"q"), T0 + 31)[0] == 410)
        check("lease duplicate progress 422", lease_progress(db2, r0[1]["lease_id"], "A", D.sha256_hex(b"p1"), T0 + 40)[1].get("code") == "progress_not_new")
        check("lease held 409", lease_claim(db2, W, "w1a", "E", "frontier", 600, T0 + 100)[1].get("code") == "work_held")
        check("lease reclaimable after expiry", lease_claim(db2, W, "w1a", "E", "frontier", 600, T0 + 931)[0] == 201)

        W2 = D.sha256_hex(b"work-2")
        res_c: list[int] = []
        cl_lock = threading.Lock()

        def claimer(i):
            c = D.open_db(td_path / "l.db")
            try:
                st, _ = lease_claim(c, W2, "w1b", f"H{i}", f"class{i}", 600, T0)
                with cl_lock:
                    res_c.append(st)
            finally:
                c.close()

        ths = [threading.Thread(target=claimer, args=(i,)) for i in range(16)]
        for x in ths:
            x.start()
        for x in ths:
            x.join()
        check("lease 16 threads -> 3 soft", res_c.count(201) == 3 and res_c.count(409) == 13, str(sorted(res_c)))
        ids = db2.execute("SELECT lease_id, holder_key FROM leases WHERE work_key=?", (W2,)).fetchall()
        hard_r: list[int] = []

        def prog(lh):
            lid, holder = lh
            c = D.open_db(td_path / "l.db")
            try:
                st, _ = lease_progress(c, lid, holder, D.sha256_hex(lid.encode()), T0 + 5)
                with cl_lock:
                    hard_r.append(st)
            finally:
                c.close()

        ths = [threading.Thread(target=prog, args=(l,)) for l in ids]
        for x in ths:
            x.start()
        for x in ths:
            x.join()
        check(
            "lease 3 concurrent progress -> 1 hard",
            db2.execute("SELECT count(*) FROM leases WHERE work_key=? AND state='hard'", (W2,)).fetchone()[0] == 1
            and hard_r.count(200) == 1,
        )
        db2.close()

        # 1000-object batch ingest
        db3 = D.open_db(td_path / "b.db")
        objs1k = [mk_obj(10_000_000 + i, "bench") for i in range(1000)]
        cd1k, rs1k = ingest_batch(db3, "human:b", "b" * 64, objs1k, "2026-12-12T12:02:00Z")
        check("batch 1000 objects accepted", cd1k == 200 and all(x["status"] == "accepted" for x in rs1k["results"]))
        db3.close()

    return len(passed), len(failed), failed


if __name__ == "__main__":
    t0 = time.perf_counter()
    p, f, errs = run_conformance()
    dt = round(time.perf_counter() - t0, 2)
    print(f"CONFORMANCE: PASS={p} FAIL={f} ({dt}s)")
    for e in errs:
        print(" - FAIL:", e)
    raise SystemExit(0 if f == 0 else 1)
