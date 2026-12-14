"""Moteur d'applicabilite des recus d'impasse (DR2-02 §3.5 / DR-02)."""

from __future__ import annotations

from fractions import Fraction
from typing import Any

RANK = {
    "exact_match": 3,
    "likely_transfer": 2,
    "context_drift": 1,
    "not_applicable": 0,
}


def region_relation(
    planned: dict[str, Any] | None, rule: dict[str, Any]
) -> tuple[str, int | None]:
    """Retourne (relation, overlap_bp|None) avec relation in contained|partial|disjoint|unknown."""
    if planned is None:
        if rule["kind"] == "statement_predicate":
            return "contained", 10000
        return "unknown", None
    if planned["kind"] != rule["kind"]:
        return "unknown", None
    k = rule["kind"]
    if k == "param_region":
        if len({d["param"] for d in planned["dims"]}) != len(planned["dims"]):
            return "unknown", None
        if len({d["param"] for d in rule["dims"]}) != len(rule["dims"]):
            return "unknown", None
        pd = {d["param"]: d for d in planned["dims"]}
        frac, inside = Fraction(1), True
        for d in rule["dims"]:
            if d["param"] not in pd:
                return "unknown", None
            a = Fraction(pd[d["param"]]["lo"])
            b = Fraction(pd[d["param"]]["hi"])
            c = Fraction(d["lo"])
            e = Fraction(d["hi"])
            if a > b or c > e:
                return "unknown", None
            inter = min(b, e) - max(a, c)
            if inter < 0 or (b == a and not (c <= a <= e)):
                return "disjoint", 0
            if not (a >= c and b <= e):
                inside = False
            frac *= Fraction(1) if b == a else inter / (b - a)
        return ("contained" if inside else "partial"), int(frac * 10000)

    key = {
        "finite_manifest": "manifest",
        "statement_predicate": "predicate_hash",
        "protocol_tuple": "tuple_hash",
    }.get(k)
    if key:
        return ("contained", 10000) if planned[key] == rule[key] else ("unknown", None)

    if k == "effect_interval":
        if planned["estimand"] != rule["estimand"]:
            return "unknown", None
        a, b = Fraction(planned["lo"]), Fraction(planned["hi"])
        c, e = Fraction(rule["lo"]), Fraction(rule["hi"])
        if min(b, e) < max(a, c):
            return "disjoint", 0
        if a >= c and b <= e:
            return "contained", 10000
        return (
            "partial",
            int((min(b, e) - max(a, c)) / (b - a) * 10000) if b != a else 10000,
        )
    return "unknown", None


def applicability(
    action: dict[str, Any], records: list[dict[str, Any]], min_tier: int = 1
) -> dict[str, Any]:
    """Evalue une action proposee contre les enregistrements de detail d'un domaine (D11)."""
    t, sc = action["target"], action["scope"]
    cands = [r for r in records if r["statement_hash"] == t["statement_hash"]]
    out: dict[str, Any] = {
        "action_id": action["action_id"],
        "verdict": "not_applicable",
        "reasons": [],
        "recommended_action": "run",
        "prune_mode": "none",
        "matches": [],
    }
    if not cands:
        out["reasons"] = ["coarse_miss"]
        return out

    best = None
    reasons_all: set[str] = set()
    for r in cands:
        rs = {"statement_equal"}
        if r["status"] == "retracted":
            reasons_all.add("receipt_retracted")
            continue
        if r["tier"] < min_tier:
            reasons_all.add("tier_below_threshold")
            continue
        if action.get("classes") and r["class"] not in action["classes"]:
            continue
        if r["class"] == "execution_failure":
            if not r.get("replayable"):
                reasons_all.add("only_execution_failure")
                continue
            dif = {
                f
                for f in ("protocol_hash", "dataset_hash", "environment_hash", "code_hash")
                if sc.get(f) != r["scope"].get(f)
            }
            v = "exact_match" if not dif else "context_drift"
            rs_f = (
                {"statement_equal", "operational_warning_only"}
                | ({"environment_differs"} if "environment_hash" in dif else set())
                | ({"code_differs"} if "code_hash" in dif else set())
            )
            out["matches"].append(
                {
                    "receipt_id": r["receipt_id"],
                    "class": r["class"],
                    "epistemic_type": r["epistemic_type"],
                    "overlap_bp": None,
                }
            )
            cand_f = (RANK[v], r, v, rs_f, None)
            if best is None or cand_f[0] > best[0]:
                best = cand_f
            continue

        rel, ov = region_relation(action.get("planned_region"), r["rules_out"])
        deductive = r["epistemic_type"] == "deductive"
        diffs = {
            f
            for f in ("protocol_hash", "dataset_hash", "environment_hash", "code_hash")
            if sc.get(f) != r["scope"].get(f)
        }
        if "protocol_hash" not in diffs:
            rs.add("protocol_equal")
        else:
            rs.add("protocol_differs")
        for f, code in (
            ("dataset_hash", "dataset_differs"),
            ("environment_hash", "environment_differs"),
            ("code_hash", "code_differs"),
        ):
            if f in diffs and not (deductive and f != "dataset_hash"):
                rs.add(code)

        eff = diffs - (
            {"dataset_hash", "environment_hash", "code_hash"} if deductive else set()
        )
        decayed = eff & set(r["scope"].get("decay_fields", []))
        if decayed:
            rs.add("decay_field_diverged")

        if rel == "disjoint":
            v = "not_applicable"
            rs.add("region_disjoint")
        elif rel == "contained" and not eff:
            v = "exact_match"
        elif rel == "contained" and eff <= {"environment_hash", "code_hash"} and not decayed:
            v = "likely_transfer"
        else:
            v = "context_drift"

        if rel == "contained":
            rs.add("region_contained")
        elif rel == "partial":
            rs.add("region_partial")
        elif rel == "unknown":
            rs.add("region_unknown")
        if deductive and v == "exact_match":
            rs.add("deductive_certificate")
        if r["status"] == "contested":
            rs.add("receipt_contested")
            if RANK[v] > RANK["context_drift"]:
                v = "context_drift"

        out["matches"].append(
            {
                "receipt_id": r["receipt_id"],
                "class": r["class"],
                "epistemic_type": r["epistemic_type"],
                "overlap_bp": ov,
            }
        )
        cand = (RANK[v], r, v, rs, ov)
        if (
            best is None
            or cand[0] > best[0]
            or (cand[0] == best[0] and (ov or 0) > (best[4] or 0))
        ):
            best = cand

    if best is None:
        out["matches"] = out["matches"][:20]
        out["reasons"] = sorted(reasons_all) or ["coarse_miss"]
        return out

    out["matches"] = out["matches"][:20]
    _, r, v, rs, _ = best
    out["verdict"] = v
    out["reasons"] = sorted(rs | (reasons_all if v == "not_applicable" else set()))
    complete = r["class"] == "bounded_exhaustion" and r["epistemic_type"] == "deductive"
    if r["class"] == "execution_failure":
        out["prune_mode"] = "none"
        out["recommended_action"] = "run_with_warning"
        return out
    if v == "exact_match":
        out["prune_mode"] = (
            "hard"
            if (r["epistemic_type"] == "deductive" or complete) and r["status"] == "active"
            else "soft"
        )
        out["recommended_action"] = "skip"
    elif v == "likely_transfer":
        out["prune_mode"] = "soft"
        out["recommended_action"] = "run_with_warning"
    elif v == "context_drift":
        out["recommended_action"] = (
            "run_delta_only"
            if "region_partial" in rs and best[4] and best[4] > 0
            else "run_with_warning"
        )
    else:
        out["recommended_action"] = "run"
    return out
