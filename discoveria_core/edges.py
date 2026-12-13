"""Matrice d'aretes (5 noeuds x 8 aretes), semantique des recus d'impasse et verrou serveur F2/resolu."""

from __future__ import annotations

import re
from fractions import Fraction
from typing import Any

from .canon import is_canonical_hybrid_int, is_strict_num_str, parse_exact_int

ALL_KINDS = {"Proposition", "Artifact", "Result", "Assessment", "Plan"}

EDGE_RULES: dict[str, tuple[set[str] | str, set[str] | str]] = {
    "requires": ({"Proposition", "Artifact", "Plan"}, {"Proposition", "Artifact"}),
    "supports": ({"Result", "Assessment", "Artifact"}, {"Proposition"}),
    "challenges": (
        {"Result", "Assessment", "Proposition"},
        {"Proposition", "Result", "Artifact"},
    ),
    "tests": ({"Result", "Plan", "Artifact"}, {"Proposition"}),
    "derives_from": (ALL_KINDS, ALL_KINDS),
    "verifies": ({"Assessment"}, {"Result", "Artifact", "Proposition"}),
    "supersedes": ("same", "same"),
    "duplicates": ("same", "same"),
}

V1_ENABLED = {
    "formal_obstruction",
    "bounded_exhaustion",
    "numeric_bound_negative",
    "execution_failure",
}
ALL_CLASSES = V1_ENABLED | {
    "empirical_null",
    "failed_replication",
    "negative_experiment",
}

MECHANICAL_CHECK_PROPS = frozenset(
    {"kernel_accepts", "numerical_bound_certified", "replay_reproduces_output"}
)
NEGATED_RESOLVED_RE = re.compile(
    r"(?:^|_)(?:NOT|UN|NON|DIS|REFUTED)_?(?:RESOLVED|SOLVED|PROVED|PROVEN|RESOLU)[0-9]*(?:_|\Z)",
    re.IGNORECASE,
)
RESOLVED_ANSWER_RE = re.compile(
    r"(?:^|_)(?:RESOLVED|SOLVED|PROVED|PROVEN|QED|RESOLU)[0-9]*(?:_|\Z)",
    re.IGNORECASE,
)


def human_signer_keys(o: dict[str, Any]) -> set[str]:
    """Retourne les identifiants de cles ayant signe avec le role human_delegate."""
    return {
        s["key_id"]
        for s in o.get("signatures", [])
        if isinstance(s, dict) and s.get("role") == "human_delegate" and isinstance(s.get("key_id"), str)
    }


def is_f2_statement_fidelity(o: dict[str, Any]) -> bool:
    """Identifie une attestation de fidelite d'enonce F2 (revue humaine nommee R3)."""
    if o.get("kind") != "Assessment":
        return False
    body = o.get("body") or {}
    return (
        body.get("assessment_type") == "statement_fidelity"
        and (body.get("axes") or {}).get("review") == "R3"
    )


def is_resolved_claim(o: dict[str, Any]) -> bool:
    """Identifie toute attestation tentant de declarer un probleme resolu/prouve (sans faux positif sur NOT_RESOLVED)."""
    if o.get("kind") != "Assessment":
        return False
    code = (o.get("body") or {}).get("answer_code")
    if not isinstance(code, str) or "\n" in code or "\r" in code:
        return False
    cleaned = NEGATED_RESOLVED_RE.sub("_", code)
    return bool(RESOLVED_ANSWER_RE.search(cleaned))


def check_edges(
    o: dict[str, Any],
    kind_of: dict[str, str],
    author_of: dict[str, str] | None = None,
    enforce_supersedes_same_author: bool = False,
) -> str | None:
    """Controle l'existence des cibles et la matrice des types d'aretes (D6)."""
    for e in o.get("edges", []):
        target = e["to"]
        if target not in kind_of:
            return "edge_target_unknown"
        src, dst = EDGE_RULES[e["type"]]
        tk = kind_of[target]
        if src == "same":
            if tk != o["kind"]:
                return "edge_kind_forbidden"
            if (
                enforce_supersedes_same_author
                and e["type"] == "supersedes"
                and author_of is not None
                and author_of.get(target) != o.get("author_key")
            ):
                return "supersedes_author_mismatch"
        elif o["kind"] not in src or tk not in dst:
            return "edge_kind_forbidden"
    return None


def check_eliminated_space_semantics(rules_out: dict[str, Any] | None) -> str | None:
    """Controle semantique de rules_out / planned_region (unicite exact_bigint, zero \\n, bornes lo<=hi, params uniques)."""
    if not isinstance(rules_out, dict):
        return None
    kind = rules_out.get("kind")
    if kind == "finite_manifest":
        cnt = rules_out.get("count")
        if not is_canonical_hybrid_int(cnt) or parse_exact_int(cnt) < 1:
            return "exact_bigint_not_canonical"
    elif kind == "param_region":
        seen_params: set[str] = set()
        for d in rules_out.get("dims", []):
            p = d.get("param")
            if p in seen_params:
                return "duplicate_region_param"
            seen_params.add(p)
            if not (is_strict_num_str(d.get("lo")) and is_strict_num_str(d.get("hi"))):
                return "invalid_numeric_string"
            if Fraction(d["lo"]) > Fraction(d["hi"]):
                return "region_bounds_inverted"
    elif kind == "effect_interval":
        if not (is_strict_num_str(rules_out.get("lo")) and is_strict_num_str(rules_out.get("hi"))):
            return "invalid_numeric_string"
        if Fraction(rules_out["lo"]) > Fraction(rules_out["hi"]):
            return "region_bounds_inverted"
    return None


def check_impasse_semantics(imp: dict[str, Any]) -> str | None:
    """Regles semantiques non exprimables en JSON Schema (DR2-02 §1.7 + G1 exact_bigint + G2 numeric_bound_negative)."""
    if err := check_eliminated_space_semantics(imp.get("rules_out")):
        return err

    c = imp["class"]
    if c == "bounded_exhaustion":
        cov = imp["coverage"]
        if not (
            is_canonical_hybrid_int(cov["covered"])
            and is_canonical_hybrid_int(cov["total"])
        ):
            return "exact_bigint_not_canonical"
        covered = parse_exact_int(cov["covered"])
        total = parse_exact_int(cov["total"])
        if covered < 0 or total < 1:
            return "coverage_bounds_invalid"
        if covered > total:
            return "coverage_overflow"
        complete = covered == total
        if complete != (imp["epistemic_type"] == "deductive"):
            return "epistemic_type_coverage_mismatch"
    elif c == "numeric_bound_negative":
        cb = imp["certified_bound"]
        if not (
            is_strict_num_str(cb.get("lo"))
            and is_strict_num_str(cb.get("hi"))
            and is_strict_num_str(imp.get("threshold"))
        ):
            return "invalid_numeric_string"
        lo, hi = Fraction(cb["lo"]), Fraction(cb["hi"])
        thr = Fraction(imp["threshold"])
        if lo > hi:
            return "bound_interval_inverted"
        if imp["direction"] == "need_at_least" and not (hi < thr):
            return "bound_does_not_exclude_threshold"
        if imp["direction"] == "need_at_most" and not (lo > thr):
            return "bound_does_not_exclude_threshold"
        if imp["epistemic_type"] == "deductive":
            if imp["arithmetic_mode"] == "floating_point_heuristic":
                return "heuristic_cannot_be_deductive"
            if imp.get("replay") is None:
                return "deductive_requires_replay"
    elif c == "empirical_null":
        eb, iv = imp["equivalence_bounds"], imp["interval"]
        if not all(
            is_strict_num_str(x)
            for x in (eb.get("lo"), eb.get("hi"), iv.get("lo"), iv.get("hi"), imp.get("sesoi"))
        ):
            return "invalid_numeric_string"
        if not (
            Fraction(eb["lo"]) <= Fraction(iv["lo"]) <= Fraction(iv["hi"]) <= Fraction(eb["hi"])
        ):
            return "interval_not_within_equivalence_bounds"
        if imp["power_bp"] < 8000:
            return "power_below_policy"
        if imp["preregistered"] != (imp["prereg_hash"] is not None):
            return "prereg_inconsistent"
    elif c == "failed_replication":
        orig, rep = imp["original_effect"], imp["replication_effect"]
        if not all(
            is_strict_num_str(x)
            for x in (orig.get("value"), orig.get("lo"), orig.get("hi"), rep.get("value"), rep.get("lo"), rep.get("hi"))
        ):
            return "invalid_numeric_string"
        if Fraction(orig["lo"]) > Fraction(orig["hi"]) or Fraction(rep["lo"]) > Fraction(rep["hi"]):
            return "bound_interval_inverted"
        if (
            Fraction(rep["lo"]) <= Fraction(orig["value"]) <= Fraction(rep["hi"])
            and imp["outcome"] == "not_replicated"
        ):
            return "outcome_contradicts_interval"
    return None


def check_impasse_gate(
    o: dict[str, Any], enabled: set[str] = ALL_CLASSES
) -> str | None:
    """Porte d'activation des classes d'impasses et controles semantiques (D7 + strict numeric)."""
    if o.get("kind") != "Result":
        return None
    body = o.get("body", {})
    qty = body.get("quantity")
    if isinstance(qty, dict) and not is_strict_num_str(qty.get("value")):
        return "invalid_numeric_string"
    if body.get("result_type") == "impasse":
        imp = body.get("impasse")
        if imp is None:
            return "impasse_missing"
        if imp["class"] not in enabled:
            return "class_not_enabled"
        return check_impasse_semantics(imp)
    if body.get("impasse") is not None:
        return "impasse_on_non_impasse_result"
    return None
