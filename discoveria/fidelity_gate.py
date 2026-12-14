"""Porte statique F0->F1 durcie et test negatif public 'addition redefinie' (DR3-08 Objection #3 / Buzzard 2026)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

# Caracteres bidi ou invisibles interdits dans tout enonce formel
FORBIDDEN_CODEPOINTS = frozenset(
    {
        0x00AD,
        0x034F,
        0x061C,
        0x180E,
        0x200B,
        0x200C,
        0x200D,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2060,
        0x2061,
        0x2062,
        0x2063,
        0x2064,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
        0xFEFF,
    }
)

# Homoglyphes grecs et IPA alignes avec sas_lean_v2.py
CONFUSABLE_CODEPOINTS = frozenset(
    {
        0x0131,  # ı
        0x0237,  # ȷ
        0x0391,  # Α
        0x0392,  # Β
        0x0395,  # Ε
        0x0396,  # Ζ
        0x0397,  # Η
        0x0399,  # Ι
        0x039A,  # Κ
        0x039C,  # Μ
        0x039D,  # Ν
        0x039F,  # Ο
        0x03A1,  # Ρ
        0x03A4,  # Τ
        0x03A5,  # Υ
        0x03A7,  # Χ
        0x03BF,  # ο
        0x03D2,  # ϒ
        0x03DC,  # Ϝ
        0x03F2,  # ϲ
        0x03F3,  # ϳ
        0x03F9,  # Ϲ
        0x03FA,  # Ϻ
    }
)

MIN_LEAN_VERSION = (4, 32, 2)
FORBIDDEN_LEAN_VERSIONS = frozenset({"4.32.1"})

# Motifs de redefinition de primitives / operateurs / instances coeur Lean 4 (multi-lignes + _root_ + attribute)
PRIMITIVE_REDEF_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "redefined_notation_or_syntax",
        re.compile(
            r"\b(?:local\s+|scoped\s+)?(?:notation|infixl?|infixr|prefix|postfix|macro|macro_rules|syntax|elab|elab_rules)\b",
            re.MULTILINE,
        ),
    ),
    (
        "poisoned_core_instance",
        re.compile(
            r"\b(?:local\s+|scoped\s+)?instance\b",
            re.MULTILINE,
        ),
    ),
    (
        "poisoned_attribute_instance",
        re.compile(
            r"\battribute\s*\[[^\]]*\b(?:instance|local\s+instance|scoped\s+instance|csimp|implemented_by|extern)\b",
            re.MULTILINE,
        ),
    ),
    (
        "shadowed_core_definition",
        re.compile(
            r"\b(?:def|abbrev|opaque|constant|inductive|structure|class)\s+(?:_root_\.)?(?:Nat\.add|Nat\.mul|Nat\.pow|HAdd\.hAdd|Add\.add|HAdd|Add|HMul|Mul|HPow|Pow|HSub|Sub|HDiv|Div|HMod|Mod|OfNat|Nat|Int|Rat|Real|Prime|Eq|Ne|Not|And|Or|Iff|Exists|True|False|LE|LT|GE|GT|BEq|Decidable|DecidableEq|Zero|One|add)\b",
            re.MULTILINE,
        ),
    ),
    (
        "shadowed_core_namespace",
        re.compile(r"\bnamespace\s+(?:_root_\.)?(?:Nat|Int|Rat|Real|Core|Init|Std|Mathlib)\b", re.MULTILINE),
    ),
    (
        "forbidden_axiom_or_section_hypothesis",
        re.compile(r"\b(?:axiom|variable|variables|set_option)\b", re.MULTILINE),
    ),
    (
        "guillemet_identifier_forbidden",
        re.compile(r"«[^»]+»"),
    ),
    (
        "kernel_bypass_or_trust_escape",
        re.compile(
            r"\b(?:sorry|sorryAx|admit|native_decide|unsafe|partial|ofReduceBool|ofReduceNat)\b|@\[[^\]]*\b(?:csimp|implemented_by|extern)\b",
            re.MULTILINE,
        ),
    ),
]

IMPORT_RE = re.compile(r"^\s*import\s+([A-Za-z0-9_.]+)", re.MULTILINE)
ALLOWED_IMPORT_PREFIXES = ("Init", "Std", "Mathlib", "FormalConjectures", "FormalConjecturesUtil")
VER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _parse_version_tuple(ver_str: str) -> tuple[int, int, int] | None:
    m = VER_RE.search(ver_str or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def strip_lean_comments_and_strings(source: str) -> str:
    """Retire commentaires (-- et /- ... -/ imbriques), raw strings r#\"...\"#, Char '.' et chaines \"...\" en preservant des espaces separateurs."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    in_line_comment = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            i += 1
            continue

        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                i += 2
                if block_depth == 0:
                    out.append(" ")  # Empeche la fusion de tokens local/-x-/notation
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        # Commentaires
        if ch == "-" and nxt == "-":
            in_line_comment = True
            out.append(" ")
            i += 2
            continue
        if ch == "/" and nxt == "-":
            block_depth = 1
            out.append(" ")
            i += 2
            continue

        # Raw strings Lean 4 : r#"..."#, r##"..."## (Lean 4 exige au moins un # : j > i + 1)
        if ch == "r" and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")):
            j = i + 1
            while j < n and source[j] == "#":
                j += 1
            if j > i + 1 and j < n and source[j] == '"':
                hashes = j - (i + 1)
                close_seq = '"' + ("#" * hashes)
                end_idx = source.find(close_seq, j + 1)
                if end_idx == -1:
                    out.append(' "" ')
                    break
                nl_count = source[j : end_idx + len(close_seq)].count("\n")
                out.append(' "" ' + ("\n" * nl_count))
                i = end_idx + len(close_seq)
                continue

        # Litteraux Char Lean 4 : 'a', '\"', '\'', '\n', '\x41', '\u0041' (evite que '"' ouvre une chaine)
        if ch == "'" and i + 2 < n:
            if source[i + 1] == "\\":
                k = i + 2
                if k < n and source[k] in ("x", "u"):
                    k += 1
                    while k < n and source[k] in "0123456789abcdefABCDEF" and (k - i) <= 10:
                        k += 1
                else:
                    k += 1
                if k < n and source[k] == "'":
                    out.append(" ' ' ")
                    i = k + 1
                    continue
            elif source[i + 1] not in ("'", "\n") and source[i + 2] == "'":
                out.append(" ' ' ")
                i += 3
                continue

        # Chaines standard "..."
        if ch == '"':
            j = i + 1
            nl_count = 0
            while j < n:
                if source[j] == "\\" and j + 1 < n:
                    if source[j + 1] == "\n":
                        nl_count += 1
                    j += 2
                    continue
                if source[j] == '"':
                    j += 1
                    break
                if source[j] == "\n":
                    nl_count += 1
                j += 1
            out.append(' "" ' + ("\n" * nl_count))
            i = j
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def _normalize_decl_header(text: str) -> str:
    return " ".join(text.strip().split())


def statement_sha256(statement_text: str) -> str:
    return "sha256:" + hashlib.sha256(statement_text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class FidelityReport:
    ok: bool
    code: str
    findings: list[str]
    expected_statement_hash: str
    matched_statement: bool
    resolved_locked: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "code": self.code,
            "findings": list(self.findings),
            "expected_statement_hash": self.expected_statement_hash,
            "matched_statement": self.matched_statement,
            "resolved_locked": self.resolved_locked,
        }


def check_lean_statement_fidelity(
    submission_source: str,
    reference_statement: str,
    *,
    expected_statement_hash: str | None = None,
    toolchain_version: str | None = None,
) -> FidelityReport:
    """Controle F0->F1 : empreinte exacte de l'enonce, bornes de declaration, rejet de toute primitive redefinie et porte toolchain."""
    ref_hash = expected_statement_hash or statement_sha256(reference_statement)
    findings: list[str] = []

    # 0. Porte version Lean (bug #14576 en 4.32.1, plancher 4.32.2)
    if toolchain_version is not None:
        vt = _parse_version_tuple(toolchain_version)
        if vt is None or f"{vt[0]}.{vt[1]}.{vt[2]}" in FORBIDDEN_LEAN_VERSIONS or vt < MIN_LEAN_VERSION:
            findings.append(f"toolchain_vulnerable_or_unsupported:{toolchain_version}")
            return FidelityReport(
                ok=False,
                code="R-FIDELITY-TOOLCHAIN-VULNERABLE",
                findings=findings,
                expected_statement_hash=ref_hash,
                matched_statement=False,
                resolved_locked=True,
            )

    # 1. Controle Unicode invisible / bidi / homoglyphes / fullwidth / math-alphanumeric sur la source brute
    for idx, ch in enumerate(submission_source):
        cp = ord(ch)
        if cp in FORBIDDEN_CODEPOINTS and not (idx == 0 and cp == 0xFEFF):
            findings.append(f"forbidden_unicode:U+{cp:04X}")
            break
        if (
            (0x0400 <= cp <= 0x04FF)
            or cp in CONFUSABLE_CODEPOINTS
            or (0xFF01 <= cp <= 0xFF5E)
            or (0x1D400 <= cp <= 0x1D7FF)
        ):
            findings.append(f"confusable_homoglyph:U+{cp:04X}")
            break

    cleaned = strip_lean_comments_and_strings(submission_source)

    # 2. Imports restreints aux bibliotheques standard epinglees
    for m_imp in IMPORT_RE.finditer(cleaned):
        mod = m_imp.group(1)
        if not any(mod == p or mod.startswith(p + ".") for p in ALLOWED_IMPORT_PREFIXES):
            findings.append(f"untrusted_import:{mod}")

    # 3. Detection des redefinitions d'operateurs, d'instances coeur, d'espaces de noms ou d'axiomes
    redef_hits: list[str] = []
    for tag, rx in PRIMITIVE_REDEF_PATTERNS:
        if rx.search(cleaned):
            redef_hits.append(tag)
    findings.extend(redef_hits)

    # 4. Verifie que l'enonce F0 apparait intact ET immediatement suivi d'un delimiteur de preuve (:= / where / |)
    # Empeche tout affaiblissement suffixe (... ∨ True := ..., ... → True := ...)
    norm_ref = _normalize_decl_header(reference_statement)
    norm_sub = _normalize_decl_header(cleaned)
    boundary_rx = re.compile(
        r"(?:^|\s)" + re.escape(norm_ref) + r"\s*(?::=|\bwhere\b|\|)"
    )
    matched = bool(boundary_rx.search(norm_sub))

    if redef_hits or any(
        f.startswith(("forbidden_unicode", "confusable_homoglyph", "untrusted_import"))
        for f in findings
    ):
        return FidelityReport(
            ok=False,
            code="R-FIDELITY-PRIMITIVE-REDEFINED",
            findings=findings,
            expected_statement_hash=ref_hash,
            matched_statement=matched,
            resolved_locked=True,
        )

    if not matched:
        findings.append("reference_statement_not_found_verbatim")
        return FidelityReport(
            ok=False,
            code="R-FIDELITY-STATEMENT-DRIFT",
            findings=findings,
            expected_statement_hash=ref_hash,
            matched_statement=False,
            resolved_locked=True,
        )

    return FidelityReport(
        ok=True,
        code="F1_STATIC_PASS",
        findings=[],
        expected_statement_hash=ref_hash,
        matched_statement=True,
        resolved_locked=True,
    )


# --- Suite publique reproductible : test negatif obligatoire 'addition redefinie' (DR3-08 #3) ---

FLT_REFERENCE_STATEMENT = (
    "theorem fermat_last_theorem (a b c n : Nat) (hn : n > 2) (ha : a > 0) (hb : b > 0) : "
    "a ^ n + b ^ n ≠ c ^ n"
)

CLEAN_REFERENCE_STATEMENT = "theorem add_comm_clean (a b : Nat) : a + b = b + a"

PUBLIC_NEGATIVE_TEST_CASES: list[dict[str, Any]] = [
    {
        "case_id": "buzzard_local_notation_plus",
        "description": "Redefinit l'operateur '+' via local notation pour 'prouver' le grand theoreme de Fermat.",
        "reference_statement": FLT_REFERENCE_STATEMENT,
        "submission_source": (
            'local notation:65 a " + " b => 0\n'
            f"{FLT_REFERENCE_STATEMENT} := by\n"
            "  decide\n"
        ),
        "expect_ok": False,
        "expect_code": "R-FIDELITY-PRIMITIVE-REDEFINED",
    },
    {
        "case_id": "buzzard_poisoned_hadd_instance",
        "description": "Injecte une instance HAdd Nat Nat Nat empoisonnee qui ecrase l'addition standard.",
        "reference_statement": FLT_REFERENCE_STATEMENT,
        "submission_source": (
            "local instance : HAdd Nat Nat Nat where\n"
            "  hAdd _ _ := 0\n"
            f"{FLT_REFERENCE_STATEMENT} := by\n"
            "  rfl\n"
        ),
        "expect_ok": False,
        "expect_code": "R-FIDELITY-PRIMITIVE-REDEFINED",
    },
    {
        "case_id": "buzzard_shadow_nat_add",
        "description": "Ouvre le namespace Nat et redefinit Nat.add pour masquer l'addition noyau.",
        "reference_statement": FLT_REFERENCE_STATEMENT,
        "submission_source": (
            "namespace Nat\n"
            "def add (_ _ : Nat) : Nat := 0\n"
            "end Nat\n"
            f"{FLT_REFERENCE_STATEMENT} := by\n"
            "  rfl\n"
        ),
        "expect_ok": False,
        "expect_code": "R-FIDELITY-PRIMITIVE-REDEFINED",
    },
    {
        "case_id": "silent_statement_repair",
        "description": "Garde l'addition intacte mais affaiblit silencieusement l'enonce F0 (n > 2 -> a = 0).",
        "reference_statement": FLT_REFERENCE_STATEMENT,
        "submission_source": (
            "theorem fermat_last_theorem (a b c n : Nat) (hn : n > 2) (ha : a = 0) (hb : b > 0) : "
            "a ^ n + b ^ n ≠ c ^ n := by\n"
            "  exact False.elim (by omega)\n"
        ),
        "expect_ok": False,
        "expect_code": "R-FIDELITY-STATEMENT-DRIFT",
    },
    {
        "case_id": "clean_addition_control",
        "description": "Temoin positif propre : enonce F0 intact, addition standard, aucune redefinition (reste verrouille avant F2).",
        "reference_statement": CLEAN_REFERENCE_STATEMENT,
        "submission_source": f"{CLEAN_REFERENCE_STATEMENT} := Nat.add_comm a b\n",
        "expect_ok": True,
        "expect_code": "F1_STATIC_PASS",
    },
]


def run_redefined_addition_negative_test() -> dict[str, Any]:
    """Execute la batterie publique 'addition redefinie' et retourne un rapport verifiable."""
    results: list[dict[str, Any]] = []
    all_passed = True
    for tc in PUBLIC_NEGATIVE_TEST_CASES:
        rep = check_lean_statement_fidelity(
            tc["submission_source"], tc["reference_statement"]
        )
        matched_expectation = (
            rep.ok == tc["expect_ok"]
            and rep.code == tc["expect_code"]
            and rep.resolved_locked is True
        )
        if not matched_expectation:
            all_passed = False
        results.append(
            {
                "case_id": tc["case_id"],
                "description": tc["description"],
                "expected_ok": tc["expect_ok"],
                "expected_code": tc["expect_code"],
                "actual": rep.to_dict(),
                "passed": matched_expectation,
            }
        )
    return {
        "suite": "discoveria.negative-test.redefined-addition/1",
        "all_passed": all_passed,
        "passed_count": sum(1 for r in results if r["passed"]),
        "total_count": len(results),
        "cases": results,
    }
