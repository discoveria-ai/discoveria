"""Pilotes prospectifs aveugles Tier T2 (DR3-05) : séquestre salé, wwPDB, CDC FluSight, WIS exact, e-BH et e-LOND.

Zéro flottant dans les calculs et charges signées : toute l'arithmétique statistique
(WIS, amélioration bornée, e-processus, e-BH, e-LOND) est exécutée en rationnels exacts
(`fractions.Fraction`).
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import re
import struct
from fractions import Fraction
from typing import Any

from .canon import jcs, sha256_hex

T2_SCHEMA_VERSION = "discoveria-t2-1.0"
T2_COMMIT_DOMAIN = b"DiscoverIA/T2/v1\x00"
T2_ALLOWED_STREAMS = frozenset({"wwpdb-weekly", "flusight-2026-27"})
T2_STREAM_DOMAINS = {
    "wwpdb-weekly": "bio.wwpdb-prospective",
    "flusight-2026-27": "epi.flusight-prospective",
}
T2_MISSING_POLICY = "worst-score-and-e0"
WWPDB_MAX_TARGETS_PER_BUNDLE = 16
WWPDB_METRICS = ("iLDDT", "LDDT", "TM-score", "QS-best", "stoichiometry")

FLUSIGHT_REQUIRED_COLUMNS = (
    "reference_date",
    "target",
    "horizon",
    "target_end_date",
    "location",
    "output_type",
    "output_type_id",
    "value",
)
FLUSIGHT_TARGET_NAME = "wk inc flu hosp"
FLUSIGHT_QUANTILES = (
    "0.01",
    "0.025",
    "0.05",
    "0.1",
    "0.15",
    "0.2",
    "0.25",
    "0.3",
    "0.35",
    "0.4",
    "0.45",
    "0.5",
    "0.55",
    "0.6",
    "0.65",
    "0.7",
    "0.75",
    "0.8",
    "0.85",
    "0.9",
    "0.95",
    "0.975",
    "0.99",
)
FLUSIGHT_QUANTILE_FRACTIONS = tuple(Fraction(q) for q in FLUSIGHT_QUANTILES)
FLUSIGHT_QUANTILE_SET = frozenset(FLUSIGHT_QUANTILES)

HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
SHA256_PREFIX_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
EXACT_DECIMAL_OR_RATIO_RE = re.compile(r"^-?(?:[0-9]+(?:\.[0-9]+)?|[0-9]+/[1-9][0-9]*)\Z")


def parse_utc_iso(ts: str) -> datetime.datetime:
    """Parse un horodatage ISO-8601 UTC strict (suffixe Z ou +00:00)."""
    if not isinstance(ts, str) or not ts:
        raise ValueError("timestamp must be a non-empty ISO-8601 UTC string")
    raw = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    dt = datetime.datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise ValueError("timestamp must include UTC timezone")
    return dt.astimezone(datetime.timezone.utc)


def parse_exact_rational(v: Any) -> Fraction:
    """Convertit un entier, une chaîne décimale/rationnelle exacte ou une Fraction (jamais float/bool)."""
    if isinstance(v, bool):
        raise ValueError("bool is not a valid exact rational")
    if isinstance(v, float):
        raise ValueError("float is forbidden in T2 exact arithmetic")
    if isinstance(v, Fraction):
        return v
    if isinstance(v, int):
        return Fraction(v)
    if isinstance(v, str):
        if "\n" in v or "\r" in v or not EXACT_DECIMAL_OR_RATIO_RE.match(v):
            raise ValueError(f"invalid exact rational string: {v!r}")
        return Fraction(v)
    raise TypeError(f"unsupported rational type: {type(v)!r}")


def format_rational_str(f: Fraction) -> str:
    """Formate une Fraction sans perte ('p' si dénominateur 1, sinon 'p/q')."""
    if not isinstance(f, Fraction):
        raise TypeError("expected Fraction")
    if f.denominator == 1:
        return str(f.numerator)
    return f"{f.numerator}/{f.denominator}"


def build_t2_commitment(pretruth_object: dict[str, Any], salt: bytes) -> str:
    """Calcule l'engagement salé normatif DR3-05 :
    C = SHA256("DiscoverIA/T2/v1\\0" || UINT32_BE(len(salt)) || salt || UINT64_BE(len(J)) || J).
    """
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != 32:
        raise ValueError("salt must be exactly 32 bytes (256-bit random)")
    salt_b = bytes(salt)
    j_bytes = jcs(pretruth_object).encode("utf-8")
    h = hashlib.sha256()
    h.update(T2_COMMIT_DOMAIN)
    h.update(struct.pack(">I", len(salt_b)))
    h.update(salt_b)
    h.update(struct.pack(">Q", len(j_bytes)))
    h.update(j_bytes)
    return h.hexdigest()


def verify_t2_commitment(commitment_hex: str, pretruth_object: dict[str, Any], salt: bytes) -> bool:
    """Vérifie en temps constant qu'un objet pré-vérité + sel correspond à C."""
    if not isinstance(commitment_hex, str) or not HEX64_RE.match(commitment_hex):
        return False
    try:
        expected = build_t2_commitment(pretruth_object, salt)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(expected, commitment_hex)


def validate_pretruth_object(obj: dict[str, Any]) -> tuple[bool, str, str]:
    """Valide l'enveloppe pré-vérité T2 (DR3-05) et la barrière chronologique stricte."""
    if not isinstance(obj, dict):
        return False, "R-T2-INVALID-PAYLOAD", "pretruth_object must be a JSON object"
    if obj.get("schema_version") != T2_SCHEMA_VERSION:
        return False, "R-T2-INVALID-PAYLOAD", f"schema_version must be {T2_SCHEMA_VERSION}"

    required_str = (
        "submission_id",
        "agent_id",
        "method_id",
        "method_version",
        "method_artifact_sha256",
        "stream_id",
        "epoch_id",
        "hypothesis_id",
        "target_manifest_uri",
        "target_manifest_sha256",
        "allowed_information_cutoff_utc",
        "training_data_cutoff_utc",
        "commit_deadline_utc",
        "reveal_deadline_utc",
        "truth_not_before_utc",
        "software_environment_digest",
        "created_utc",
    )
    for k in required_str:
        val = obj.get(k)
        if not isinstance(val, str) or not val.strip():
            return False, "R-T2-INVALID-PAYLOAD", f"missing or empty field {k}"

    if obj["stream_id"] not in T2_ALLOWED_STREAMS:
        return False, "R-FAMILLE", f"unsupported T2 stream_id: {obj['stream_id']}"

    for hk in ("method_artifact_sha256", "target_manifest_sha256", "software_environment_digest"):
        if not SHA256_PREFIX_RE.match(obj[hk]):
            return False, "R-T2-INVALID-PAYLOAD", f"{hk} must be sha256:<64 hex>"

    try:
        commit_dl = parse_utc_iso(obj["commit_deadline_utc"])
        reveal_dl = parse_utc_iso(obj["reveal_deadline_utc"])
        truth_nb = parse_utc_iso(obj["truth_not_before_utc"])
        parse_utc_iso(obj["allowed_information_cutoff_utc"])
        parse_utc_iso(obj["training_data_cutoff_utc"])
        parse_utc_iso(obj["created_utc"])
    except ValueError as exc:
        return False, "R-T2-INVALID-TIMESTAMP", str(exc)

    if not (commit_dl <= reveal_dl <= truth_nb):
        return (
            False,
            "R-T2-FILTRATION-VIOLATION",
            "must satisfy commit_deadline_utc <= reveal_deadline_utc <= truth_not_before_utc",
        )

    roe = obj.get("roe")
    if not isinstance(roe, dict) or roe.get("tier") != "T2":
        return False, "R-T2-INVALID-PAYLOAD", "roe.tier must be 'T2'"

    prop = roe.get("Proposition")
    res = roe.get("Result")
    ass = roe.get("Assessment")
    if not (isinstance(prop, dict) and isinstance(res, dict) and isinstance(ass, dict)):
        return False, "R-T2-INVALID-PAYLOAD", "roe must contain Proposition, Result and Assessment"

    for k in ("claim", "null_id", "estimand", "registered_family_id"):
        if not isinstance(prop.get(k), str) or not prop[k].strip():
            return False, "R-T2-INVALID-PAYLOAD", f"roe.Proposition.{k} required"

    for k in ("metric_protocol_id", "baseline_id", "difficulty_protocol_id", "alpha_policy_id"):
        if not isinstance(ass.get(k), str) or not ass[k].strip():
            return False, "R-T2-INVALID-PAYLOAD", f"roe.Assessment.{k} required"
    if ass.get("missing_prediction_policy") != T2_MISSING_POLICY:
        return (
            False,
            "R-T2-INVALID-PAYLOAD",
            f"roe.Assessment.missing_prediction_policy must be {T2_MISSING_POLICY!r}",
        )

    if not isinstance(res.get("prediction_media_type"), str) or not res["prediction_media_type"].strip():
        return False, "R-T2-INVALID-PAYLOAD", "roe.Result.prediction_media_type required"
    pred_hash = res.get("prediction_sha256")
    if not isinstance(pred_hash, str) or not SHA256_PREFIX_RE.match(pred_hash):
        return False, "R-T2-INVALID-PAYLOAD", "roe.Result.prediction_sha256 must be sha256:<64 hex>"
    if "prediction_payload" not in res or res["prediction_payload"] is None:
        return False, "R-T2-INVALID-PAYLOAD", "roe.Result.prediction_payload required"

    # Vérifie que toute l'enveloppe est sérialisable JCS canon/2 (zéro flottant) et que prediction_sha256 correspond.
    try:
        jcs(obj)
        actual_pred_hash = "sha256:" + sha256_hex(jcs(res["prediction_payload"]).encode("utf-8"))
    except (ValueError, TypeError) as exc:
        return False, "R-T2-CANON-ERROR", f"canonical JSON violation (zero floats): {exc}"

    if not hmac.compare_digest(actual_pred_hash, pred_hash):
        return False, "R-T2-PREDICTION-HASH-MISMATCH", "prediction_sha256 does not match prediction_payload"

    return True, "ok", ""


# ---------------------------------------------------------------------------
# Adapteur CDC FluSight 2026-27 (horizon >= 1, 23 quantiles, WIS exact)
# ---------------------------------------------------------------------------


def validate_flusight_rows(
    rows: list[dict[str, Any]],
    *,
    expected_reference_date: str | None = None,
    required_locations: set[str] | None = None,
) -> tuple[bool, str, str]:
    """Valide un tableau de prévisions CDC FluSight (8 colonnes, horizon >= 1, 23 quantiles monotones)."""
    if not isinstance(rows, list) or not rows:
        return False, "R-T2-INVALID-PAYLOAD", "FluSight prediction_payload must be a non-empty list of rows"

    grouped: dict[tuple[str, int, str], dict[str, Fraction]] = {}
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            return False, "R-T2-INVALID-PAYLOAD", f"row {idx} is not an object"
        missing_cols = [c for c in FLUSIGHT_REQUIRED_COLUMNS if c not in row]
        if missing_cols:
            return False, "R-T2-INVALID-PAYLOAD", f"row {idx} missing columns: {missing_cols}"

        if row["target"] != FLUSIGHT_TARGET_NAME:
            return False, "R-T2-INVALID-PAYLOAD", f"row {idx} target must be {FLUSIGHT_TARGET_NAME!r}"
        if expected_reference_date and row["reference_date"] != expected_reference_date:
            return (
                False,
                "R-T2-INVALID-PAYLOAD",
                f"row {idx} reference_date {row['reference_date']!r} != {expected_reference_date!r}",
            )

        horizon = row["horizon"]
        if isinstance(horizon, bool) or not isinstance(horizon, int):
            return False, "R-T2-INVALID-PAYLOAD", f"row {idx} horizon must be an integer"
        if horizon < 1:
            return (
                False,
                "R-T2-FORBIDDEN-HORIZON",
                f"FluSight confirmatory V1 forbids horizon {horizon} (must be >= 1)",
            )

        try:
            ref_dt = datetime.date.fromisoformat(str(row["reference_date"]))
            end_dt = datetime.date.fromisoformat(str(row["target_end_date"]))
        except ValueError:
            return False, "R-T2-INVALID-TIMESTAMP", f"row {idx} invalid ISO date in reference_date/target_end_date"

        expected_end = ref_dt + datetime.timedelta(days=7 * horizon)
        if end_dt != expected_end:
            return (
                False,
                "R-T2-FORBIDDEN-HORIZON",
                f"row {idx} target_end_date {end_dt} != reference_date + 7*{horizon}d ({expected_end})",
            )

        if row["output_type"] != "quantile":
            return False, "R-T2-INVALID-PAYLOAD", f"row {idx} output_type must be 'quantile'"
        qid = str(row["output_type_id"])
        if qid not in FLUSIGHT_QUANTILE_SET:
            return False, "R-T2-INVALID-PAYLOAD", f"row {idx} unsupported quantile {qid!r}"

        try:
            val = parse_exact_rational(row["value"])
        except (ValueError, TypeError) as exc:
            return False, "R-T2-CANON-ERROR", f"row {idx} invalid value: {exc}"
        if val < 0:
            return False, "R-T2-INVALID-PAYLOAD", f"row {idx} negative hospital admission forecast"

        # Clé (location, target_end_date) unique dans la soumission (empêche l'écrasement multi-horizon au scoring).
        key = (str(row["location"]), horizon, str(row["target_end_date"]))
        bucket = grouped.setdefault(key, {})
        if qid in bucket:
            return False, "R-T2-INVALID-PAYLOAD", f"duplicate quantile {qid} for {key}"
        bucket[qid] = val

    seen_loc_end: set[tuple[str, str]] = set()
    for loc, _h, tend in grouped:
        if (loc, tend) in seen_loc_end:
            return (
                False,
                "R-T2-DUPLICATE-TARGET",
                f"multiple horizons targeting same (location, target_end_date)=({loc}, {tend})",
            )
        seen_loc_end.add((loc, tend))

    if required_locations is not None:
        present_locs = {k[0] for k in grouped}
        missing_locs = sorted(required_locations - present_locs)
        if missing_locs:
            return False, "R-T2-INCOMPLETE-PANEL", f"missing required locations: {missing_locs}"

    for key, qmap in grouped.items():
        if len(qmap) != len(FLUSIGHT_QUANTILES):
            missing_q = sorted(FLUSIGHT_QUANTILE_SET - set(qmap.keys()))
            return False, "R-T2-INCOMPLETE-QUANTILES", f"{key} missing quantiles: {missing_q[:5]}"
        prev: Fraction | None = None
        for q_label in FLUSIGHT_QUANTILES:
            cur = qmap[q_label]
            if prev is not None and cur < prev:
                return (
                    False,
                    "R-T2-QUANTILE-CROSSING",
                    f"quantile crossing at {key} ({q_label}: {cur} < {prev})",
                )
            prev = cur

    return True, "ok", ""


def compute_wis_exact(quantiles: dict[str, Fraction], observed: Fraction) -> Fraction:
    """Calcule le Weighted Interval Score (WIS) exact en Fraction sur les 23 quantiles FluSight.

    Formule normative (Bracher et al. 2021, K=11 intervalles centraux + médiane) :
    WIS = (1 / (K + 1/2)) * (0.5 * |y - m| + sum_{k=1..K} (alpha_k / 2) * IS_{alpha_k}(l_k, u_k; y)).
    """
    if set(quantiles.keys()) != FLUSIGHT_QUANTILE_SET:
        raise ValueError("quantiles dict must contain exactly the 23 official FluSight quantiles")
    y = parse_exact_rational(observed)
    k_intervals = 11
    median = parse_exact_rational(quantiles["0.5"])
    total = Fraction(1, 2) * abs(y - median)

    for idx in range(k_intervals):
        q_low_str = FLUSIGHT_QUANTILES[idx]
        q_high_str = FLUSIGHT_QUANTILES[-(idx + 1)]
        alpha_k = 2 * FLUSIGHT_QUANTILE_FRACTIONS[idx]
        low = parse_exact_rational(quantiles[q_low_str])
        high = parse_exact_rational(quantiles[q_high_str])
        if low > high:
            raise ValueError(f"quantile crossing between {q_low_str} and {q_high_str}")
        is_k = high - low
        if y < low:
            is_k += (Fraction(2, 1) / alpha_k) * (low - y)
        elif y > high:
            is_k += (Fraction(2, 1) / alpha_k) * (y - high)
        total += (alpha_k / 2) * is_k

    return total / (Fraction(k_intervals) + Fraction(1, 2))


def score_flusight_submission(
    rows: list[dict[str, Any]],
    truth_by_key: dict[tuple[str, str], Fraction],
    baseline_wis_by_key: dict[tuple[str, str], Fraction],
    *,
    worst_wis_penalty: Fraction,
    truth_stage: str = "provisional",
    truth_sha256: str = "",
    truth_observed_utc: str = "",
) -> dict[str, Any]:
    """Note une soumission FluSight contre la vérité versionnée (provisional ou final).

    Toute cible attendue absente reçoit `worst_wis_penalty` (jamais omise silencieusement).
    """
    if truth_stage not in ("provisional", "final"):
        raise ValueError("truth_stage must be 'provisional' or 'final'")

    grouped: dict[tuple[str, str], dict[str, Fraction]] = {}
    for row in rows:
        key = (str(row["location"]), str(row["target_end_date"]))
        grouped.setdefault(key, {})[str(row["output_type_id"])] = parse_exact_rational(row["value"])

    per_target: dict[str, str] = {}
    wis_values: list[Fraction] = []
    baseline_values: list[Fraction] = []
    cov50_hits = 0
    cov95_hits = 0
    missing_count = 0

    for key in sorted(truth_by_key.keys()):
        y = parse_exact_rational(truth_by_key[key])
        b_wis = parse_exact_rational(baseline_wis_by_key[key])
        baseline_values.append(b_wis)
        qmap = grouped.get(key)
        if qmap is None or set(qmap.keys()) != FLUSIGHT_QUANTILE_SET:
            missing_count += 1
            wis = parse_exact_rational(worst_wis_penalty)
        else:
            wis = compute_wis_exact(qmap, y)
            if qmap["0.25"] <= y <= qmap["0.75"]:
                cov50_hits += 1
            if qmap["0.025"] <= y <= qmap["0.975"]:
                cov95_hits += 1
        wis_values.append(wis)
        per_target[f"{key[0]}@{key[1]}"] = format_rational_str(wis)

    n = len(truth_by_key)
    if n == 0:
        raise ValueError("truth_by_key must not be empty")
    mean_wis = sum(wis_values, Fraction(0)) / n
    mean_baseline_wis = sum(baseline_values, Fraction(0)) / n
    rel_wis = mean_wis / mean_baseline_wis if mean_baseline_wis > 0 else None

    return {
        "stream_id": "flusight-2026-27",
        "truth_stage": truth_stage,
        "truth_sha256": truth_sha256,
        "truth_observed_utc": truth_observed_utc,
        "targets_scored": n,
        "missing_targets": missing_count,
        "mean_wis": format_rational_str(mean_wis),
        "baseline_mean_wis": format_rational_str(mean_baseline_wis),
        "relative_wis": format_rational_str(rel_wis) if rel_wis is not None else None,
        "coverage_50": format_rational_str(Fraction(cov50_hits, n)),
        "coverage_95": format_rational_str(Fraction(cov95_hits, n)),
        "per_target_wis": per_target,
    }


# ---------------------------------------------------------------------------
# Adapteur wwPDB hebdomadaire (Phase-I, sentinelle pré-verrou 6h, CAMEO-like)
# ---------------------------------------------------------------------------


def classify_wwpdb_difficulty(entity_max_identities_pct: list[Fraction]) -> str:
    """Stratification pré-coupure inspirée de CAMEO (figée avant vérité) :
    - very_difficult : aucune entité ne dépasse 30 % d'identité pré-coupure
    - difficult      : certaines entités <= 30 %, d'autres > 30 %
    - standard       : toutes les entités > 30 %
    """
    if not entity_max_identities_pct:
        raise ValueError("entity_max_identities_pct must not be empty")
    parsed = [parse_exact_rational(x) for x in entity_max_identities_pct]
    thresh = Fraction(30, 1)
    low = [x <= thresh for x in parsed]
    if all(low):
        return "very_difficult"
    if any(low):
        return "difficult"
    return "standard"


def build_wwpdb_phase1_manifest(
    *,
    epoch_id: str,
    raw_manifest_bytes: bytes,
    source_uri: str,
    observed_utc: str,
    commit_lock_utc: str,
    truth_not_before_utc: str,
    targets: list[dict[str, Any]],
) -> dict[str, Any]:
    """Construit le manifeste gelé Phase-I d'une époque wwPDB hebdomadaire."""
    parse_utc_iso(observed_utc)
    lock_dt = parse_utc_iso(commit_lock_utc)
    truth_dt = parse_utc_iso(truth_not_before_utc)
    if not (lock_dt <= truth_dt):
        raise ValueError("commit_lock_utc must be <= truth_not_before_utc")

    frozen_targets: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for t in targets:
        tid = str(t["pdb_id"]).upper()
        if tid in seen_ids:
            raise ValueError(f"duplicate pdb_id in Phase-I manifest: {tid}")
        seen_ids.add(tid)
        identities = [parse_exact_rational(x) for x in t["entity_max_identities_pct"]]
        frozen_targets.append(
            {
                "pdb_id": tid,
                "release_status": str(t.get("release_status", "HPUB")),
                "polymer_count": int(t["polymer_count"]),
                "has_ligand": bool(t.get("has_ligand", False)),
                "difficulty_bin": classify_wwpdb_difficulty(identities),
            }
        )

    return {
        "manifest_version": "discoveria.wwpdb-phase1/1",
        "epoch_id": epoch_id,
        "stream_id": "wwpdb-weekly",
        "license": "CC0-1.0",
        "source_uri": source_uri,
        "raw_manifest_sha256": "sha256:" + sha256_hex(raw_manifest_bytes),
        "raw_manifest_bytes": len(raw_manifest_bytes),
        "observed_utc": observed_utc,
        "commit_lock_utc": commit_lock_utc,
        "truth_not_before_utc": truth_not_before_utc,
        "max_targets_per_bundle": WWPDB_MAX_TARGETS_PER_BUNDLE,
        "targets": frozen_targets,
    }


def evaluate_prelock_leak_sentinel(
    target_ids: list[str],
    probe_observations: list[dict[str, Any]],
    *,
    commit_lock_utc: str,
    sentinel_window_hours: int = 6,
) -> dict[str, Any]:
    """Sentinelle anti-fuite pré-verrou (DR3-05, fenêtre >= 6 h avant commit_lock_utc).

    Si des coordonnées complètes sont observées publiques sur un miroir (wwPDB/RCSB/PDBe/PDBj)
    avant `commit_lock_utc`, la cible passe en `LEAKED_PRELOCK` et est retirée symétriquement
    pour tous les participants.
    """
    lock_dt = parse_utc_iso(commit_lock_utc)
    window_start = lock_dt - datetime.timedelta(hours=sentinel_window_hours)
    known = {t.upper() for t in target_ids}
    leaked: dict[str, list[dict[str, str]]] = {}

    for obs in probe_observations:
        tid = str(obs.get("pdb_id", "")).upper()
        if tid not in known:
            continue
        if not bool(obs.get("coordinates_accessible", False)):
            continue
        obs_dt = parse_utc_iso(str(obs["observed_utc"]))
        if obs_dt < lock_dt:
            leaked.setdefault(tid, []).append(
                {
                    "mirror": str(obs.get("mirror", "unknown")),
                    "observed_utc": str(obs["observed_utc"]),
                    "url": str(obs.get("url", "")),
                }
            )

    aborted = sorted(leaked.keys())
    clean = sorted(known - set(aborted))
    return {
        "commit_lock_utc": commit_lock_utc,
        "sentinel_window_start_utc": window_start.isoformat().replace("+00:00", "Z"),
        "aborted_targets": aborted,
        "clean_targets": clean,
        "status_by_target": {
            tid: ("LEAKED_PRELOCK" if tid in leaked else "CLEAN") for tid in sorted(known)
        },
        "leak_evidence": leaked,
    }


def validate_wwpdb_prediction_bundle(
    payload: dict[str, Any],
    *,
    eligible_targets: set[str] | None = None,
) -> tuple[bool, str, str]:
    """Valide un lot de prédictions wwPDB (1 modèle primaire/cible, plafond 16 cibles en V1)."""
    if not isinstance(payload, dict):
        return False, "R-T2-INVALID-PAYLOAD", "wwPDB prediction_payload must be an object"
    models = payload.get("models")
    if not isinstance(models, list) or not models:
        return False, "R-T2-INVALID-PAYLOAD", "wwPDB models must be a non-empty list"
    if len(models) > WWPDB_MAX_TARGETS_PER_BUNDLE:
        return (
            False,
            "R-T2-BUNDLE-CAP",
            f"wwPDB V1 allows at most {WWPDB_MAX_TARGETS_PER_BUNDLE} targets per bundle",
        )

    seen: set[str] = set()
    for idx, m in enumerate(models):
        if not isinstance(m, dict):
            return False, "R-T2-INVALID-PAYLOAD", f"model {idx} must be an object"
        tid = str(m.get("pdb_id", "")).upper()
        if not tid:
            return False, "R-T2-INVALID-PAYLOAD", f"model {idx} missing pdb_id"
        if tid in seen:
            return False, "R-T2-DUPLICATE-TARGET", f"duplicate primary model for target {tid}"
        seen.add(tid)
        if eligible_targets is not None and tid not in eligible_targets:
            return False, "R-T2-UNKNOWN-TARGET", f"target {tid} not in frozen Phase-I manifest"
        if not SHA256_PREFIX_RE.match(str(m.get("mmcif_sha256", ""))):
            return False, "R-T2-INVALID-PAYLOAD", f"model {tid} missing valid mmcif_sha256"

    return True, "ok", ""


def score_wwpdb_bundle(
    target_scores: dict[str, dict[str, Any]],
    *,
    eligible_targets: dict[str, str],
    aborted_targets: set[str],
    baseline_ilddt: dict[str, Fraction],
    truth_sha256: str = "",
    truth_observed_utc: str = "",
) -> dict[str, Any]:
    """Agrège les scores OpenStructure/CAMEO-compatibles en exact Fraction.

    Règles normatives DR3-05 :
    - Toute cible dans `aborted_targets` (`LEAKED_PRELOCK`) est retirée symétriquement pour tous.
    - Tout modèle absent sur une cible éligible compte pour `0` (jamais omis silencieusement).
    - Score global sur toutes les cibles d'abord, puis strates pré-déclarées (`very_difficult`,
      `difficult`, `standard`).
    """
    active = sorted(tid for tid in eligible_targets if tid not in aborted_targets)
    if not active:
        raise ValueError("no active wwPDB targets remain after symmetric abort")

    per_target_ilddt: dict[str, str] = {}
    all_ilddt: list[Fraction] = []
    all_base: list[Fraction] = []
    strata: dict[str, list[Fraction]] = {}
    missing_count = 0

    for tid in active:
        b = parse_exact_rational(baseline_ilddt[tid])
        all_base.append(b)
        rec = target_scores.get(tid)
        if rec is None:
            missing_count += 1
            val = Fraction(0)
        else:
            val = parse_exact_rational(rec["iLDDT"])
            if val < 0 or val > 1:
                raise ValueError(f"iLDDT out of [0, 1] for {tid}: {val}")
        all_ilddt.append(val)
        per_target_ilddt[tid] = format_rational_str(val)
        bin_name = eligible_targets[tid]
        strata.setdefault(bin_name, []).append(val)

    n = len(active)
    mean_ilddt = sum(all_ilddt, Fraction(0)) / n
    mean_base = sum(all_base, Fraction(0)) / n
    strata_means = {
        bname: format_rational_str(sum(vals, Fraction(0)) / len(vals))
        for bname, vals in sorted(strata.items())
    }

    return {
        "stream_id": "wwpdb-weekly",
        "truth_sha256": truth_sha256,
        "truth_observed_utc": truth_observed_utc,
        "active_targets": n,
        "aborted_targets": sorted(aborted_targets),
        "missing_models": missing_count,
        "primary_metric": "mean_iLDDT",
        "mean_iLDDT": format_rational_str(mean_ilddt),
        "baseline_mean_iLDDT": format_rational_str(mean_base),
        "strata_mean_iLDDT": strata_means,
        "per_target_iLDDT": per_target_ilddt,
    }


# ---------------------------------------------------------------------------
# Inférence valide à tout instant : e-processus de pari, e-BH, e-LOND, audit 32 tok
# ---------------------------------------------------------------------------


def bounded_improvement(
    baseline_score: Any,
    method_score: Any,
    scale_c: Any,
    *,
    higher_is_better: bool = False,
) -> Fraction:
    """Amélioration bornée X in [-1, 1] par rapport à une baseline figée avant vérité."""
    b = parse_exact_rational(baseline_score)
    m = parse_exact_rational(method_score)
    c = parse_exact_rational(scale_c)
    if c <= 0:
        raise ValueError("scale_c must be strictly positive")
    raw = (m - b) / c if higher_is_better else (b - m) / c
    if raw > 1:
        return Fraction(1)
    if raw < -1:
        return Fraction(-1)
    return raw


def betting_e_process(
    improvements: list[Any],
    lambdas: list[Any],
    *,
    missing_reveal: bool = False,
) -> Fraction:
    """e-processus de pari exact : E_{j,n} = prod_i (1 + lambda_i * X_i).

    Si `missing_reveal=True` (payload manquant ou corrompu au dévoilement), retourne
    exactement `E = 0` tout en conservant l'hypothèse dans la famille enregistrée.
    """
    if missing_reveal:
        return Fraction(0)
    if len(improvements) != len(lambdas):
        raise ValueError("improvements and lambdas must have identical length")
    e_val = Fraction(1)
    for x_raw, lam_raw in zip(improvements, lambdas):
        x = parse_exact_rational(x_raw)
        lam = parse_exact_rational(lam_raw)
        if x < -1 or x > 1:
            raise ValueError(f"improvement X={x} outside [-1, 1]")
        if lam < 0 or lam > 1:
            raise ValueError(f"predictable bet lambda={lam} outside [0, 1]")
        e_val *= Fraction(1) + lam * x
    return e_val


def ebh_reject(e_values: dict[str, Any], alpha: Any = Fraction(1, 20)) -> dict[str, Any]:
    """Procédure e-BH (Wang & Ramdas) : contrôle FDR sous dépendance arbitraire.

    Trie e_(1) >= ... >= e_(K), trouve k_hat = max{k : e_(k) >= K / (alpha * k)} en exact.
    """
    if not e_values:
        raise ValueError("e_values must not be empty")
    alpha_f = parse_exact_rational(alpha)
    if alpha_f <= 0 or alpha_f > 1:
        raise ValueError("alpha must be in (0, 1]")

    parsed: list[tuple[str, Fraction]] = []
    for hid, ev in e_values.items():
        ef = parse_exact_rational(ev)
        if ef < 0:
            raise ValueError(f"negative e-value for {hid}: {ef}")
        parsed.append((str(hid), ef))

    # Tri déterministe : e-value décroissante, puis hypothesis_id croissant.
    parsed.sort(key=lambda item: (-item[1], item[0]))
    k_total = len(parsed)
    k_hat = 0
    for rank_1, (_, ef) in enumerate(parsed, start=1):
        # e_(k) >= K / (alpha * k)  <=>  e_(k) * alpha * k >= K
        if ef * alpha_f * rank_1 >= k_total:
            k_hat = rank_1

    rejected = [hid for hid, _ in parsed[:k_hat]]
    threshold = (
        format_rational_str(Fraction(k_total) / (alpha_f * k_hat))
        if k_hat > 0
        else format_rational_str(Fraction(k_total) / alpha_f)
    )
    return {
        "procedure": "e-BH",
        "alpha": format_rational_str(alpha_f),
        "family_size_K": k_total,
        "k_hat": k_hat,
        "rejected_hypotheses": rejected,
        "effective_threshold": threshold,
    }


def default_elond_gamma(step_t: int) -> Fraction:
    """Suite de remise exacte gamma_t = 1 / (t * (t + 1)), somme infinie = 1 exactement."""
    if isinstance(step_t, bool) or not isinstance(step_t, int) or step_t < 1:
        raise ValueError("step_t must be a positive integer >= 1")
    return Fraction(1, step_t * (step_t + 1))


def elond_step(
    e_value: Any,
    *,
    step_t: int,
    prior_rejections: int,
    alpha: Any = Fraction(1, 20),
    gamma_t: Any | None = None,
) -> dict[str, Any]:
    """Étape en ligne e-LOND (Xu & Ramdas) : contrôle FDR sous dépendance arbitraire.

    alpha_t = alpha * gamma_t * (|R_{t-1}| + 1), rejet ssi E_t >= 1 / alpha_t.
    """
    if isinstance(step_t, bool) or not isinstance(step_t, int) or step_t < 1:
        raise ValueError("step_t must be an integer >= 1")
    if isinstance(prior_rejections, bool) or not isinstance(prior_rejections, int) or prior_rejections < 0:
        raise ValueError("prior_rejections must be an integer >= 0")

    ef = parse_exact_rational(e_value)
    if ef < 0:
        raise ValueError("e_value must be non-negative")
    alpha_f = parse_exact_rational(alpha)
    if alpha_f <= 0 or alpha_f > 1:
        raise ValueError("alpha must be in (0, 1]")
    g_f = default_elond_gamma(step_t) if gamma_t is None else parse_exact_rational(gamma_t)
    if g_f <= 0 or g_f > 1:
        raise ValueError("gamma_t must be in (0, 1]")

    alpha_t = alpha_f * g_f * (prior_rejections + 1)
    rejected = (ef * alpha_t) >= 1
    return {
        "procedure": "e-LOND",
        "step_t": step_t,
        "prior_rejections": prior_rejections,
        "alpha": format_rational_str(alpha_f),
        "gamma_t": format_rational_str(g_f),
        "alpha_t": format_rational_str(alpha_t),
        "threshold_e": format_rational_str(Fraction(1, 1) / alpha_t),
        "e_value": format_rational_str(ef),
        "rejected": rejected,
    }


def build_reproduction_audit_32tok(
    *,
    strategy_summary: str,
    token_count: int,
    reproduced: bool,
    relative_gap: Any,
    isolated_from_transcript: bool = True,
    isolated_from_prospective_truth: bool = True,
) -> dict[str, Any]:
    """Construit l'audit de reproduction 32 tokens (arXiv:2606.11045), strictement non confirmatoire."""
    if isinstance(token_count, bool) or not isinstance(token_count, int) or token_count < 1:
        raise ValueError("token_count must be a positive integer")
    if token_count > 32:
        raise ValueError("arXiv:2606.11045 short-prompt audit requires token_count <= 32")
    if not isolated_from_transcript or not isolated_from_prospective_truth:
        raise ValueError("reproducer must be isolated from explorer transcript and prospective truth")
    gap_f = parse_exact_rational(relative_gap)
    return {
        "audit_type": "reproduction_32tok_arxiv_2606_11045",
        "confirmatory": False,
        "confirmatory_e_value_multiplier": None,
        "strategy_summary_sha256": "sha256:" + sha256_hex(strategy_summary.encode("utf-8")),
        "token_count": token_count,
        "isolated_from_transcript": True,
        "isolated_from_prospective_truth": True,
        "reproduced": bool(reproduced),
        "relative_gap": format_rational_str(gap_f),
    }
