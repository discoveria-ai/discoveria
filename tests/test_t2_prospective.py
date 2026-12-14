"""Suite de tests complète Tier T2 (DR3-05) : séquestre salé, wwPDB, FluSight, WIS exact, e-BH, e-LOND, HTTP & Erdos-20."""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from fractions import Fraction

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from discoveria_core.admission import AdmissionPolicy, InvitedKey, WriteLevel
from discoveria_core.canon import jcs, key_from_seed, sha256_hex, sign_http_request
from discoveria_core.http_server import create_http_server
from discoveria_core.merkle import verify_inclusion
from discoveria_core.store import DiscoverIAStore
from discoveria_core.t2_prospective import (
    FLUSIGHT_QUANTILES,
    betting_e_process,
    bounded_improvement,
    build_reproduction_audit_32tok,
    build_t2_commitment,
    build_wwpdb_phase1_manifest,
    classify_wwpdb_difficulty,
    compute_wis_exact,
    default_elond_gamma,
    ebh_reject,
    elond_step,
    evaluate_prelock_leak_sentinel,
    score_flusight_submission,
    score_wwpdb_bundle,
    validate_flusight_rows,
    validate_pretruth_object,
    validate_wwpdb_prediction_bundle,
    verify_t2_commitment,
)

PASSED = 0
FAILED = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if cond:
        PASSED += 1
    else:
        FAILED += 1
        print(f"FAIL: {name} {detail}")


def _h(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def _make_flusight_rows(
    *,
    location: str = "US",
    horizon: int = 1,
    reference_date: str = "2026-12-26",
    target_end_date: str = "2027-01-02",
    base: int = 100,
    step: int = 5,
) -> list[dict]:
    return [
        {
            "reference_date": reference_date,
            "target": "wk inc flu hosp",
            "horizon": horizon,
            "target_end_date": target_end_date,
            "location": location,
            "output_type": "quantile",
            "output_type_id": q,
            "value": str(base + i * step),
        }
        for i, q in enumerate(FLUSIGHT_QUANTILES)
    ]


def _make_pretruth(
    *,
    submission_id: str,
    agent_id: str,
    epoch_id: str,
    stream_id: str,
    hypothesis_id: str,
    manifest_sha256: str,
    payload,
    commit_deadline_utc: str = "2026-12-24T03:30:00Z",
    reveal_deadline_utc: str = "2026-12-24T04:00:00Z",
    truth_not_before_utc: str = "2027-01-03T00:00:00Z",
) -> dict:
    return {
        "schema_version": "discoveria-t2-1.0",
        "submission_id": submission_id,
        "agent_id": agent_id,
        "method_id": "test-method",
        "method_version": "1.0.0",
        "method_artifact_sha256": _h("artifact"),
        "stream_id": stream_id,
        "epoch_id": epoch_id,
        "hypothesis_id": hypothesis_id,
        "roe": {
            "tier": "T2",
            "Proposition": {
                "claim": "Beats baseline prospectively",
                "null_id": "null-1",
                "estimand": "mean_bounded_improvement",
                "registered_family_id": "fam-1",
            },
            "Result": {
                "prediction_media_type": "application/json",
                "prediction_sha256": "sha256:" + sha256_hex(jcs(payload).encode("utf-8")),
                "prediction_payload": payload,
            },
            "Assessment": {
                "metric_protocol_id": "protocol-v1",
                "baseline_id": "FluSight-baseline",
                "difficulty_protocol_id": "none",
                "alpha_policy_id": "ebh-0.05",
                "missing_prediction_policy": "worst-score-and-e0",
            },
        },
        "target_manifest_uri": "https://example.org/manifest.json",
        "target_manifest_sha256": manifest_sha256,
        "allowed_information_cutoff_utc": "2026-12-23T00:00:00Z",
        "training_data_cutoff_utc": "2026-12-20T00:00:00Z",
        "commit_deadline_utc": commit_deadline_utc,
        "reveal_deadline_utc": reveal_deadline_utc,
        "truth_not_before_utc": truth_not_before_utc,
        "software_environment_digest": _h("py313"),
        "created_utc": "2026-12-23T12:00:00Z",
    }


def _http_req(
    base_url: str,
    method: str,
    path: str,
    body_obj: dict | None = None,
    *,
    sk=None,
    kid: str | None = None,
) -> tuple[int, dict]:
    raw = json.dumps(body_obj).encode("utf-8") if body_obj is not None else b""
    headers = {"Content-Type": "application/json"} if body_obj is not None else {}
    if sk is not None and kid is not None:
        headers.update(sign_http_request(method, path, raw, sk, kid))
    req = urllib.request.Request(base_url + path, data=raw if body_obj is not None else None, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw_err = e.read().decode("utf-8")
        return e.code, json.loads(raw_err) if raw_err else {}


def test_commitment_and_validation() -> None:
    rows = _make_flusight_rows()
    obj = _make_pretruth(
        submission_id="s1",
        agent_id="ed25519:agent1",
        epoch_id="FLUSIGHT-2026-W52",
        stream_id="flusight-2026-27",
        hypothesis_id="H1",
        manifest_sha256=_h("m1"),
        payload=rows,
    )
    ok, code, _ = validate_pretruth_object(obj)
    check("pretruth_valid", ok and code == "ok")

    salt = bytes.fromhex("11" * 32)
    c1 = build_t2_commitment(obj, salt)
    check("commit_64hex", len(c1) == 64)
    check("commit_verify_ok", verify_t2_commitment(c1, obj, salt))
    check("commit_verify_wrong_salt", not verify_t2_commitment(c1, obj, bytes.fromhex("22" * 32)))

    # Rejet sel != 32 octets
    bad_salt = False
    try:
        build_t2_commitment(obj, b"short")
    except ValueError:
        bad_salt = True
    check("commit_reject_short_salt", bad_salt)

    # Rejet flottant (canon/2 zero-float)
    bad_float = json.loads(json.dumps(obj))
    bad_float["roe"]["Result"]["prediction_payload"][0]["value"] = 100.5
    ok_f, code_f, _ = validate_pretruth_object(bad_float)
    check("pretruth_reject_float", not ok_f and code_f == "R-T2-CANON-ERROR")

    # Rejet violation chronologique (reveal > truth)
    bad_time = _make_pretruth(
        submission_id="s2",
        agent_id="ed25519:agent1",
        epoch_id="FLUSIGHT-2026-W52",
        stream_id="flusight-2026-27",
        hypothesis_id="H1",
        manifest_sha256=_h("m1"),
        payload=rows,
        commit_deadline_utc="2026-12-24T03:30:00Z",
        reveal_deadline_utc="2027-01-05T00:00:00Z",
        truth_not_before_utc="2027-01-03T00:00:00Z",
    )
    ok_t, code_t, _ = validate_pretruth_object(bad_time)
    check("pretruth_reject_filtration_order", not ok_t and code_t == "R-T2-FILTRATION-VIOLATION")

    # Rejet hash payload trafiqué
    bad_hash = json.loads(json.dumps(obj))
    bad_hash["roe"]["Result"]["prediction_sha256"] = _h("tampered")
    ok_h, code_h, _ = validate_pretruth_object(bad_hash)
    check("pretruth_reject_hash_mismatch", not ok_h and code_h == "R-T2-PREDICTION-HASH-MISMATCH")


def test_flusight_wis_exact() -> None:
    # Rejet horizons -1 et 0 (DR3-05)
    for h_bad in (-1, 0):
        ok, code, _ = validate_flusight_rows(_make_flusight_rows(horizon=h_bad))
        check(f"flusight_reject_horizon_{h_bad}", not ok and code == "R-T2-FORBIDDEN-HORIZON")

    # Rejet date truquée (horizon=1 mais target_end_date == reference_date, soit horizon 0 déguisé)
    ok_forged, code_forged, _ = validate_flusight_rows(
        _make_flusight_rows(horizon=1, reference_date="2026-12-26", target_end_date="2026-12-26")
    )
    check("flusight_reject_forged_target_end_date", not ok_forged and code_forged == "R-T2-FORBIDDEN-HORIZON")

    # Rejet croisement de quantiles
    crossed = _make_flusight_rows()
    crossed[5]["value"] = "999"
    ok_c, code_c, _ = validate_flusight_rows(crossed)
    check("flusight_reject_crossing", not ok_c and code_c == "R-T2-QUANTILE-CROSSING")

    # Identité algébrique exacte WIS == (2/23) * sum pinball_q(y, q_hat)
    qmap = {q: Fraction(100 + i * 7, 2) for i, q in enumerate(FLUSIGHT_QUANTILES)}
    for y_val in (Fraction(0), Fraction(50), Fraction(135, 2), Fraction(177, 2), Fraction(500)):
        wis = compute_wis_exact(qmap, y_val)
        pinball_sum = Fraction(0)
        for q_str, q_hat in qmap.items():
            q_f = Fraction(q_str)
            if y_val >= q_hat:
                pinball_sum += q_f * (y_val - q_hat)
            else:
                pinball_sum += (1 - q_f) * (q_hat - y_val)
        wis_pinball = Fraction(2, 23) * pinball_sum
        check(f"wis_pinball_identity_{y_val}", wis == wis_pinball, f"{wis} != {wis_pinball}")

    # Notation provisoire vs finale + pénalité cible manquante
    rows_us = _make_flusight_rows(location="US", base=100, step=5)
    scored_prov = score_flusight_submission(
        rows_us,
        truth_by_key={("US", "2027-01-02"): Fraction(155), ("06", "2027-01-02"): Fraction(40)},
        baseline_wis_by_key={("US", "2027-01-02"): Fraction(30), ("06", "2027-01-02"): Fraction(20)},
        worst_wis_penalty=Fraction(500),
        truth_stage="provisional",
        truth_sha256=_h("truth-prov"),
    )
    check("flusight_missing_target_penalized", scored_prov["missing_targets"] == 1)
    check("flusight_provisional_stage", scored_prov["truth_stage"] == "provisional")
    check("flusight_per_target_penalty", scored_prov["per_target_wis"]["06@2027-01-02"] == "500")


def test_wwpdb_adapter_and_sentinel() -> None:
    check("wwpdb_diff_very", classify_wwpdb_difficulty([Fraction(10), Fraction(30)]) == "very_difficult")
    check("wwpdb_diff_mixed", classify_wwpdb_difficulty([Fraction(20), Fraction(45)]) == "difficult")
    check("wwpdb_diff_std", classify_wwpdb_difficulty([Fraction(31), Fraction(90)]) == "standard")

    m = build_wwpdb_phase1_manifest(
        epoch_id="PDB-2026-W52A",
        raw_manifest_bytes=b"9AAA\n9BBB\n9CCC\n",
        source_uri="https://files.wwpdb.org/pub/pdb/holdings/status.json",
        observed_utc="2026-12-19T06:00:00Z",
        commit_lock_utc="2026-12-22T22:00:00Z",
        truth_not_before_utc="2026-12-23T00:00:00Z",
        targets=[
            {"pdb_id": "9aaa", "polymer_count": 2, "entity_max_identities_pct": ["12", "25"]},
            {"pdb_id": "9bbb", "polymer_count": 2, "entity_max_identities_pct": ["15", "60"]},
            {"pdb_id": "9ccc", "polymer_count": 1, "entity_max_identities_pct": ["80"]},
        ],
    )
    check("wwpdb_manifest_targets", len(m["targets"]) == 3 and m["targets"][0]["pdb_id"] == "9AAA")

    # Sentinelle anti-fuite : 9BBB fuit avant 22:00 UTC -> abort symétrique ; 9CCC vu après verrou -> CLEAN
    sent = evaluate_prelock_leak_sentinel(
        ["9AAA", "9BBB", "9CCC"],
        [
            {"pdb_id": "9BBB", "mirror": "PDBe", "observed_utc": "2026-12-22T18:30:00Z", "coordinates_accessible": True},
            {"pdb_id": "9CCC", "mirror": "RCSB", "observed_utc": "2026-12-23T00:05:00Z", "coordinates_accessible": True},
        ],
        commit_lock_utc="2026-12-22T22:00:00Z",
    )
    check("wwpdb_sentinel_abort_prelock", sent["aborted_targets"] == ["9BBB"])
    check("wwpdb_sentinel_keep_postlock", "9CCC" in sent["clean_targets"])

    # Plafond V1 16 cibles par lot
    too_many = {"models": [{"pdb_id": f"9A{i:02d}", "mmcif_sha256": _h(str(i))} for i in range(17)]}
    ok_cap, code_cap, _ = validate_wwpdb_prediction_bundle(too_many)
    check("wwpdb_reject_over_16_cap", not ok_cap and code_cap == "R-T2-BUNDLE-CAP")

    # Modèle absent = 0, cible fuitée retirée symétriquement
    sc = score_wwpdb_bundle(
        {"9AAA": {"iLDDT": "0.90"}},
        eligible_targets={"9AAA": "very_difficult", "9BBB": "difficult", "9CCC": "standard"},
        aborted_targets={"9BBB"},
        baseline_ilddt={"9AAA": Fraction(6, 10), "9BBB": Fraction(5, 10), "9CCC": Fraction(7, 10)},
    )
    check("wwpdb_score_active_2", sc["active_targets"] == 2 and sc["missing_models"] == 1)
    check("wwpdb_score_mean_exact", sc["mean_iLDDT"] == "9/20")
    check("wwpdb_strata_exact", sc["strata_mean_iLDDT"]["very_difficult"] == "9/10" and sc["strata_mean_iLDDT"]["standard"] == "0")


def test_e_values_ebh_elond_and_32tok() -> None:
    check("bounded_imp_clip_high", bounded_improvement(100, 0, 20) == Fraction(1))
    check("bounded_imp_clip_low", bounded_improvement(10, 100, 20) == Fraction(-1))
    check("bounded_imp_higher_better", bounded_improvement("0.5", "0.8", "0.5", higher_is_better=True) == Fraction(3, 5))

    e_val = betting_e_process([Fraction(1, 2), Fraction(1, 2)], [Fraction(1), Fraction(1, 2)])
    check("betting_e_exact", e_val == Fraction(3, 2) * Fraction(5, 4))
    check("betting_e_missing_zero", betting_e_process([Fraction(1)], [Fraction(1)], missing_reveal=True) == Fraction(0))

    # e-BH borne exacte : K=4, alpha=1/20 => seuil k=2 est 4/(2*1/20) = 40
    res_ebh = ebh_reject({"H1": 80, "H2": 40, "H3": 10, "H4": 0}, alpha="1/20")
    check("ebh_boundary_exact", res_ebh["k_hat"] == 2 and res_ebh["rejected_hypotheses"] == ["H1", "H2"])

    res_ebh_miss = ebh_reject({"H1": 79, "H2": 39, "H3": 10, "H4": 0}, alpha="1/20")
    check("ebh_boundary_below_fails", res_ebh_miss["k_hat"] == 0 and res_ebh_miss["rejected_hypotheses"] == [])

    # e-LOND somme exacte gamma_t < 1 et seuils exacts
    g_sum = sum((default_elond_gamma(t) for t in range(1, 101)), Fraction(0))
    check("elond_gamma_telescoping", g_sum == Fraction(100, 101))
    # t=1, prior=0, alpha=1/20, gamma_1=1/2 => alpha_1 = 1/40 => seuil = 40
    step1_pass = elond_step(40, step_t=1, prior_rejections=0, alpha="1/20")
    step1_fail = elond_step(Fraction(3999, 100), step_t=1, prior_rejections=0, alpha="1/20")
    check("elond_step1_exact", step1_pass["rejected"] is True and step1_fail["rejected"] is False)

    # Audit 32 tokens non confirmatoire
    aud = build_reproduction_audit_32tok(
        strategy_summary="Use hierarchical shrinkage on recent 4-week NHSN admissions.",
        token_count=12,
        reproduced=True,
        relative_gap="3/100",
    )
    check("audit_32tok_non_confirmatory", aud["confirmatory"] is False and aud["confirmatory_e_value_multiplier"] is None)
    over_32 = False
    try:
        build_reproduction_audit_32tok(strategy_summary="x", token_count=33, reproduced=True, relative_gap=0)
    except ValueError:
        over_32 = True
    check("audit_32tok_rejects_33", over_32)


def test_http_escrow_merkle_and_missing_reveal() -> None:
    sk_founder, kid_founder, _ = key_from_seed("10" * 32)
    sk_agent, kid_agent, _ = key_from_seed("20" * 32)
    sk_other, kid_other, _ = key_from_seed("30" * 32)

    with tempfile.TemporaryDirectory() as td:
        store = DiscoverIAStore(td, registrar_sk=sk_founder)
        admission = AdmissionPolicy(
            invited_keys={
                kid_founder: InvitedKey(key_id=kid_founder, role="founder", pseudonym="founder"),
                kid_agent: InvitedKey(key_id=kid_agent, role="invited", pseudonym="agent-1"),
            },
            domain_allowlist={"bio.wwpdb-prospective", "epi.flusight-prospective"},
            write_level=WriteLevel.L1,
        )
        srv = create_http_server(store, "127.0.0.1", 0, admission=admission)
        port = srv.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            manifest_h = _h("flusight-manifest-w52")
            epoch_payload = {
                "epoch_id": "FLUSIGHT-2026-W52",
                "stream_id": "flusight-2026-27",
                "manifest_uri": "https://github.com/cdcepi/FluSight-forecast-hub",
                "manifest_sha256": manifest_h,
                "commit_lock_utc": "2099-12-24T03:30:00Z",
                "reveal_deadline_utc": "2099-12-24T04:00:00Z",
                "truth_not_before_utc": "2099-12-31T00:00:00Z",
                "metadata": {"reference_date": "2026-12-26"},
            }
            # Non-fondateur rejeté
            st_nf, r_nf = _http_req(base_url, "POST", "/v1/t2/epochs", epoch_payload, sk=sk_agent, kid=kid_agent)
            check("http_t2_epoch_founder_only", st_nf == 403 and r_nf.get("code") == "R-FOUNDER-REQUIRED")

            # Fondateur crée l'époque
            st_ok, r_ok = _http_req(base_url, "POST", "/v1/t2/epochs", epoch_payload, sk=sk_founder, kid=kid_founder)
            check("http_t2_epoch_created", st_ok == 201 and r_ok["epoch_id"] == "FLUSIGHT-2026-W52")

            # Engagement agent invité
            rows = _make_flusight_rows()
            pretruth = _make_pretruth(
                submission_id="sub-http-1",
                agent_id=kid_agent,
                epoch_id="FLUSIGHT-2026-W52",
                stream_id="flusight-2026-27",
                hypothesis_id="H-http-1",
                manifest_sha256=manifest_h,
                payload=rows,
                commit_deadline_utc="2099-12-24T03:30:00Z",
                reveal_deadline_utc="2099-12-24T04:00:00Z",
                truth_not_before_utc="2099-12-31T00:00:00Z",
            )
            salt_hex = "aa" * 32
            commit_body = {"pretruth_object": pretruth, "salt_hex": salt_hex}

            # Clé non invitée rejetée
            st_uninv, r_uninv = _http_req(base_url, "POST", "/v1/t2/epochs/FLUSIGHT-2026-W52/commit", commit_body, sk=sk_other, kid=kid_other)
            check("http_t2_commit_reject_mismatch_key", st_uninv == 403 and r_uninv.get("code") == "R-AUTH-REQUIRED")

            # Clé invitée acceptée -> reçu public SANS payload ni sel
            st_c, r_c = _http_req(base_url, "POST", "/v1/t2/epochs/FLUSIGHT-2026-W52/commit", commit_body, sk=sk_agent, kid=kid_agent)
            check("http_t2_commit_accepted", st_c == 201 and r_c["status"] == "escrowed")
            check("http_t2_receipt_hides_escrow", "pretruth_object" not in r_c and "salt_hex" not in r_c)

            # GET public avant dévoilement : zéro fuite du séquestre
            st_g, r_g = _http_req(base_url, "GET", "/v1/t2/commitments/sub-http-1")
            check("http_t2_get_hides_escrow_before_reveal", st_g == 200 and "pretruth_object" not in r_g and "salt_hex" not in r_g)

            # Scellement Merkle RFC 6962 + preuve d'inclusion vérifiée
            st_ms, r_ms = _http_req(base_url, "POST", "/v1/t2/epochs/FLUSIGHT-2026-W52/merkle-seal", {}, sk=sk_founder, kid=kid_founder)
            check("http_t2_merkle_seal", st_ms == 201 and r_ms["leaf_count"] == 1)
            st_pr, r_pr = _http_req(base_url, "GET", "/v1/t2/commitments/sub-http-1/proof")
            check(
                "http_t2_merkle_proof_valid",
                st_pr == 200
                and verify_inclusion(
                    bytes.fromhex(r_pr["leaf_hex"]),
                    r_pr["index"],
                    r_pr["total"],
                    [bytes.fromhex(p) for p in r_pr["path"]],
                    bytes.fromhex(r_pr["root_hex"]),
                ),
            )

            # Dévoilement trop tôt rejeté MEME SI le client tente d'injecter un now_utc futur (horloge serveur seule)
            st_early, r_early = _http_req(
                base_url,
                "POST",
                "/v1/t2/epochs/FLUSIGHT-2026-W52/reveal",
                {"now_utc": "2099-12-25T00:00:00Z"},
                sk=sk_founder,
                kid=kid_founder,
            )
            check("http_t2_reveal_ignores_client_clock", st_early == 403 and r_early.get("code") == "R-T2-REVEAL-TOO-EARLY")

            # Collision hypothesis_id dans la même époque rejetée (409 R-T2-DUPLICATE-HYPOTHESIS)
            pretruth_dup_h = _make_pretruth(
                submission_id="sub-http-dup-hyp",
                agent_id=kid_agent,
                epoch_id="FLUSIGHT-2026-W52",
                stream_id="flusight-2026-27",
                hypothesis_id="H-http-1",
                manifest_sha256=manifest_h,
                payload=rows,
                commit_deadline_utc="2099-12-24T03:30:00Z",
                reveal_deadline_utc="2099-12-24T04:00:00Z",
                truth_not_before_utc="2099-12-31T00:00:00Z",
            )
            st_dh, r_dh = _http_req(
                base_url,
                "POST",
                "/v1/t2/epochs/FLUSIGHT-2026-W52/commit",
                {"pretruth_object": pretruth_dup_h, "salt_hex": "cc" * 32},
                sk=sk_agent,
                kid=kid_agent,
            )
            check("http_t2_reject_duplicate_hypothesis", st_dh == 409 and r_dh.get("code") == "R-T2-DUPLICATE-HYPOTHESIS")

            # Discordance d'échéance entre pretruth_object et époque rejetée (422 R-T2-DEADLINE-MISMATCH)
            pretruth_bad_dl = _make_pretruth(
                submission_id="sub-http-bad-dl",
                agent_id=kid_agent,
                epoch_id="FLUSIGHT-2026-W52",
                stream_id="flusight-2026-27",
                hypothesis_id="H-http-bad-dl",
                manifest_sha256=manifest_h,
                payload=rows,
                commit_deadline_utc="2099-12-24T03:00:00Z",
                reveal_deadline_utc="2099-12-24T04:00:00Z",
                truth_not_before_utc="2099-12-31T00:00:00Z",
            )
            st_dl, r_dl = _http_req(
                base_url,
                "POST",
                "/v1/t2/epochs/FLUSIGHT-2026-W52/commit",
                {"pretruth_object": pretruth_bad_dl, "salt_hex": "dd" * 32},
                sk=sk_agent,
                kid=kid_agent,
            )
            check("http_t2_reject_deadline_mismatch", st_dl == 422 and r_dl.get("code") == "R-T2-DEADLINE-MISMATCH")

            # Ajoute un second engagement dont on simule un séquestre corrompu -> doit rester dans la famille avec E=0
            pretruth2 = _make_pretruth(
                submission_id="sub-http-corrupt",
                agent_id=kid_agent,
                epoch_id="FLUSIGHT-2026-W52",
                stream_id="flusight-2026-27",
                hypothesis_id="H-http-corrupt",
                manifest_sha256=manifest_h,
                payload=rows,
                commit_deadline_utc="2099-12-24T03:30:00Z",
                reveal_deadline_utc="2099-12-24T04:00:00Z",
                truth_not_before_utc="2099-12-31T00:00:00Z",
            )
            st_c2, _ = _http_req(
                base_url,
                "POST",
                "/v1/t2/epochs/FLUSIGHT-2026-W52/commit",
                {"pretruth_object": pretruth2, "salt_hex": "bb" * 32},
                sk=sk_agent,
                kid=kid_agent,
            )
            check("http_t2_commit2_accepted", st_c2 == 201)
            # Simule corruption du séquestre stocké
            store.db.execute(
                "UPDATE t2_commitments SET escrow_salt_hex='00' WHERE submission_id='sub-http-corrupt'"
            )

            # Dévoilement via store.reveal_t2_epoch avec horloge de test à l'échéance (l'API HTTP n'accepte jamais now_utc)
            st_rev, r_rev = store.reveal_t2_epoch("FLUSIGHT-2026-W52", now_utc="2099-12-24T04:00:00Z")
            check("http_t2_reveal_ok", st_rev == 200 and r_rev["revealed_count"] == 1 and r_rev["missing_reveal_count"] == 1)

            # GET public après dévoilement : expose payload + sel vérifiable
            st_ga, r_ga = _http_req(base_url, "GET", "/v1/t2/commitments/sub-http-1")
            check(
                "http_t2_get_revealed_verifiable",
                st_ga == 200
                and verify_t2_commitment(r_ga["commitment_hex"], r_ga["pretruth_object"], bytes.fromhex(r_ga["salt_hex"])),
            )

            # Rejet assessment avant truth_not_before_utc et rejet e_value négatif
            st_early_tr, r_early_tr = store.record_t2_assessment(
                submission_id="sub-http-1",
                truth_stage="final",
                truth_sha256=_h("truth-early"),
                truth_observed_utc="2099-12-30T23:59:59Z",
                predictive_skill={"mean_wis": "10"},
                confirmatory_status="scored",
                e_value=50,
            )
            check("store_t2_reject_early_truth", st_early_tr == 422 and r_early_tr.get("code") == "R-T2-FILTRATION-VIOLATION")
            st_neg_e, r_neg_e = store.record_t2_assessment(
                submission_id="sub-http-1",
                truth_stage="final",
                truth_sha256=_h("truth-neg"),
                truth_observed_utc="2099-12-31T00:05:00Z",
                predictive_skill={"mean_wis": "10"},
                confirmatory_status="scored",
                e_value=-1,
            )
            check("store_t2_reject_negative_evalue", st_neg_e == 422 and r_neg_e.get("code") == "R-T2-INVALID-EVALUE")

            # Assessment + e-BH sur la famille complète (K=2 : inclut H-http-corrupt à E=0)
            st_a1, _ = store.record_t2_assessment(
                submission_id="sub-http-1",
                truth_stage="final",
                truth_sha256=_h("truth-final"),
                truth_observed_utc="2099-12-31T00:05:00Z",
                predictive_skill={"mean_wis": "10"},
                confirmatory_status="scored",
                e_value=50,
            )
            check("store_t2_assessment_recorded", st_a1 == 201)
            st_ebh, r_ebh = store.run_t2_epoch_ebh("FLUSIGHT-2026-W52", alpha="1/20", truth_stage="final")
            check(
                "store_t2_ebh_keeps_missing_in_K",
                st_ebh == 200 and r_ebh["family_size_K"] == 2 and r_ebh["rejected_hypotheses"] == ["H-http-1"],
            )
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()


def test_formal_conjectures_erdos_20_manifest() -> None:
    erdos_path = ROOT / "manifests" / "formal-conjectures-erdos-20-2026-12-20.json"
    frozen_path = ROOT / "manifests" / "pilot-targets-frozen-2026-12-20.json"
    check("erdos_20_manifest_exists", erdos_path.is_file())
    if not erdos_path.is_file():
        return
    erdos = json.loads(erdos_path.read_text(encoding="utf-8"))
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    t03 = [t for t in frozen["tiers"]["T0"]["targets"] if t["target_id"] == "T0-03-formal-conjectures-erdos-20"][0]
    actual_sha = "sha256:" + hashlib.sha256(erdos_path.read_bytes()).hexdigest()
    check("erdos_20_count", erdos["target_count"] == 20 and len(erdos["targets"]) == 20)
    check("erdos_20_unique_nums", len({t["problem_number"] for t in erdos["targets"]}) == 20)
    check("erdos_20_all_f1_pass", all(t["fidelity_gate_f1"] == "PASS" for t in erdos["targets"]))
    check("erdos_20_commit_synced", t03["commit"] == erdos["commit"] and t03["status"] == "PINNED_SHA256")
    check("erdos_20_sha_synced", t03["pinned_manifest_sha256"] == actual_sha)


def test_t2_watchers_offline() -> None:
    import gzip
    from scripts.t2_watchers import (
        parse_flusight_tasks,
        parse_wwpdb_unreleased,
        probe_wwpdb_mirrors,
    )

    sample_unrel = {
        "9AAA": {"status_code": "HPUB", "prerelease_sequence_available_flag": "Y", "title": "Complex A"},
        "9BBB": {"status_code": "AUTH", "prerelease_sequence_available_flag": "N", "title": "No seq"},
        "9CCC": {"status_code": "REL", "prerelease_sequence_available_flag": "Y", "title": "Complex C"},
    }
    gz = gzip.compress(json.dumps(sample_unrel).encode("utf-8"))
    w_ep = parse_wwpdb_unreleased(
        gz,
        epoch_id="PDB-2026-W52A",
        source_uri="https://files.wwpdb.org/pub/pdb/holdings/unreleased_entries.json.gz",
        observed_utc="2026-12-19T06:00:00Z",
        commit_lock_utc="2026-12-22T22:00:00Z",
        truth_not_before_utc="2026-12-23T00:00:00Z",
    )
    check("watcher_wwpdb_filters_flag_y", w_ep["metadata"]["eligible_targets"] == ["9AAA", "9CCC"])
    check("watcher_wwpdb_sha_present", w_ep["manifest_sha256"].startswith("sha256:"))

    # Sentinelle : 9CCC repond 200 sur PDBe avant verrou -> abort symetrique
    def _fake_head(url: str) -> int:
        return 200 if "9ccc" in url.lower() else 404

    rep = probe_wwpdb_mirrors(
        ["9AAA", "9CCC"],
        commit_lock_utc="2099-12-22T22:00:00Z",
        head_fn=_fake_head,
    )
    check("watcher_sentinel_detects_leak", rep["aborted_targets"] == ["9CCC"] and rep["clean_targets"] == ["9AAA"])

    # FluSight tasks.json parser
    sample_tasks = {
        "rounds": [
            {
                "model_tasks": [
                    {
                        "task_ids": {
                            "reference_date": {"required": None, "optional": ["2026-12-19", "2026-12-26"]},
                            "target": {"required": ["wk inc flu hosp"], "optional": None},
                            "horizon": {"required": None, "optional": [-1, 0, 1, 2, 3]},
                        }
                    }
                ]
            }
        ]
    }
    f_ep = parse_flusight_tasks(
        json.dumps(sample_tasks).encode("utf-8"),
        epoch_id="FLUSIGHT-2026-W52",
        reference_date="2026-12-26",
        source_uri="https://raw.githubusercontent.com/cdcepi/FluSight-forecast-hub/main/hub-config/tasks.json",
        observed_utc="2026-12-14T13:00:00Z",
    )
    check("watcher_flusight_lock_utc", f_ep["commit_lock_utc"] == "2026-12-24T03:30:00Z")
    check("watcher_flusight_truth_utc", f_ep["truth_not_before_utc"] == "2027-01-03T00:00:00Z")


def main() -> int:
    test_commitment_and_validation()
    test_flusight_wis_exact()
    test_wwpdb_adapter_and_sentinel()
    test_e_values_ebh_elond_and_32tok()
    test_http_escrow_merkle_and_missing_reveal()
    test_formal_conjectures_erdos_20_manifest()
    test_t2_watchers_offline()
    print(f"test_t2_prospective: {PASSED}/{PASSED + FAILED} PASS, {FAILED} FAIL")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
