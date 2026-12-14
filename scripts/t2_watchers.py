#!/usr/bin/env python3
"""Veilleurs reseau reels Tier T2 (DR3-05) : wwPDB Phase-I, sentinelle anti-fuite 6h et CDC FluSight.

Zero dependance externe (stdlib urllib/gzip + discoveria_core).
Chaque capteur enregistre l'URI source, l'horodatage UTC d'observation et l'empreinte SHA-256
des octets bruts avant tout parsing, puis peut enregistrer l'epoque ou declencher un abort
symetrique sur l'API DiscoverIA via requete HTTP Ed25519 signee fondateur.
"""

from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import json
import pathlib
import sys
import urllib.error
import urllib.request
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from discoveria_core.canon import key_from_seed, sign_http_request  # noqa: E402
from discoveria_core.store import utc_now_iso  # noqa: E402
from discoveria_core.t2_prospective import (  # noqa: E402
    WWPDB_MAX_TARGETS_PER_BUNDLE,
    evaluate_prelock_leak_sentinel,
)

WWPDB_UNRELEASED_URL = "https://files.wwpdb.org/pub/pdb/holdings/unreleased_entries.json.gz"
FLUSIGHT_TASKS_URL = "https://raw.githubusercontent.com/cdcepi/FluSight-forecast-hub/main/hub-config/tasks.json"
FLUSIGHT_TARGET_CSV_URL = (
    "https://raw.githubusercontent.com/cdcepi/FluSight-forecast-hub/main/target-data/target-hospital-admissions.csv"
)
USER_AGENT = "DiscoverIA-T2-Watcher/1.0 (+https://github.com/discoveria-ai/discoveria-core)"


def _http_get_bytes(url: str, timeout: float = 30.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _http_head_status(url: str, timeout: float = 10.0) -> int:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except Exception:
        return 0


def _post_founder_api(
    api_url: str,
    path: str,
    payload: dict[str, Any],
    key_file: pathlib.Path,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    key_data = json.loads(key_file.read_text(encoding="utf-8"))
    sk, kid, _ = key_from_seed(key_data["seed_hex"])
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
    headers.update(sign_http_request("POST", path, body, sk, kid))
    req = urllib.request.Request(api_url.rstrip("/") + path, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        return exc.code, json.loads(raw) if raw else {}


def parse_wwpdb_unreleased(
    raw_bytes: bytes,
    *,
    epoch_id: str,
    source_uri: str,
    observed_utc: str,
    commit_lock_utc: str,
    truth_not_before_utc: str,
    max_targets: int = WWPDB_MAX_TARGETS_PER_BUNDLE,
    status_filter: tuple[str, ...] = ("REL", "HPUB", "HOLD"),
) -> dict[str, Any]:
    """Parse `unreleased_entries.json[.gz]` et extrait un jeu gelé de cibles Phase-I (prerelease_sequence_available_flag == 'Y')."""
    raw_sha = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
    json_bytes = gzip.decompress(raw_bytes) if raw_bytes[:2] == b"\x1f\x8b" else raw_bytes
    entries = json.loads(json_bytes.decode("utf-8"))
    if not isinstance(entries, dict):
        raise ValueError("wwPDB unreleased_entries payload must be a JSON object")

    eligible: list[dict[str, Any]] = []
    for pdb_id, meta in sorted(entries.items()):
        if not isinstance(meta, dict):
            continue
        if str(meta.get("prerelease_sequence_available_flag", "")).upper() != "Y":
            continue
        scode = str(meta.get("status_code", "")).upper()
        if status_filter and scode not in status_filter:
            continue
        eligible.append(
            {
                "pdb_id": str(pdb_id).upper(),
                "status_code": scode,
                "deposit_date": str(meta.get("deposit_date", "")),
                "title": str(meta.get("title", ""))[:160],
            }
        )

    selected = eligible[:max_targets]
    return {
        "epoch_id": epoch_id,
        "stream_id": "wwpdb-weekly",
        "manifest_uri": source_uri,
        "manifest_sha256": raw_sha,
        "commit_lock_utc": commit_lock_utc,
        "reveal_deadline_utc": commit_lock_utc,
        "truth_not_before_utc": truth_not_before_utc,
        "metadata": {
            "observed_utc": observed_utc,
            "raw_bytes": len(raw_bytes),
            "total_unreleased_entries": len(entries),
            "total_prerelease_flag_y": len(eligible),
            "eligible_targets": [t["pdb_id"] for t in selected],
            "target_details": selected,
        },
    }


def probe_wwpdb_mirrors(
    target_ids: list[str],
    *,
    commit_lock_utc: str,
    sentinel_window_hours: int = 6,
    head_fn=_http_head_status,
) -> dict[str, Any]:
    """Sonde les miroirs wwPDB/RCSB/PDBe pour detecter toute fuite de coordonnees avant `commit_lock_utc`."""
    observations: list[dict[str, Any]] = []
    now = utc_now_iso()
    for raw_id in target_ids:
        tid = raw_id.upper()
        low = tid.lower()
        mid = low[1:3] if len(low) >= 3 else low
        mirrors = (
            ("wwPDB", f"https://files.wwpdb.org/pub/pdb/data/structures/divided/mmCIF/{mid}/{low}.cif.gz"),
            ("RCSB", f"https://files.rcsb.org/download/{tid}.cif.gz"),
            ("PDBe", f"https://www.ebi.ac.uk/pdbe/entry-files/download/{low}.cif"),
        )
        for mirror_name, url in mirrors:
            code = head_fn(url)
            observations.append(
                {
                    "pdb_id": tid,
                    "mirror": mirror_name,
                    "url": url,
                    "http_status": code,
                    "observed_utc": now,
                    "coordinates_accessible": (code == 200),
                }
            )
    report = evaluate_prelock_leak_sentinel(
        target_ids,
        observations,
        commit_lock_utc=commit_lock_utc,
        sentinel_window_hours=sentinel_window_hours,
    )
    report["probes_run"] = len(observations)
    return report


def parse_flusight_tasks(
    raw_bytes: bytes,
    *,
    epoch_id: str,
    reference_date: str,
    source_uri: str,
    observed_utc: str,
) -> dict[str, Any]:
    """Valide `hub-config/tasks.json` de CDC FluSight et construit l'enregistrement d'epoque horizon >= 1."""
    raw_sha = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
    doc = json.loads(raw_bytes.decode("utf-8"))
    rounds = doc.get("rounds", [])
    if not isinstance(rounds, list) or not rounds:
        raise ValueError("FluSight tasks.json missing rounds")

    found_ref = False
    found_target = False
    max_horizon = 0
    for rnd in rounds:
        for mt in rnd.get("model_tasks", []):
            tids = mt.get("task_ids", {})
            ref_cfg = tids.get("reference_date", {})
            ref_vals = (ref_cfg.get("required") or []) + (ref_cfg.get("optional") or [])
            if reference_date in ref_vals:
                found_ref = True
            tgt_cfg = tids.get("target", {})
            tgt_vals = (tgt_cfg.get("required") or []) + (tgt_cfg.get("optional") or [])
            if "wk inc flu hosp" in tgt_vals:
                found_target = True
            hor_cfg = tids.get("horizon", {})
            hor_vals = (hor_cfg.get("required") or []) + (hor_cfg.get("optional") or [])
            for h in hor_vals:
                if isinstance(h, int) and h > max_horizon:
                    max_horizon = h

    if not found_ref:
        raise ValueError(f"reference_date {reference_date!r} not declared in FluSight tasks.json")
    if not found_target:
        raise ValueError("target 'wk inc flu hosp' not found in FluSight tasks.json")
    if max_horizon < 1:
        raise ValueError("FluSight tasks.json does not expose prospective horizon >= 1")

    # reference_date est un samedi ; echeance CDC = mercredi precedent 23:00 EST = jeudi 04:00 UTC ;
    # verrou DiscoverIA = jeudi 03:30 UTC (30 min avant CDC) ; verite h=+1 >= reference_date + 8 jours.
    ref_dt = datetime.date.fromisoformat(reference_date)
    lock_day = ref_dt - datetime.timedelta(days=2)  # jeudi precedent le samedi reference_date
    truth_day = ref_dt + datetime.timedelta(days=8)  # dimanche apres fin de semaine h=+1
    commit_lock_utc = f"{lock_day.isoformat()}T03:30:00Z"
    reveal_deadline_utc = f"{lock_day.isoformat()}T04:00:00Z"
    truth_not_before_utc = f"{truth_day.isoformat()}T00:00:00Z"

    return {
        "epoch_id": epoch_id,
        "stream_id": "flusight-2026-27",
        "manifest_uri": source_uri,
        "manifest_sha256": raw_sha,
        "commit_lock_utc": commit_lock_utc,
        "reveal_deadline_utc": reveal_deadline_utc,
        "truth_not_before_utc": truth_not_before_utc,
        "metadata": {
            "observed_utc": observed_utc,
            "raw_bytes": len(raw_bytes),
            "reference_date": reference_date,
            "target_name": "wk inc flu hosp",
            "horizon_min": 1,
            "horizon_max_hub": max_horizon,
            "target_end_date_h1": (ref_dt + datetime.timedelta(days=7)).isoformat(),
        },
    }


def cmd_wwpdb_phase1(args: argparse.Namespace) -> int:
    raw = pathlib.Path(args.fixture).read_bytes() if args.fixture else _http_get_bytes(args.url)
    payload = parse_wwpdb_unreleased(
        raw,
        epoch_id=args.epoch_id,
        source_uri=args.url,
        observed_utc=utc_now_iso(),
        commit_lock_utc=args.commit_lock_utc,
        truth_not_before_utc=args.truth_not_before_utc,
        max_targets=args.max_targets,
    )
    out: dict[str, Any] = {"watcher": "wwpdb-phase1", "epoch_payload": payload}
    if args.post_api:
        st, resp = _post_founder_api(args.post_api, "/v1/t2/epochs", payload, pathlib.Path(args.key_file))
        out["api_status"] = st
        out["api_response"] = resp
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def cmd_wwpdb_sentinel(args: argparse.Namespace) -> int:
    targets = [t.strip().upper() for t in args.targets.split(",") if t.strip()]
    report = probe_wwpdb_mirrors(
        targets,
        commit_lock_utc=args.commit_lock_utc,
        sentinel_window_hours=args.window_hours,
    )
    out: dict[str, Any] = {"watcher": "wwpdb-leak-sentinel", "report": report}
    if args.post_api and report["aborted_targets"]:
        st, resp = _post_founder_api(
            args.post_api,
            f"/v1/t2/epochs/{args.epoch_id}/abort-targets",
            {"leaked_targets": report["aborted_targets"], "reason": "LEAKED_PRELOCK"},
            pathlib.Path(args.key_file),
        )
        out["api_status"] = st
        out["api_response"] = resp
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def cmd_flusight_sync(args: argparse.Namespace) -> int:
    raw = pathlib.Path(args.fixture).read_bytes() if args.fixture else _http_get_bytes(args.url)
    payload = parse_flusight_tasks(
        raw,
        epoch_id=args.epoch_id,
        reference_date=args.reference_date,
        source_uri=args.url,
        observed_utc=utc_now_iso(),
    )
    out: dict[str, Any] = {"watcher": "flusight-sync", "epoch_payload": payload}
    if args.post_api:
        st, resp = _post_founder_api(args.post_api, "/v1/t2/epochs", payload, pathlib.Path(args.key_file))
        out["api_status"] = st
        out["api_response"] = resp
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DiscoverIA T2 prospective watchers (wwPDB & CDC FluSight)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_w = sub.add_parser("wwpdb-phase1", help="Capture le manifeste wwPDB Phase-I et prepare l'epoque")
    p_w.add_argument("--epoch-id", default="PDB-2026-W52A")
    p_w.add_argument("--commit-lock-utc", default="2026-12-22T22:00:00Z")
    p_w.add_argument("--truth-not-before-utc", default="2026-12-23T00:00:00Z")
    p_w.add_argument("--max-targets", type=int, default=WWPDB_MAX_TARGETS_PER_BUNDLE)
    p_w.add_argument("--url", default=WWPDB_UNRELEASED_URL)
    p_w.add_argument("--fixture", default=None)
    p_w.add_argument("--post-api", default=None)
    p_w.add_argument("--key-file", default=None)
    p_w.set_defaults(func=cmd_wwpdb_phase1)

    p_s = sub.add_parser("wwpdb-leak-sentinel", help="Sonde les miroirs wwPDB/RCSB/PDBe avant verrou")
    p_s.add_argument("--epoch-id", default="PDB-2026-W52A")
    p_s.add_argument("--targets", required=True, help="Liste PDB separee par virgules (ex: 9AAA,9BBB)")
    p_s.add_argument("--commit-lock-utc", required=True)
    p_s.add_argument("--window-hours", type=int, default=6)
    p_s.add_argument("--post-api", default=None)
    p_s.add_argument("--key-file", default=None)
    p_s.set_defaults(func=cmd_wwpdb_sentinel)

    p_f = sub.add_parser("flusight-sync", help="Verifie CDC FluSight tasks.json et prepare l'epoque horizon >= 1")
    p_f.add_argument("--epoch-id", default="FLUSIGHT-2026-W52")
    p_f.add_argument("--reference-date", default="2026-12-26")
    p_f.add_argument("--url", default=FLUSIGHT_TASKS_URL)
    p_f.add_argument("--fixture", default=None)
    p_f.add_argument("--post-api", default=None)
    p_f.add_argument("--key-file", default=None)
    p_f.set_defaults(func=cmd_flusight_sync)

    args = parser.parse_args(argv)
    if args.post_api and not args.key_file:
        parser.error("--key-file is required with --post-api")
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
