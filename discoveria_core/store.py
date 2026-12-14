"""Moteur de stockage SQLite WAL (Journal, Index, Coordination/Baux, Blobs CAS, Delegations RGPD, Paquets xor8)."""

from __future__ import annotations

import datetime
import json
import os
import pathlib
import re
import sqlite3
import tempfile
import threading
import time
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .applicability import applicability
from .canon import (
    jcs,
    roe_canon,
    sha256_hex,
    sign_pack_manifest,
    verify_batch_envelope,
    verify_delegation,
    verify_roe,
)
from .edges import (
    MECHANICAL_CHECK_PROPS,
    V1_ENABLED,
    check_edges,
    check_eliminated_space_semantics,
    check_impasse_gate,
    human_signer_keys,
    is_f2_statement_fidelity,
    is_resolved_claim,
)
from .merkle import merkle_path, mth
from .schemas import SchemaRegistry, get_registry
from .t2_prospective import (
    T2_ALLOWED_STREAMS,
    T2_STREAM_DOMAINS,
    build_t2_commitment,
    ebh_reject,
    parse_exact_rational,
    parse_utc_iso,
    validate_flusight_rows,
    validate_pretruth_object,
    validate_wwpdb_prediction_bundle,
    verify_t2_commitment,
)
from .xor8 import build_xor8, coarse_key, exact_key, serialize_xor8, tag64

HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
DOMAIN_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}\Z")
GEN_SEG_RE = re.compile(r"^g[1-9][0-9]{0,9}\Z")

PRAGMA_SQL = (
    "PRAGMA journal_mode=WAL",
    "PRAGMA synchronous=FULL",
    "PRAGMA foreign_keys=ON",
    "PRAGMA busy_timeout=15000",
)

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=15000;

CREATE TABLE IF NOT EXISTS objects (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  domain TEXT NOT NULL,
  author_key TEXT NOT NULL,
  created_at TEXT NOT NULL,
  received_at TEXT NOT NULL,
  shard TEXT NOT NULL,
  seq INTEGER NOT NULL,
  canonical BLOB NOT NULL,
  full_json BLOB NOT NULL,
  UNIQUE(shard, seq)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS edges (
  src TEXT NOT NULL,
  type TEXT NOT NULL,
  dst TEXT NOT NULL,
  PRIMARY KEY(src, type, dst)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS edges_dst ON edges(dst, type);

CREATE TABLE IF NOT EXISTS impasse_index (
  id TEXT PRIMARY KEY,
  class TEXT NOT NULL,
  epistemic_type TEXT NOT NULL,
  exact_key TEXT NOT NULL,
  coarse_key TEXT NOT NULL,
  statement_hash TEXT NOT NULL,
  domain TEXT NOT NULL,
  replayable INTEGER NOT NULL DEFAULT 0,
  detail_json BLOB NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS impasse_coarse ON impasse_index(domain, coarse_key);
CREATE INDEX IF NOT EXISTS impasse_domain ON impasse_index(domain, statement_hash);

CREATE TABLE IF NOT EXISTS shard_seq (
  shard TEXT PRIMARY KEY,
  next INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS batches (
  principal TEXT NOT NULL,
  idem_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  batch_id TEXT NOT NULL,
  response BLOB NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY(principal, idem_key)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS leases (
  lease_id TEXT PRIMARY KEY,
  work_key TEXT NOT NULL,
  shard TEXT NOT NULL,
  holder_key TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('soft','hard','released')),
  model_class TEXT NOT NULL,
  max_wall_s INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  progress_hash TEXT,
  UNIQUE(work_key, holder_key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS leases_work ON leases(work_key, expires_at);

CREATE TABLE IF NOT EXISTS delegations (
  handle TEXT PRIMARY KEY,
  fleet_key TEXT NOT NULL,
  orcid TEXT NOT NULL,
  cert_json BLOB NOT NULL,
  created_at TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS delegations_fleet ON delegations(fleet_key);

CREATE TABLE IF NOT EXISTS pack_generations (
  domain TEXT PRIMARY KEY,
  generation INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS ops_audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  event TEXT NOT NULL,
  actor TEXT NOT NULL,
  prev_state TEXT,
  new_state TEXT,
  reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS t2_epochs (
  epoch_id TEXT PRIMARY KEY,
  stream_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  manifest_uri TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  commit_lock_utc TEXT NOT NULL,
  reveal_deadline_utc TEXT NOT NULL,
  truth_not_before_utc TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open','locked','revealed','aborted')),
  aborted_targets_json BLOB NOT NULL,
  metadata_json BLOB NOT NULL,
  created_at TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS t2_commitments (
  submission_id TEXT PRIMARY KEY,
  epoch_id TEXT NOT NULL,
  stream_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  hypothesis_id TEXT NOT NULL,
  commitment_hex TEXT NOT NULL UNIQUE,
  received_at_utc TEXT NOT NULL,
  server_sig TEXT,
  status TEXT NOT NULL CHECK (status IN ('escrowed','revealed','missing_reveal','invalidated')),
  escrow_payload_json BLOB,
  escrow_salt_hex TEXT,
  merkle_batch_id TEXT,
  UNIQUE(epoch_id, hypothesis_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS t2_commit_epoch ON t2_commitments(epoch_id, received_at_utc);

CREATE TABLE IF NOT EXISTS t2_merkle_batches (
  batch_id TEXT PRIMARY KEY,
  epoch_id TEXT NOT NULL,
  root_hex TEXT NOT NULL,
  leaf_count INTEGER NOT NULL,
  leaf_ids_json BLOB NOT NULL,
  created_at TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS t2_assessments (
  assessment_id TEXT PRIMARY KEY,
  submission_id TEXT NOT NULL,
  epoch_id TEXT NOT NULL,
  hypothesis_id TEXT NOT NULL,
  truth_stage TEXT NOT NULL CHECK (truth_stage IN ('provisional','final')),
  truth_sha256 TEXT NOT NULL,
  truth_observed_utc TEXT NOT NULL,
  predictive_skill_json BLOB NOT NULL,
  confirmatory_status TEXT NOT NULL,
  e_value_str TEXT NOT NULL,
  reproduction_audit_json BLOB,
  created_at TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS t2_assess_epoch ON t2_assessments(epoch_id, hypothesis_id);
"""

SOFT_TTL = 120
HARD_CAP = 900
SOFT_MAX = 3


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def shard_of(rid: str) -> str:
    return "s" + rid.split(":")[2][:2]


def open_db(path: str | pathlib.Path, *, init_schema: bool = True) -> sqlite3.Connection:
    # check_same_thread=False permet uniquement a DiscoverIAStore.close() de fermer proprement
    # les connexions thread-local lors de l'arret ; chaque thread conserve sa propre connexion isolee.
    db = sqlite3.connect(str(path), timeout=30, isolation_level=None, check_same_thread=False)
    if init_schema:
        for stmt in SCHEMA_SQL.split(";"):
            if stmt.strip():
                db.execute(stmt)
    else:
        for stmt in PRAGMA_SQL:
            db.execute(stmt)
    return db


def _begin_immediate(db: sqlite3.Connection, max_attempts: int = 20) -> None:
    for attempt in range(max_attempts):
        try:
            db.execute("BEGIN IMMEDIATE")
            return
        except sqlite3.OperationalError:
            if attempt == max_attempts - 1:
                raise
            time.sleep(0.01 * (attempt + 1))


def _safe_rollback(db: sqlite3.Connection) -> None:
    if db.in_transaction:
        db.execute("ROLLBACK")


def _atomic_write_bytes(dest: pathlib.Path, payload: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _build_detail_record(o: dict[str, Any]) -> dict[str, Any]:
    imp = o["body"]["impasse"]
    rec: dict[str, Any] = {
        "receipt_id": o["id"],
        "class": imp["class"],
        "epistemic_type": imp["epistemic_type"],
        "status": "active",
        "tier": 1,
        "statement_hash": imp["target"]["statement_hash"],
        "scope": imp["scope"],
        "rules_out": imp.get("rules_out"),
    }
    if imp["class"] == "execution_failure":
        rec["replayable"] = imp.get("replay") is not None
    return rec


def _fetch_object_json(
    db: sqlite3.Connection,
    oid: str,
    batch_objs: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    if oid in batch_objs:
        return batch_objs[oid]
    row = db.execute("SELECT full_json FROM objects WHERE id=?", (oid,)).fetchone()
    return json.loads(row[0]) if row else None


def _authorized_human_keys(
    db: sqlite3.Connection, trusted_human_keys: set[str] | None
) -> set[str]:
    """Cles humaines nommees autorisees pour F2/exposition : registre explicite + delegations enregistrees."""
    auth = set(trusted_human_keys or ())
    for (cert_raw,) in db.execute("SELECT cert_json FROM delegations").fetchall():
        try:
            cert = json.loads(cert_raw)
        except Exception:
            continue
        for s in cert.get("signatures") or ():
            if isinstance(s, dict) and s.get("role") == "human" and isinstance(s.get("key_id"), str):
                auth.add(s["key_id"])
    return auth


def _origin_keys_for_proposition(db: sqlite3.Connection, prop: dict[str, Any]) -> set[str]:
    """Ensemble des cles associees a l'origine d'une Proposition (auteur, co-signataires, meme ORCID delegue)."""
    origin = {prop["author_key"]} | human_signer_keys(prop)
    # Si une cle d'origine est liee a un ORCID dans delegations, exclure toutes les cles humaines/flottes du meme ORCID
    placeholders = ",".join("?" for _ in origin)
    orcids = {
        r[0]
        for r in db.execute(
            f"SELECT DISTINCT orcid FROM delegations WHERE fleet_key IN ({placeholders})",
            tuple(origin),
        ).fetchall()
    }
    if orcids:
        ph_o = ",".join("?" for _ in orcids)
        for fk, cert_raw in db.execute(
            f"SELECT fleet_key, cert_json FROM delegations WHERE orcid IN ({ph_o})",
            tuple(orcids),
        ).fetchall():
            origin.add(fk)
            try:
                cert = json.loads(cert_raw)
                for s in cert.get("signatures") or ():
                    if isinstance(s, dict) and isinstance(s.get("key_id"), str):
                        origin.add(s["key_id"])
            except Exception:
                pass
    return origin


def _resolve_target_propositions(
    db: sqlite3.Connection,
    o: dict[str, Any],
    kind_of: dict[str, str],
    batch_objs: dict[str, dict[str, Any]],
) -> list[str]:
    """Resout toutes les Propositions cibles (directes ou indirectes via Result/Artifact, y compris challenges)."""
    props: set[str] = set()
    mid_nodes: set[str] = set()
    for e in o.get("edges", []):
        dst = e.get("to")
        if not dst:
            continue
        k = kind_of.get(dst)
        if k == "Proposition":
            props.add(dst)
        elif k in ("Result", "Artifact"):
            mid_nodes.add(dst)

    for mid in mid_nodes:
        for (p_dst,) in db.execute(
            "SELECT e.dst FROM edges e JOIN objects o ON o.id = e.dst "
            "WHERE e.src=? AND e.type IN ('supports','tests','derives_from') AND o.kind='Proposition'",
            (mid,),
        ).fetchall():
            props.add(p_dst)
        if mid in batch_objs:
            for e2 in batch_objs[mid].get("edges", []):
                if e2.get("type") in ("supports", "tests", "derives_from") and kind_of.get(e2.get("to")) == "Proposition":
                    props.add(e2["to"])
    return sorted(props)


def _collect_assessments_for_proposition(
    db: sqlite3.Connection,
    prop_id: str,
    batch_objs: dict[str, dict[str, Any]] | None = None,
    exclude_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Recupere uniquement les attestations positives (verifies/supports, JAMAIS challenges) liees a une Proposition."""
    excluded = exclude_ids or set()
    linked_targets: set[str] = {prop_id}
    for (src,) in db.execute(
        "SELECT src FROM edges WHERE dst=? AND type IN ('supports','tests','derives_from')",
        (prop_id,),
    ).fetchall():
        if src not in excluded:
            linked_targets.add(src)

    if batch_objs:
        for oid, obj in batch_objs.items():
            if oid in excluded:
                continue
            for e in obj.get("edges", []):
                if e.get("to") == prop_id and e.get("type") in ("supports", "tests", "derives_from"):
                    linked_targets.add(oid)

    assessment_ids: set[str] = set()
    placeholders = ",".join("?" for _ in linked_targets)
    for (src,) in db.execute(
        f"SELECT DISTINCT e.src FROM edges e JOIN objects o ON o.id = e.src "
        f"WHERE e.dst IN ({placeholders}) AND e.type IN ('verifies','supports') "
        f"AND o.kind = 'Assessment'",
        tuple(linked_targets),
    ).fetchall():
        if src not in excluded:
            assessment_ids.add(src)

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for aid in assessment_ids:
        row = db.execute("SELECT full_json FROM objects WHERE id=?", (aid,)).fetchone()
        if row:
            out.append(json.loads(row[0]))
            seen.add(aid)

    if batch_objs:
        for oid, obj in batch_objs.items():
            if oid in seen or oid in excluded or obj.get("kind") != "Assessment":
                continue
            if any(
                e.get("to") in linked_targets and e.get("type") in ("verifies", "supports")
                for e in obj.get("edges", [])
            ):
                out.append(obj)
                seen.add(oid)
    return out


def _evaluate_proposition_ledger(
    db: sqlite3.Connection,
    prop: dict[str, Any],
    batch_objs: dict[str, dict[str, Any]] | None = None,
    trusted_human_keys: set[str] | None = None,
    exclude_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Calcule les 4 statuts separes et l'etat du verrou 'resolu' d'apres le journal immuable."""
    prop_id = prop["id"]
    origin_keys = _origin_keys_for_proposition(db, prop)
    authorized_humans = _authorized_human_keys(db, trusted_human_keys)
    assessments = _collect_assessments_for_proposition(
        db, prop_id, batch_objs=batch_objs, exclude_ids=exclude_ids
    )

    mech_passes = 0
    mech_fails = 0
    f1_passes = 0
    f2_human_passes = 0
    human_expositions = 0
    duplicate_flagged = False
    has_scope_partial = False

    for a in assessments:
        body = a.get("body") or {}
        atype = body.get("assessment_type")
        pchk = body.get("property_checked")
        verdict = body.get("verdict")
        rev = (body.get("axes") or {}).get("review")
        hkeys = human_signer_keys(a)
        indep_humans = (hkeys & authorized_humans) - origin_keys

        # Verification mecanique : jamais auto-signee par l'auteur de la proposition
        if atype == "proof_check" and pchk in MECHANICAL_CHECK_PROPS:
            if verdict == "fail":
                mech_fails += 1
            elif verdict == "pass" and a.get("author_key") not in origin_keys:
                mech_passes += 1

        if atype == "statement_fidelity" and pchk == "statement_matches_source" and verdict == "pass":
            if rev in ("R1", "R2"):
                f1_passes += 1
            elif rev == "R3" and bool(indep_humans):
                f2_human_passes += 1

        # Exposition humaine : strictement R3, verdict pass, humain nomme autorise et independant
        if verdict == "pass" and rev == "R3" and bool(indep_humans):
            if atype == "review" or pchk == "reconstruction_from_summary":
                human_expositions += 1

        if atype == "duplicate_judgment" and verdict == "pass":
            duplicate_flagged = True
        if pchk == "numerical_bound_certified" and verdict == "pass":
            has_scope_partial = True

    lock_reasons: list[str] = []
    if mech_passes == 0:
        lock_reasons.append("missing_mechanical_check")
    if mech_fails > 0:
        lock_reasons.append("mechanical_check_failed")
    if f2_human_passes == 0:
        lock_reasons.append("missing_f2_human_signature")
    if human_expositions == 0:
        lock_reasons.append("missing_human_exposition")

    resolved_locked = len(lock_reasons) > 0
    if not resolved_locked:
        public_status = "resolved"
    elif mech_passes > 0 and mech_fails == 0 and f2_human_passes > 0:
        public_status = "f2_verified_awaiting_exposition"
    elif mech_passes > 0 and mech_fails == 0:
        public_status = "machine_checked_not_human_read"
    else:
        public_status = "deposited"

    fidelity = "F2" if f2_human_passes > 0 else ("F1" if f1_passes > 0 else "F0")
    mech_status = "fail" if mech_fails > 0 else ("pass" if mech_passes > 0 else "unverified")
    novelty_status = "duplicate_flagged" if duplicate_flagged else "unassessed"
    scope_status = (
        "full_claim"
        if not resolved_locked
        else ("partial_bound" if has_scope_partial else "unassessed")
    )

    return {
        "proposition_id": prop_id,
        "statement_hash": (prop.get("body") or {}).get("statement_hash"),
        "public_status": public_status,
        "resolved_locked": resolved_locked,
        "resolved_lock_reasons": lock_reasons,
        "axes": {
            "mechanical_verification": mech_status,
            "statement_fidelity": fidelity,
            "novelty": novelty_status,
            "scope": scope_status,
        },
        "counts": {
            "mechanical_passes": mech_passes,
            "mechanical_fails": mech_fails,
            "f1_passes": f1_passes,
            "f2_human_passes": f2_human_passes,
            "human_expositions": human_expositions,
        },
    }


def _check_assessment_f2_lock(
    db: sqlite3.Connection,
    o: dict[str, Any],
    kind_of: dict[str, str],
    batch_objs: dict[str, dict[str, Any]],
    trusted_human_keys: set[str] | None = None,
) -> str | None:
    """Verrou serveur F2 (humain enregistre + N05 auto-certification interdite) et verrou 'resolu' (N06 / DR3-08 #2)."""
    if o.get("kind") != "Assessment":
        return None

    target_props = _resolve_target_propositions(db, o, kind_of, batch_objs)
    authorized_humans = _authorized_human_keys(db, trusted_human_keys)

    if is_f2_statement_fidelity(o):
        hs = human_signer_keys(o)
        if not hs:
            return "R-F2-HUMAN-REQUIRED"
        auth_hs = hs & authorized_humans
        if not auth_hs:
            return "R-F2-UNREGISTERED-HUMAN"
        for pid in target_props:
            prop = _fetch_object_json(db, pid, batch_objs)
            if prop is None:
                continue
            origin_keys = _origin_keys_for_proposition(db, prop)
            if auth_hs & origin_keys or not (auth_hs - origin_keys):
                return "R-F2-SELF-CERTIFICATION"

    if is_resolved_claim(o):
        body = o.get("body") or {}
        if body.get("verdict") != "pass" or (body.get("axes") or {}).get("review") != "R3":
            return "R-RESOLVED-LOCKED"
        hs = human_signer_keys(o)
        auth_hs = hs & authorized_humans
        if not auth_hs or not target_props:
            return "R-RESOLVED-LOCKED"
        for pid in target_props:
            prop = _fetch_object_json(db, pid, batch_objs)
            if prop is None:
                return "R-RESOLVED-LOCKED"
            origin_keys = _origin_keys_for_proposition(db, prop)
            if not (auth_hs - origin_keys):
                return "R-RESOLVED-LOCKED"
            # Exige des preuves deja commitees dans un lot anterieur (exclude_ids masque les INSERT du lot courant)
            st = _evaluate_proposition_ledger(
                db,
                prop,
                batch_objs=None,
                trusted_human_keys=trusted_human_keys,
                exclude_ids=set(batch_objs.keys()),
            )
            if st["resolved_locked"]:
                return "R-RESOLVED-LOCKED"

    return None


def ingest_batch(
    db: sqlite3.Connection,
    principal: str,
    idem_key: str,
    items: list[dict[str, Any]],
    now_iso: str,
    validator: Callable[[dict[str, Any]], str | None] | None = None,
    enabled: set[str] = V1_ENABLED,
    enforce_supersedes_same_author: bool = False,
    domain_allowlist: set[str] | None = None,
    trusted_human_keys: set[str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Ingere un lot d'objets ROE en respectant D5 : validation schema + JCS + Ed25519 AVANT BEGIN IMMEDIATE."""
    if not items or len(items) > 1000:
        return 422, {"code": "batch_items_invalid"}

    # --- D5 : Pre-validation CPU/crypto HORS verrou d'ecriture SQLite ---
    prechecked: list[tuple[dict[str, Any], str | None, bytes | None, bytes | None]] = []
    ids_for_hash: list[str] = []
    for o in items:
        rid = o.get("id") if isinstance(o, dict) else None
        ids_for_hash.append(rid if isinstance(rid, str) else "")
        if not isinstance(o, dict):
            prechecked.append(({}, "schema_invalid", None, None))
            continue
        if validator and (err := validator(o)):
            prechecked.append((o, err, None, None))
            continue
        ok, code = verify_roe(o)
        if not ok:
            prechecked.append((o, code, None, None))
            continue
        if domain_allowlist is not None and o.get("domain") not in domain_allowlist:
            prechecked.append((o, "R-FAMILLE", None, None))
            continue
        if err := check_impasse_gate(o, enabled):
            prechecked.append((o, err, None, None))
            continue
        prechecked.append(
            (o, None, roe_canon(o), json.dumps(o, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        )

    req_hash = sha256_hex(jcs(sorted(ids_for_hash)).encode("utf-8"))

    # --- Verrou d'ecriture court : idempotence, aretes, insertion atomique ---
    _begin_immediate(db)
    try:
        row = db.execute(
            "SELECT request_hash, response FROM batches WHERE principal=? AND idem_key=?",
            (principal, idem_key),
        ).fetchone()
        if row:
            db.execute("ROLLBACK")
            if row[0] != req_hash:
                return 422, {"code": "idempotency_key_reuse"}
            return 200, json.loads(row[1])

        kind_of: dict[str, str] = {}
        author_of: dict[str, str] = {}
        batch_objs: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for o, pre_err, canon_bytes, full_bytes in prechecked:
            res: dict[str, Any] = {
                "id": o.get("id"),
                "status": "accepted",
                "seq": None,
                "code": None,
            }
            if pre_err is not None:
                res.update(status="rejected", code=pre_err)
                results.append(res)
                continue

            known = db.execute(
                "SELECT kind, author_key FROM objects WHERE id=?", (o["id"],)
            ).fetchone()
            if known:
                res["status"] = "duplicate"
                results.append(res)
                kind_of[o["id"]] = known[0]
                author_of[o["id"]] = known[1]
                continue

            for e in o["edges"]:
                if e["to"] not in kind_of:
                    r2 = db.execute(
                        "SELECT kind, author_key FROM objects WHERE id=?", (e["to"],)
                    ).fetchone()
                    if r2:
                        kind_of[e["to"]] = r2[0]
                        author_of[e["to"]] = r2[1]

            if err := check_edges(
                o,
                kind_of,
                author_of=author_of,
                enforce_supersedes_same_author=enforce_supersedes_same_author,
            ):
                res.update(status="rejected", code=err)
                results.append(res)
                continue

            if err := _check_assessment_f2_lock(
                db, o, kind_of, batch_objs, trusted_human_keys=trusted_human_keys
            ):
                res.update(status="rejected", code=err)
                results.append(res)
                continue

            sh = shard_of(o["id"])
            seq = db.execute(
                "INSERT INTO shard_seq(shard,next) VALUES(?,1) "
                "ON CONFLICT(shard) DO UPDATE SET next=next+1 RETURNING next",
                (sh,),
            ).fetchone()[0]

            db.execute(
                "INSERT INTO objects VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    o["id"],
                    o["kind"],
                    o["domain"],
                    o["author_key"],
                    o["created_at"],
                    now_iso,
                    sh,
                    seq,
                    canon_bytes,
                    full_bytes,
                ),
            )
            db.executemany(
                "INSERT OR IGNORE INTO edges VALUES(?,?,?)",
                [(o["id"], e["type"], e["to"]) for e in o["edges"]],
            )

            imp = o["body"].get("impasse") if o["kind"] == "Result" else None
            if imp and (imp["class"] != "execution_failure" or imp.get("replay") is not None):
                st = imp["target"]["statement_hash"]
                det = _build_detail_record(o)
                db.execute(
                    "INSERT INTO impasse_index VALUES(?,?,?,?,?,?,?,?,?)",
                    (
                        o["id"],
                        imp["class"],
                        imp["epistemic_type"],
                        exact_key(imp["target"], imp["scope"], imp.get("rules_out")),
                        coarse_key(st, imp["scope"]["protocol_hash"]),
                        st,
                        o["domain"],
                        1 if imp.get("replay") is not None else 0,
                        json.dumps(det, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
                    ),
                )

            kind_of[o["id"]] = o["kind"]
            author_of[o["id"]] = o["author_key"]
            batch_objs[o["id"]] = o
            res["seq"] = f"{sh}/{seq}"
            results.append(res)

        resp = {
            "batch_id": "bat:sha256:" + req_hash,
            "received_at": now_iso,
            "results": results,
        }
        db.execute(
            "INSERT INTO batches VALUES(?,?,?,?,?,?)",
            (principal, idem_key, req_hash, resp["batch_id"], json.dumps(resp), now_iso),
        )
        db.execute("COMMIT")
        return 200, resp
    except Exception:
        _safe_rollback(db)
        raise


def lease_claim(
    db: sqlite3.Connection,
    work_key_hex: str,
    shard: str,
    holder: str,
    model_class: str,
    max_wall_s: int,
    now: int,
) -> tuple[int, dict[str, Any]]:
    _begin_immediate(db)
    try:
        row = db.execute(
            "SELECT lease_id, state, expires_at FROM leases "
            "WHERE work_key=? AND holder_key=? AND expires_at>? AND state!='released'",
            (work_key_hex, holder, now),
        ).fetchone()
        if row:
            _safe_rollback(db)
            return 200, {
                "lease_id": row[0],
                "state": row[1],
                "expires_at": row[2],
                "idempotent": True,
            }
        live = db.execute(
            "SELECT state, model_class FROM leases "
            "WHERE work_key=? AND expires_at>? AND state!='released'",
            (work_key_hex, now),
        ).fetchall()
        if any(s == "hard" for s, _ in live):
            _safe_rollback(db)
            return 409, {"code": "work_held"}
        if len(live) >= SOFT_MAX:
            _safe_rollback(db)
            return 409, {"code": "soft_limit"}
        if any(mc == model_class for _, mc in live):
            _safe_rollback(db)
            return 409, {"code": "capability_class_taken"}
        lid = "lease:" + sha256_hex(f"{work_key_hex}|{holder}|{now}".encode())[:32]
        db.execute(
            "DELETE FROM leases WHERE work_key=? AND holder_key=?",
            (work_key_hex, holder),
        )
        db.execute(
            "INSERT INTO leases VALUES(?,?,?,?,?,?,?,?,?,NULL)",
            (lid, work_key_hex, shard, holder, "soft", model_class, max_wall_s, now, now + SOFT_TTL),
        )
        db.execute("COMMIT")
        return 201, {"lease_id": lid, "state": "soft", "expires_at": now + SOFT_TTL}
    except Exception:
        _safe_rollback(db)
        raise


def lease_progress(
    db: sqlite3.Connection,
    lease_id: str,
    holder: str,
    progress_hash: str,
    now: int,
) -> tuple[int, dict[str, Any]]:
    _begin_immediate(db)
    try:
        r = db.execute(
            "SELECT work_key, holder_key, state, max_wall_s, expires_at, progress_hash "
            "FROM leases WHERE lease_id=?",
            (lease_id,),
        ).fetchone()
        if not r or r[1] != holder or r[4] <= now or r[2] == "released":
            _safe_rollback(db)
            return 410, {"code": "lease_expired"}
        if progress_hash == r[5]:
            _safe_rollback(db)
            return 422, {"code": "progress_not_new"}
        if r[2] == "soft" and db.execute(
            "SELECT 1 FROM leases WHERE work_key=? AND state='hard' AND expires_at>? AND lease_id!=?",
            (r[0], now, lease_id),
        ).fetchone():
            _safe_rollback(db)
            return 409, {"code": "work_held"}
        if r[2] == "soft":
            db.execute(
                "DELETE FROM leases WHERE work_key=? AND state='soft' AND lease_id!=?",
                (r[0], lease_id),
            )
        exp = now + min(r[3], HARD_CAP)
        db.execute(
            "UPDATE leases SET state='hard', expires_at=?, progress_hash=? WHERE lease_id=?",
            (exp, progress_hash, lease_id),
        )
        db.execute("COMMIT")
        return 200, {"lease_id": lease_id, "state": "hard", "expires_at": exp}
    except Exception:
        _safe_rollback(db)
        raise


def lease_release(db: sqlite3.Connection, lease_id: str, holder: str | None = None) -> tuple[int, dict[str, Any]]:
    _begin_immediate(db)
    try:
        row = db.execute(
            "SELECT holder_key FROM leases WHERE lease_id=?", (lease_id,)
        ).fetchone()
        if not row:
            _safe_rollback(db)
            return 404, {"code": "lease_not_found"}
        if holder is not None and row[0] != holder:
            _safe_rollback(db)
            return 403, {"code": "lease_holder_mismatch"}
        db.execute("UPDATE leases SET state='released' WHERE lease_id=?", (lease_id,))
        db.execute("COMMIT")
        return 204, {}
    except Exception:
        _safe_rollback(db)
        raise


class DiscoverIAStore:
    """Facade haut niveau regroupant les 4 interfaces (Journal, Index, Coordination, Lecture) + RGPD."""

    def __init__(
        self,
        root_dir: str | pathlib.Path,
        registrar_sk: Ed25519PrivateKey | None = None,
        registrar_key_id: str | None = None,
        enabled_classes: set[str] | None = None,
        registry: SchemaRegistry | None = None,
        domain_allowlist: set[str] | None = None,
        trusted_human_keys: set[str] | None = None,
    ) -> None:
        self.root_dir = pathlib.Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.blobs_dir = self.root_dir / "blobs" / "sha256"
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.packs_dir = self.root_dir / "packs"
        self.packs_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root_dir / "discoveria.db"
        self._local = threading.local()
        self._conns_lock = threading.Lock()
        self._all_conns: set[sqlite3.Connection] = set()
        # Initialise le schema une fois avant toute concurrence
        init_conn = open_db(self.db_path, init_schema=True)
        init_conn.close()
        self.registrar_sk = registrar_sk
        self.registrar_key_id = registrar_key_id
        self.enabled_classes = enabled_classes if enabled_classes is not None else set(V1_ENABLED)
        self.registry = registry or get_registry()
        self.domain_allowlist = set(domain_allowlist) if domain_allowlist is not None else None
        self.trusted_human_keys: set[str] = set(trusted_human_keys or ())

    def add_trusted_human_key(self, key_id: str) -> None:
        self.trusted_human_keys.add(key_id)

    @property
    def db(self) -> sqlite3.Connection:
        """Connexion SQLite WAL strictement dediee au thread courant (PRAGMA rapides, zero DDL repete)."""
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = open_db(self.db_path, init_schema=False)
            self._local.conn = conn
            with self._conns_lock:
                self._all_conns.add(conn)
        return conn

    def close_thread_connection(self) -> None:
        """Ferme et libere la connexion SQLite du thread courant (empeche toute fuite FD par requete TCP)."""
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            self._local.conn = None
            with self._conns_lock:
                self._all_conns.discard(conn)
            try:
                conn.close()
            except Exception:
                pass

    def close(self) -> None:
        with self._conns_lock:
            for conn in list(self._all_conns):
                try:
                    conn.close()
                except Exception:
                    pass
            self._all_conns.clear()
        self._local = threading.local()

    # ---- Blobs CAS (validation stricte 64 hex + confinement chemin + ecriture atomique) ----
    def put_blob(self, expected_hex: str, payload: bytes) -> tuple[int, dict[str, Any]]:
        if not isinstance(expected_hex, str) or not HEX64_RE.match(expected_hex):
            return 422, {"code": "invalid_hash"}
        actual = sha256_hex(payload)
        if actual != expected_hex:
            return 422, {"code": "hash_mismatch", "expected": expected_hex, "actual": actual}
        base = self.blobs_dir.resolve()
        dest = (base / expected_hex[:2] / expected_hex).resolve()
        if not dest.is_relative_to(base):
            return 422, {"code": "invalid_hash"}
        existed = dest.exists()
        if not existed:
            _atomic_write_bytes(dest, payload)
        return (200 if existed else 201), {
            "id": f"blob:sha256:{expected_hex}",
            "size": len(payload),
        }

    def get_blob(self, hex_digest: str) -> bytes | None:
        if not isinstance(hex_digest, str) or not HEX64_RE.match(hex_digest):
            return None
        base = self.blobs_dir.resolve()
        p = (base / hex_digest[:2] / hex_digest).resolve()
        if not p.is_relative_to(base) or not p.is_file():
            return None
        return p.read_bytes()

    def is_idempotent_replay(self, principal: str, idem_key: str) -> bool:
        row = self.db.execute(
            "SELECT 1 FROM batches WHERE principal=? AND idem_key=?",
            (principal, idem_key),
        ).fetchone()
        return row is not None

    # ---- Ingestion de lots signes (D4 + D5) ----
    def ingest_signed_batch(
        self,
        batch: dict[str, Any],
        principal: str,
        idem_key: str,
        now_iso: str | None = None,
        enforce_supersedes_same_author: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        if not idem_key or not (16 <= len(idem_key) <= 128):
            return 422, {"code": "idempotency_key_invalid"}
        ok, code = verify_batch_envelope(batch)
        if not ok:
            return 422, {"code": code}
        return ingest_batch(
            self.db,
            principal=principal,
            idem_key=idem_key,
            items=batch["items"],
            now_iso=now_iso or utc_now_iso(),
            validator=lambda o: self.registry.validate_error_code("roe.v1", o),
            enabled=self.enabled_classes,
            enforce_supersedes_same_author=enforce_supersedes_same_author,
            domain_allowlist=self.domain_allowlist,
            trusted_human_keys=self.trusted_human_keys,
        )

    def get_object(self, roe_object_id: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT full_json FROM objects WHERE id=?", (roe_object_id,)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def compute_proposition_status(self, prop_id: str) -> dict[str, Any] | None:
        """Calcule les 4 statuts separes et le verrou 'resolu' a la volee depuis le journal."""
        prop = self.get_object(prop_id)
        if prop is None or prop.get("kind") != "Proposition":
            return None
        return _evaluate_proposition_ledger(
            self.db, prop, trusted_human_keys=self.trusted_human_keys
        )

    def attempt_resolve_proposition(self, prop_id: str) -> tuple[int, dict[str, Any]]:
        """Refuse toujours le passage a 'resolved' sans preuve mecanique + F2 humaine independante + exposition."""
        st = self.compute_proposition_status(prop_id)
        if st is None:
            return 404, {"code": "object_not_found"}
        if st["resolved_locked"]:
            return 403, {
                "code": "R-RESOLVED-LOCKED",
                "public_status": st["public_status"],
                "resolved_lock_reasons": st["resolved_lock_reasons"],
            }
        return 200, st

    # ---- Compteurs d'admission & journal d'exploitation ----
    def count_open_unverified_by_author(self, author_key: str) -> int:
        """Compte les depots (Proposition/Result/Artifact) d'une cle sans Assessment independant 'pass'."""
        rows = self.db.execute(
            "SELECT o.id FROM objects o "
            "WHERE o.author_key = ? AND o.kind IN ('Proposition','Result','Artifact')",
            (author_key,),
        ).fetchall()
        open_cnt = 0
        for (oid,) in rows:
            verifiers = self.db.execute(
                "SELECT a.author_key, a.full_json FROM edges e JOIN objects a ON a.id = e.src "
                "WHERE e.dst = ? AND e.type = 'verifies' AND a.kind = 'Assessment'",
                (oid,),
            ).fetchall()
            verified_indep = False
            for a_author, a_raw in verifiers:
                if a_author == author_key:
                    continue
                try:
                    a_obj = json.loads(a_raw)
                    if (a_obj.get("body") or {}).get("verdict") == "pass":
                        verified_indep = True
                        break
                except Exception:
                    continue
            if not verified_indep:
                open_cnt += 1
        return open_cnt

    def count_daily_objects_by_author(self, author_key: str, since_iso: str) -> int:
        row = self.db.execute(
            "SELECT count(*) FROM objects WHERE author_key = ? AND received_at >= ?",
            (author_key, since_iso),
        ).fetchone()
        return int(row[0]) if row else 0

    def record_ops_event(
        self,
        event: str,
        actor: str,
        prev_state: str | None,
        new_state: str | None,
        reason: str,
        now_iso: str | None = None,
    ) -> int:
        cur = self.db.execute(
            "INSERT INTO ops_audit_log(ts, event, actor, prev_state, new_state, reason) "
            "VALUES(?,?,?,?,?,?)",
            (now_iso or utc_now_iso(), event, actor, prev_state, new_state, reason),
        )
        return int(cur.lastrowid or 0)

    def get_ops_audit_log(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT seq, ts, event, actor, prev_state, new_state, reason "
            "FROM ops_audit_log ORDER BY seq DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {
                "seq": r[0],
                "ts": r[1],
                "event": r[2],
                "actor": r[3],
                "prev_state": r[4],
                "new_state": r[5],
                "reason": r[6],
            }
            for r in rows
        ]

    def storage_stats(self) -> dict[str, int]:
        db_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0
        wal_path = pathlib.Path(str(self.db_path) + "-wal")
        wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0
        pending = self.db.execute(
            "SELECT count(*) FROM objects o "
            "WHERE o.kind IN ('Proposition','Result','Artifact') "
            "AND NOT EXISTS ("
            "  SELECT 1 FROM edges e JOIN objects a ON a.id = e.src "
            "  WHERE e.dst = o.id AND e.type = 'verifies' AND a.kind = 'Assessment'"
            ")"
        ).fetchone()[0]
        return {
            "db_size_bytes": db_bytes,
            "wal_size_bytes": wal_bytes,
            "pending_unverified_count": int(pending),
        }

    # ---- Catalogue public de decouverte (domaines, propositions, impasses lisibles) ----
    def list_domains(self) -> list[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT domain, "
            "SUM(CASE WHEN kind='Proposition' THEN 1 ELSE 0 END) AS props, "
            "SUM(CASE WHEN kind='Result' THEN 1 ELSE 0 END) AS results, "
            "COUNT(*) AS total "
            "FROM objects GROUP BY domain ORDER BY domain ASC"
        ).fetchall()
        imp_counts = dict(
            self.db.execute(
                "SELECT domain, COUNT(*) FROM impasse_index GROUP BY domain"
            ).fetchall()
        )
        t2_counts = dict(
            self.db.execute(
                "SELECT domain, COUNT(*) FROM t2_epochs GROUP BY domain"
            ).fetchall()
        )
        all_domains = sorted({r[0] for r in rows} | set(imp_counts.keys()) | set(t2_counts.keys()))
        by_dom = {r[0]: r for r in rows}
        out: list[dict[str, Any]] = []
        for dom in all_domains:
            r = by_dom.get(dom)
            out.append(
                {
                    "domain": dom,
                    "propositions_count": int(r[1]) if r else 0,
                    "results_count": int(r[2]) if r else 0,
                    "impasses_count": int(imp_counts.get(dom, 0)),
                    "t2_epochs_count": int(t2_counts.get(dom, 0)),
                    "total_objects": int(r[3]) if r else 0,
                }
            )
        return out

    def list_propositions(
        self,
        *,
        domain: str | None = None,
        query: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 200))
        if domain:
            rows = self.db.execute(
                "SELECT id, domain, created_at, full_json FROM objects "
                "WHERE kind='Proposition' AND domain=? ORDER BY created_at DESC, id ASC",
                (domain,),
            ).fetchall()
        else:
            rows = self.db.execute(
                "SELECT id, domain, created_at, full_json FROM objects "
                "WHERE kind='Proposition' ORDER BY created_at DESC, id ASC"
            ).fetchall()

        imp_by_sh = dict(
            self.db.execute(
                "SELECT statement_hash, COUNT(*) FROM impasse_index GROUP BY statement_hash"
            ).fetchall()
        )
        q_low = query.strip().lower() if isinstance(query, str) and query.strip() else None
        out: list[dict[str, Any]] = []
        for oid, dom, created_at, raw_json in rows:
            obj = json.loads(raw_json)
            body = obj.get("body") or {}
            stmt = body.get("statement") or {}
            text = str(stmt.get("text") or "")
            fmt = str(stmt.get("format") or "")
            sh = str(body.get("statement_hash") or "")
            if q_low and (q_low not in text.lower() and q_low not in dom.lower() and q_low not in oid.lower()):
                continue
            st = self.compute_proposition_status(oid)
            out.append(
                {
                    "id": oid,
                    "domain": dom,
                    "created_at": created_at,
                    "proposition_type": body.get("proposition_type"),
                    "statement_format": fmt,
                    "statement_text": text,
                    "statement_hash": sh,
                    "impasses_count": int(imp_by_sh.get(sh, 0)),
                    "public_status": st["public_status"] if st else "unknown",
                    "resolved_locked": st["resolved_locked"] if st else True,
                }
            )
            if len(out) >= lim:
                break
        return out

    def list_impasses(
        self,
        *,
        domain: str | None = None,
        statement_hash: str | None = None,
        proposition_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 200))
        target_sh = statement_hash
        if proposition_id and not target_sh:
            pobj = self.get_object(proposition_id)
            if pobj and pobj.get("kind") == "Proposition":
                target_sh = (pobj.get("body") or {}).get("statement_hash")
        clauses: list[str] = []
        params: list[Any] = []
        if domain:
            clauses.append("domain=?")
            params.append(domain)
        if target_sh:
            clauses.append("statement_hash=?")
            params.append(target_sh)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.db.execute(
            f"SELECT id, class, epistemic_type, statement_hash, domain, replayable, detail_json "
            f"FROM impasse_index {where} ORDER BY domain ASC, id ASC LIMIT ?",
            (*params, lim),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for oid, cls, ep_type, sh, dom, replayable, detail_b in rows:
            imp = json.loads(detail_b)
            out.append(
                {
                    "id": oid,
                    "domain": dom,
                    "class": cls,
                    "epistemic_type": ep_type,
                    "statement_hash": sh,
                    "replayable": bool(replayable),
                    "protocol_hash": (imp.get("scope") or {}).get("protocol_hash"),
                    "rules_out": imp.get("rules_out"),
                    "measured_quantity": imp.get("measured_quantity"),
                    "threshold": imp.get("threshold"),
                    "direction": imp.get("direction"),
                    "summary": imp.get("summary") or imp.get("diagnostic_summary") or "",
                }
            )
        return out

    # ---- Delegations RGPD effacables (D13 / N7) ----
    def put_delegation(self, cert: dict[str, Any], now_iso: str | None = None) -> tuple[int, dict[str, Any]]:
        if err := self.registry.validate_error_code("delegation.v1", cert):
            return 422, {"code": err}
        ok, code = verify_delegation(cert)
        if not ok:
            return 422, {"code": code}
        if self.registrar_key_id is not None:
            reg_sigs = [s.get("key_id") for s in cert.get("signatures") or () if s.get("role") == "registrar"]
            if self.registrar_key_id not in reg_sigs:
                return 422, {"code": "delegation_registrar_mismatch"}
        raw = json.dumps(cert, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.db.execute(
            "INSERT OR REPLACE INTO delegations VALUES(?,?,?,?,?)",
            (cert["handle"], cert["fleet_key"], cert["subject"]["orcid"], raw, now_iso or utc_now_iso()),
        )
        return 201, {"handle": cert["handle"], "fleet_key": cert["fleet_key"]}

    def resolve_delegation(self, handle: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT cert_json FROM delegations WHERE handle=?", (handle,)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def erase_delegation(self, handle: str) -> bool:
        cur = self.db.execute("DELETE FROM delegations WHERE handle=?", (handle,))
        return cur.rowcount > 0

    # ---- Applicabilite des impasses ----
    def check_impasses(self, req: dict[str, Any], min_tier: int = 1) -> tuple[int, dict[str, Any]]:
        if err := self.registry.validate_error_code("applicability.v1", req):
            return 422, {"code": err}
        if req.get("check_version") != "discoveria.applicability-request/1":
            return 422, {"code": "invalid_request_version"}

        actions = req["actions"]
        for a in actions:
            if err_reg := check_eliminated_space_semantics(a.get("planned_region")):
                return 422, {"code": err_reg}

        stmt_hashes = sorted({a["target"]["statement_hash"] for a in actions})
        domains = sorted({a["scope"]["domain"] for a in actions})
        ph_s = ",".join("?" for _ in stmt_hashes)
        ph_d = ",".join("?" for _ in domains)
        rows = self.db.execute(
            f"SELECT id, domain, detail_json FROM impasse_index "
            f"WHERE statement_hash IN ({ph_s}) AND domain IN ({ph_d})",
            stmt_hashes + domains,
        ).fetchall()

        records_by_domain: dict[str, list[dict[str, Any]]] = {}
        for rid, dom, detail_raw in rows:
            rec = json.loads(detail_raw)
            # Seul un Assessment portant une arete 'challenges' passe un recu en 'contested'
            chal = self.db.execute(
                "SELECT 1 FROM edges e JOIN objects a ON a.id = e.src "
                "WHERE e.dst=? AND e.type='challenges' AND a.kind='Assessment' LIMIT 1",
                (rid,),
            ).fetchone()
            if chal:
                rec["status"] = "contested"
            records_by_domain.setdefault(dom, []).append(rec)

        gen = 0
        for d in domains:
            g_row = self.db.execute(
                "SELECT generation FROM pack_generations WHERE domain=?", (d,)
            ).fetchone()
            if g_row and g_row[0] > gen:
                gen = g_row[0]

        results = [
            applicability(a, records_by_domain.get(a["scope"]["domain"], []), min_tier=min_tier)
            for a in actions
        ]
        resp = {
            "check_version": "discoveria.applicability-response/1",
            "pack_generation": gen,
            "results": results,
        }
        return 200, resp

    # ---- Construction de paquets compacts d'impasses (xor8-dia1 + Merkle RFC 6962 + manifeste signe) ----
    def build_domain_pack(
        self,
        domain: str,
        now_iso: str | None = None,
        detail_prefix_bits: int = 8,
    ) -> dict[str, Any]:
        if not DOMAIN_SLUG_RE.match(domain):
            raise ValueError(f"invalid domain slug: {domain!r}")
        if self.registrar_sk is None or self.registrar_key_id is None:
            raise RuntimeError("registrar key required to sign pack manifest")

        _begin_immediate(self.db)
        try:
            row = self.db.execute(
                "INSERT INTO pack_generations(domain, generation) VALUES(?, 1) "
                "ON CONFLICT(domain) DO UPDATE SET generation = generation + 1 RETURNING generation",
                (domain,),
            ).fetchone()
            gen = int(row[0])
            self.db.execute("COMMIT")
        except Exception:
            _safe_rollback(self.db)
            raise

        rows = self.db.execute(
            "SELECT id, exact_key, coarse_key, statement_hash, detail_json "
            "FROM impasse_index WHERE domain=? ORDER BY id",
            (domain,),
        ).fetchall()

        exact_tags = [tag64(r[1]) for r in rows]
        coarse_tags = [tag64(r[2]) for r in rows]
        ex_seed, ex_bl, ex_b, _ = build_xor8(exact_tags)
        co_seed, co_bl, co_b, _ = build_xor8(coarse_tags)
        ex_blob = serialize_xor8(ex_seed, len(set(exact_tags)), ex_bl, ex_b)
        co_blob = serialize_xor8(co_seed, len(set(coarse_tags)), co_bl, co_b)

        leaves = sorted(bytes.fromhex(r[0].split(":")[2]) for r in rows)
        merkle_root = mth(leaves)

        gen_dir = self.packs_dir / domain / f"g{gen}"
        detail_dir = gen_dir / "detail"
        detail_dir.mkdir(parents=True, exist_ok=True)

        (gen_dir / "exact.xor8").write_bytes(ex_blob)
        (gen_dir / "coarse.xor8").write_bytes(co_blob)
        (gen_dir / "leaves.bin").write_bytes(b"".join(leaves))

        # Partitionne les tranches de detail NDJSON par prefixe hex de statement_hash
        prefix_chars = max(1, (detail_prefix_bits + 3) // 4)
        buckets: dict[str, list[bytes]] = {}
        for _, _, _, st_hash, detail_raw in rows:
            pref = st_hash.split(":", 1)[1][:prefix_chars]
            buckets.setdefault(pref, []).append(detail_raw)
        for pref, lines in buckets.items():
            (detail_dir / f"{pref}.ndjson").write_bytes(b"\n".join(lines) + b"\n")

        manifest_body = {
            "pack_version": "discoveria.dead-end-pack/1",
            "domain": domain,
            "generation": gen,
            "base_generation": gen,
            "created_at": now_iso or utc_now_iso(),
            "shards": {
                "detail_prefix_bits": detail_prefix_bits,
                "detail_url_template": f"/v1/packs/{domain}/g{gen}/detail/{{prefix}}.ndjson",
            },
            "filters": [
                {
                    "role": "exact",
                    "type": "xor8-dia1",
                    "seed": int(ex_seed),
                    "key_count": len(set(exact_tags)),
                    "size_bytes": len(ex_blob),
                    "sha256": "sha256:" + sha256_hex(ex_blob),
                    "url": f"/v1/packs/{domain}/g{gen}/exact.xor8",
                },
                {
                    "role": "coarse",
                    "type": "xor8-dia1",
                    "seed": int(co_seed),
                    "key_count": len(set(coarse_tags)),
                    "size_bytes": len(co_blob),
                    "sha256": "sha256:" + sha256_hex(co_blob),
                    "url": f"/v1/packs/{domain}/g{gen}/coarse.xor8",
                },
            ],
            "merkle": {
                "alg": "rfc6962-sha256",
                "leaf": "receipt_id_sha256_raw_sorted",
                "leaf_count": len(leaves),
                "root": "sha256:" + merkle_root.hex(),
                "leaves_url": f"/v1/packs/{domain}/g{gen}/leaves.bin",
            },
            "deltas": [],
        }
        signed = sign_pack_manifest(manifest_body, self.registrar_sk, self.registrar_key_id)
        errs = self.registry.validate_details("pack-manifest.v1", signed)
        if errs:
            raise ValueError(f"generated pack manifest invalid: {errs}")

        manifest_bytes = json.dumps(signed, ensure_ascii=False, indent=2).encode("utf-8")
        _atomic_write_bytes(gen_dir / "manifest.json", manifest_bytes)
        _atomic_write_bytes(self.packs_dir / domain / "manifest.json", manifest_bytes)
        return signed

    def get_pack_manifest(self, domain: str) -> tuple[dict[str, Any], bytes] | None:
        if not isinstance(domain, str) or not DOMAIN_SLUG_RE.match(domain):
            return None
        packs_root = self.packs_dir.resolve()
        p = (packs_root / domain / "manifest.json").resolve()
        if not p.is_relative_to(packs_root) or not p.is_file():
            return None
        raw = p.read_bytes()
        return json.loads(raw), raw

    def get_pack_asset(self, domain: str, gen_seg: str, rel_path: str) -> bytes | None:
        if (
            not isinstance(domain, str)
            or not isinstance(gen_seg, str)
            or not isinstance(rel_path, str)
            or not DOMAIN_SLUG_RE.match(domain)
            or not GEN_SEG_RE.match(gen_seg)
            or "\\" in rel_path
            or "\x00" in rel_path
            or rel_path.startswith("/")
        ):
            return None
        packs_root = self.packs_dir.resolve()
        base = (packs_root / domain / gen_seg).resolve()
        if not base.is_relative_to(packs_root):
            return None
        target = (base / rel_path).resolve()
        if not target.is_relative_to(base) or not target.is_file():
            return None
        return target.read_bytes()

    # ---- Baux ----
    def claim_lease(
        self,
        work_key_hex: str,
        shard: str,
        holder: str,
        model_class: str,
        max_wall_s: int,
        now: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        return lease_claim(
            self.db,
            work_key_hex,
            shard,
            holder,
            model_class,
            max_wall_s,
            int(time.time()) if now is None else now,
        )

    def report_lease_progress(
        self,
        lease_id: str,
        holder: str,
        progress_hash: str,
        now: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        return lease_progress(
            self.db,
            lease_id,
            holder,
            progress_hash,
            int(time.time()) if now is None else now,
        )

    def release_lease(self, lease_id: str, holder: str | None = None) -> tuple[int, dict[str, Any]]:
        return lease_release(self.db, lease_id, holder=holder)

    # ---- Pilotes prospectifs aveugles Tier T2 (DR3-05) ----
    def register_t2_epoch(
        self,
        *,
        epoch_id: str,
        stream_id: str,
        manifest_uri: str,
        manifest_sha256: str,
        commit_lock_utc: str,
        reveal_deadline_utc: str,
        truth_not_before_utc: str,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not isinstance(epoch_id, str) or not epoch_id.strip():
            return 422, {"code": "R-T2-INVALID-PAYLOAD", "detail": "epoch_id required"}
        if stream_id not in T2_ALLOWED_STREAMS:
            return 403, {"code": "R-FAMILLE", "detail": f"unsupported stream_id: {stream_id}"}
        try:
            lock_dt = parse_utc_iso(commit_lock_utc)
            rev_dt = parse_utc_iso(reveal_deadline_utc)
            truth_dt = parse_utc_iso(truth_not_before_utc)
        except ValueError as exc:
            return 422, {"code": "R-T2-INVALID-TIMESTAMP", "detail": str(exc)}
        if not (lock_dt <= rev_dt <= truth_dt):
            return (
                422,
                {
                    "code": "R-T2-FILTRATION-VIOLATION",
                    "detail": "commit_lock_utc <= reveal_deadline_utc <= truth_not_before_utc required",
                },
            )
        domain = T2_STREAM_DOMAINS[stream_id]
        now = utc_now_iso()
        meta_bytes = json.dumps(metadata or {}, ensure_ascii=False).encode("utf-8")
        db = self.db
        _begin_immediate(db)
        try:
            exists = db.execute("SELECT 1 FROM t2_epochs WHERE epoch_id=?", (epoch_id,)).fetchone()
            if exists:
                db.execute("ROLLBACK")
                return 409, {"code": "R-T2-EPOCH-EXISTS", "detail": f"epoch {epoch_id} already registered"}
            db.execute(
                "INSERT INTO t2_epochs (epoch_id, stream_id, domain, manifest_uri, manifest_sha256, "
                "commit_lock_utc, reveal_deadline_utc, truth_not_before_utc, status, "
                "aborted_targets_json, metadata_json, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    epoch_id,
                    stream_id,
                    domain,
                    manifest_uri,
                    manifest_sha256,
                    commit_lock_utc,
                    reveal_deadline_utc,
                    truth_not_before_utc,
                    "open",
                    b"[]",
                    meta_bytes,
                    now,
                ),
            )
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        return 201, self.get_t2_epoch(epoch_id) or {"epoch_id": epoch_id, "status": "open"}

    def get_t2_epoch(self, epoch_id: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT epoch_id, stream_id, domain, manifest_uri, manifest_sha256, "
            "commit_lock_utc, reveal_deadline_utc, truth_not_before_utc, status, "
            "aborted_targets_json, metadata_json, created_at "
            "FROM t2_epochs WHERE epoch_id=?",
            (epoch_id,),
        ).fetchone()
        if not row:
            return None
        commit_count = self.db.execute(
            "SELECT COUNT(*) FROM t2_commitments WHERE epoch_id=?", (epoch_id,)
        ).fetchone()[0]
        return {
            "epoch_id": row[0],
            "stream_id": row[1],
            "domain": row[2],
            "manifest_uri": row[3],
            "manifest_sha256": row[4],
            "commit_lock_utc": row[5],
            "reveal_deadline_utc": row[6],
            "truth_not_before_utc": row[7],
            "status": row[8],
            "aborted_targets": json.loads(row[9]),
            "metadata": json.loads(row[10]),
            "created_at": row[11],
            "commitments_count": int(commit_count),
        }

    def list_t2_epochs(self, stream_id: str | None = None) -> list[dict[str, Any]]:
        if stream_id:
            rows = self.db.execute(
                "SELECT epoch_id FROM t2_epochs WHERE stream_id=? ORDER BY created_at DESC",
                (stream_id,),
            ).fetchall()
        else:
            rows = self.db.execute("SELECT epoch_id FROM t2_epochs ORDER BY created_at DESC").fetchall()
        out: list[dict[str, Any]] = []
        for (eid,) in rows:
            ep = self.get_t2_epoch(eid)
            if ep is not None:
                out.append(ep)
        return out

    def abort_t2_targets(
        self,
        epoch_id: str,
        leaked_targets: list[str],
        *,
        reason: str = "LEAKED_PRELOCK",
    ) -> tuple[int, dict[str, Any]]:
        """Retire symétriquement des cibles compromises avant verrou pour tous les participants."""
        ep = self.get_t2_epoch(epoch_id)
        if ep is None:
            return 404, {"code": "R-T2-EPOCH-NOT-FOUND", "detail": f"unknown epoch {epoch_id}"}
        merged = sorted(set(ep["aborted_targets"]) | {str(t).upper() for t in leaked_targets if str(t).strip()})
        db = self.db
        _begin_immediate(db)
        try:
            db.execute(
                "UPDATE t2_epochs SET aborted_targets_json=? WHERE epoch_id=?",
                (json.dumps(merged, ensure_ascii=False).encode("utf-8"), epoch_id),
            )
            db.execute(
                "INSERT INTO ops_audit_log (ts, event, actor, prev_state, new_state, reason) "
                "VALUES (?,?,?,?,?,?)",
                (
                    utc_now_iso(),
                    "t2_targets_aborted",
                    "sentinel",
                    json.dumps(ep["aborted_targets"]),
                    json.dumps(merged),
                    reason,
                ),
            )
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        return 200, {"epoch_id": epoch_id, "aborted_targets": merged, "reason": reason}

    def commit_t2_escrow(
        self,
        *,
        epoch_id: str,
        pretruth_object: dict[str, Any],
        salt_hex: str,
        expected_commitment_hex: str | None = None,
        now_utc: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Enregistre un engagement T2 salé et son séquestre immuable avant `commit_lock_utc`."""
        ep = self.get_t2_epoch(epoch_id)
        if ep is None:
            return 404, {"code": "R-T2-EPOCH-NOT-FOUND", "detail": f"unknown epoch {epoch_id}"}
        if ep["status"] != "open":
            return 403, {"code": "R-T2-EPOCH-CLOSED", "detail": f"epoch status is {ep['status']}"}

        now_str = now_utc or utc_now_iso()
        if parse_utc_iso(now_str) >= parse_utc_iso(ep["commit_lock_utc"]):
            return (
                403,
                {
                    "code": "R-T2-LOCK-PASSED",
                    "detail": f"commit_lock_utc ({ep['commit_lock_utc']}) already reached",
                },
            )

        ok, code, det = validate_pretruth_object(pretruth_object)
        if not ok:
            return 422, {"code": code, "detail": det}
        if pretruth_object["epoch_id"] != epoch_id or pretruth_object["stream_id"] != ep["stream_id"]:
            return 422, {"code": "R-T2-EPOCH-MISMATCH", "detail": "pretruth epoch_id/stream_id mismatch"}
        if pretruth_object["target_manifest_sha256"] != ep["manifest_sha256"]:
            return (
                422,
                {
                    "code": "R-T2-MANIFEST-MISMATCH",
                    "detail": "target_manifest_sha256 does not match frozen epoch manifest",
                },
            )
        if (
            parse_utc_iso(pretruth_object["commit_deadline_utc"]) != parse_utc_iso(ep["commit_lock_utc"])
            or parse_utc_iso(pretruth_object["reveal_deadline_utc"]) != parse_utc_iso(ep["reveal_deadline_utc"])
            or parse_utc_iso(pretruth_object["truth_not_before_utc"]) != parse_utc_iso(ep["truth_not_before_utc"])
        ):
            return (
                422,
                {
                    "code": "R-T2-DEADLINE-MISMATCH",
                    "detail": "pretruth deadlines must exactly match frozen epoch schedule",
                },
            )

        pred_payload = pretruth_object["roe"]["Result"]["prediction_payload"]
        if ep["stream_id"] == "flusight-2026-27":
            ref_date = ep["metadata"].get("reference_date")
            ok_f, code_f, det_f = validate_flusight_rows(
                pred_payload, expected_reference_date=ref_date
            )
            if not ok_f:
                return 422, {"code": code_f, "detail": det_f}
        elif ep["stream_id"] == "wwpdb-weekly":
            elig = ep["metadata"].get("eligible_targets")
            elig_set = {str(x).upper() for x in elig} if isinstance(elig, list) else None
            ok_w, code_w, det_w = validate_wwpdb_prediction_bundle(
                pred_payload, eligible_targets=elig_set
            )
            if not ok_w:
                return 422, {"code": code_w, "detail": det_w}

        if not isinstance(salt_hex, str) or not HEX64_RE.match(salt_hex):
            return 422, {"code": "R-T2-INVALID-SALT", "detail": "salt_hex must be 64 lowercase hex chars (32 bytes)"}
        salt_bytes = bytes.fromhex(salt_hex)
        commitment_hex = build_t2_commitment(pretruth_object, salt_bytes)
        if expected_commitment_hex is not None and expected_commitment_hex != commitment_hex:
            return (
                422,
                {
                    "code": "R-T2-COMMITMENT-MISMATCH",
                    "detail": "provided commitment_hex does not match salted canonical pretruth_object",
                },
            )

        sub_id = pretruth_object["submission_id"]
        escrow_bytes = jcs(pretruth_object).encode("utf-8")
        server_sig = None
        if self.registrar_sk is not None:
            sig_msg = f"DIA-T2-RECEIPT-V1\n{sub_id}\n{epoch_id}\n{commitment_hex}\n{now_str}".encode("utf-8")
            server_sig = "ed25519:" + self.registrar_sk.sign(sig_msg).hex()

        db = self.db
        _begin_immediate(db)
        try:
            dup = db.execute(
                "SELECT 1 FROM t2_commitments WHERE submission_id=? OR commitment_hex=?",
                (sub_id, commitment_hex),
            ).fetchone()
            if dup:
                db.execute("ROLLBACK")
                return 409, {"code": "R-T2-DUPLICATE-COMMIT", "detail": "submission_id or commitment already exists"}
            dup_hyp = db.execute(
                "SELECT 1 FROM t2_commitments WHERE epoch_id=? AND hypothesis_id=?",
                (epoch_id, pretruth_object["hypothesis_id"]),
            ).fetchone()
            if dup_hyp:
                db.execute("ROLLBACK")
                return (
                    409,
                    {
                        "code": "R-T2-DUPLICATE-HYPOTHESIS",
                        "detail": f"hypothesis_id {pretruth_object['hypothesis_id']!r} already committed in epoch {epoch_id}",
                    },
                )
            db.execute(
                "INSERT INTO t2_commitments (submission_id, epoch_id, stream_id, agent_id, hypothesis_id, "
                "commitment_hex, received_at_utc, server_sig, status, escrow_payload_json, escrow_salt_hex, "
                "merkle_batch_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    sub_id,
                    epoch_id,
                    ep["stream_id"],
                    pretruth_object["agent_id"],
                    pretruth_object["hypothesis_id"],
                    commitment_hex,
                    now_str,
                    server_sig,
                    "escrowed",
                    escrow_bytes,
                    salt_hex,
                    None,
                ),
            )
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise

        # Jamais de sel ni de payload dans le reçu public avant dévoilement.
        return 201, {
            "submission_id": sub_id,
            "epoch_id": epoch_id,
            "stream_id": ep["stream_id"],
            "agent_id": pretruth_object["agent_id"],
            "hypothesis_id": pretruth_object["hypothesis_id"],
            "commitment_hex": commitment_hex,
            "received_at_utc": now_str,
            "server_sig": server_sig,
            "status": "escrowed",
        }

    def seal_t2_merkle_batch(self, epoch_id: str) -> tuple[int, dict[str, Any]]:
        """Scelle tous les engagements T2 non encore ancrés dans un arbre de Merkle RFC 6962."""
        ep = self.get_t2_epoch(epoch_id)
        if ep is None:
            return 404, {"code": "R-T2-EPOCH-NOT-FOUND", "detail": f"unknown epoch {epoch_id}"}
        db = self.db
        _begin_immediate(db)
        try:
            rows = db.execute(
                "SELECT submission_id, commitment_hex FROM t2_commitments "
                "WHERE epoch_id=? AND merkle_batch_id IS NULL "
                "ORDER BY received_at_utc ASC, submission_id ASC",
                (epoch_id,),
            ).fetchall()
            if not rows:
                db.execute("ROLLBACK")
                return 200, {"epoch_id": epoch_id, "batch_id": None, "leaf_count": 0}
            leaf_ids = [r[0] for r in rows]
            leaves = [bytes.fromhex(r[1]) for r in rows]
            root_hex = mth(leaves).hex()
            now = utc_now_iso()
            batch_id = "t2mb:" + sha256_hex(f"{epoch_id}:{root_hex}:{len(leaves)}:{now}".encode("utf-8"))[:24]
            db.execute(
                "INSERT INTO t2_merkle_batches (batch_id, epoch_id, root_hex, leaf_count, leaf_ids_json, created_at) "
                "VALUES (?,?,?,?,?,?)",
                (batch_id, epoch_id, root_hex, len(leaves), json.dumps(leaf_ids).encode("utf-8"), now),
            )
            for sid in leaf_ids:
                db.execute(
                    "UPDATE t2_commitments SET merkle_batch_id=? WHERE submission_id=?",
                    (batch_id, sid),
                )
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        return 201, {
            "batch_id": batch_id,
            "epoch_id": epoch_id,
            "root_hex": root_hex,
            "leaf_count": len(leaf_ids),
            "leaf_ids": leaf_ids,
            "created_at": now,
        }

    def get_t2_merkle_proof(self, submission_id: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT epoch_id, commitment_hex, merkle_batch_id FROM t2_commitments WHERE submission_id=?",
            (submission_id,),
        ).fetchone()
        if not row or not row[2]:
            return None
        batch = self.db.execute(
            "SELECT root_hex, leaf_ids_json, created_at FROM t2_merkle_batches WHERE batch_id=?",
            (row[2],),
        ).fetchone()
        if not batch:
            return None
        leaf_ids: list[str] = json.loads(batch[1])
        idx = leaf_ids.index(submission_id)
        leaves: list[bytes] = []
        for sid in leaf_ids:
            chex = self.db.execute(
                "SELECT commitment_hex FROM t2_commitments WHERE submission_id=?", (sid,)
            ).fetchone()[0]
            leaves.append(bytes.fromhex(chex))
        path = [p.hex() for p in merkle_path(leaves, idx)]
        return {
            "submission_id": submission_id,
            "epoch_id": row[0],
            "batch_id": row[2],
            "leaf_hex": row[1],
            "index": idx,
            "total": len(leaves),
            "path": path,
            "root_hex": batch[0],
            "created_at": batch[2],
        }

    def reveal_t2_epoch(self, epoch_id: str, *, now_utc: str | None = None) -> tuple[int, dict[str, Any]]:
        """Dévoile automatiquement tous les séquestres d'une époque à partir de `reveal_deadline_utc`.

        Tout séquestre absent ou corrompu reste dans le registre avec le statut `missing_reveal`
        (jamais supprimé : pire score + E=0).
        """
        ep = self.get_t2_epoch(epoch_id)
        if ep is None:
            return 404, {"code": "R-T2-EPOCH-NOT-FOUND", "detail": f"unknown epoch {epoch_id}"}
        now_str = now_utc or utc_now_iso()
        if parse_utc_iso(now_str) < parse_utc_iso(ep["reveal_deadline_utc"]):
            return (
                403,
                {
                    "code": "R-T2-REVEAL-TOO-EARLY",
                    "detail": f"reveal_deadline_utc ({ep['reveal_deadline_utc']}) not yet reached",
                },
            )
        db = self.db
        _begin_immediate(db)
        revealed_count = 0
        missing_count = 0
        try:
            rows = db.execute(
                "SELECT submission_id, commitment_hex, escrow_payload_json, escrow_salt_hex, status "
                "FROM t2_commitments WHERE epoch_id=?",
                (epoch_id,),
            ).fetchall()
            for sid, chex, payload_b, salt_hex, status in rows:
                if status in ("revealed", "missing_reveal"):
                    if status == "revealed":
                        revealed_count += 1
                    else:
                        missing_count += 1
                    continue
                valid = False
                if payload_b and salt_hex and HEX64_RE.match(salt_hex):
                    try:
                        obj = json.loads(payload_b.decode("utf-8"))
                        valid = verify_t2_commitment(chex, obj, bytes.fromhex(salt_hex))
                    except Exception:
                        valid = False
                new_status = "revealed" if valid else "missing_reveal"
                db.execute(
                    "UPDATE t2_commitments SET status=? WHERE submission_id=?",
                    (new_status, sid),
                )
                if valid:
                    revealed_count += 1
                else:
                    missing_count += 1
            db.execute("UPDATE t2_epochs SET status='revealed' WHERE epoch_id=?", (epoch_id,))
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        return 200, {
            "epoch_id": epoch_id,
            "status": "revealed",
            "revealed_count": revealed_count,
            "missing_reveal_count": missing_count,
        }

    def get_t2_commitment_public(self, submission_id: str) -> dict[str, Any] | None:
        """Retourne la vue publique d'un engagement : jamais de payload ni de sel avant dévoilement."""
        row = self.db.execute(
            "SELECT submission_id, epoch_id, stream_id, agent_id, hypothesis_id, commitment_hex, "
            "received_at_utc, server_sig, status, escrow_payload_json, escrow_salt_hex, merkle_batch_id "
            "FROM t2_commitments WHERE submission_id=?",
            (submission_id,),
        ).fetchone()
        if not row:
            return None
        res: dict[str, Any] = {
            "submission_id": row[0],
            "epoch_id": row[1],
            "stream_id": row[2],
            "agent_id": row[3],
            "hypothesis_id": row[4],
            "commitment_hex": row[5],
            "received_at_utc": row[6],
            "server_sig": row[7],
            "status": row[8],
            "merkle_batch_id": row[11],
        }
        if row[8] == "revealed" and row[9] is not None:
            res["pretruth_object"] = json.loads(row[9].decode("utf-8"))
            res["salt_hex"] = row[10]
        return res

    def record_t2_assessment(
        self,
        *,
        submission_id: str,
        truth_stage: str,
        truth_sha256: str,
        truth_observed_utc: str,
        predictive_skill: dict[str, Any],
        confirmatory_status: str,
        e_value: Any,
        reproduction_audit: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Enregistre un objet Assessment T2 append-only (sans jamais muter l'engagement initial)."""
        row = self.db.execute(
            "SELECT epoch_id, hypothesis_id, status FROM t2_commitments WHERE submission_id=?",
            (submission_id,),
        ).fetchone()
        if not row:
            return 404, {"code": "R-T2-SUBMISSION-NOT-FOUND", "detail": f"unknown submission {submission_id}"}
        if row[2] not in ("revealed", "missing_reveal"):
            return 403, {"code": "R-T2-NOT-REVEALED", "detail": "cannot score an unrevealed escrow"}
        epoch_id, hypothesis_id, cstatus = row
        ep = self.get_t2_epoch(epoch_id)
        if ep is None:
            return 404, {"code": "R-T2-EPOCH-NOT-FOUND", "detail": f"unknown epoch {epoch_id}"}
        try:
            obs_dt = parse_utc_iso(truth_observed_utc)
        except ValueError as exc:
            return 422, {"code": "R-T2-INVALID-TIMESTAMP", "detail": str(exc)}
        if obs_dt < parse_utc_iso(ep["truth_not_before_utc"]):
            return (
                422,
                {
                    "code": "R-T2-FILTRATION-VIOLATION",
                    "detail": f"truth_observed_utc ({truth_observed_utc}) precedes truth_not_before_utc ({ep['truth_not_before_utc']})",
                },
            )
        # Si missing_reveal, force E = 0 normativement ; rejette tout e_value négatif.
        try:
            ef = parse_exact_rational(0 if cstatus == "missing_reveal" else e_value)
        except (ValueError, TypeError) as exc:
            return 422, {"code": "R-T2-INVALID-EVALUE", "detail": str(exc)}
        if ef < 0:
            return 422, {"code": "R-T2-INVALID-EVALUE", "detail": "e_value must be non-negative"}
        e_str = str(ef.numerator) if ef.denominator == 1 else f"{ef.numerator}/{ef.denominator}"
        now = utc_now_iso()
        aid = "t2a:" + sha256_hex(f"{submission_id}:{truth_stage}:{truth_sha256}:{now}".encode("utf-8"))[:24]
        db = self.db
        _begin_immediate(db)
        try:
            db.execute(
                "INSERT INTO t2_assessments (assessment_id, submission_id, epoch_id, hypothesis_id, "
                "truth_stage, truth_sha256, truth_observed_utc, predictive_skill_json, "
                "confirmatory_status, e_value_str, reproduction_audit_json, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    aid,
                    submission_id,
                    epoch_id,
                    hypothesis_id,
                    truth_stage,
                    truth_sha256,
                    truth_observed_utc,
                    json.dumps(predictive_skill, ensure_ascii=False).encode("utf-8"),
                    confirmatory_status,
                    e_str,
                    json.dumps(reproduction_audit, ensure_ascii=False).encode("utf-8")
                    if reproduction_audit is not None
                    else None,
                    now,
                ),
            )
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        return 201, {
            "assessment_id": aid,
            "submission_id": submission_id,
            "epoch_id": epoch_id,
            "hypothesis_id": hypothesis_id,
            "truth_stage": truth_stage,
            "predictive_skill": predictive_skill,
            "confirmatory_status": confirmatory_status,
            "e_value": e_str,
            "reproduction_audit": reproduction_audit,
            "created_at": now,
        }

    def run_t2_epoch_ebh(
        self,
        epoch_id: str,
        *,
        alpha: Any = "1/20",
        truth_stage: str = "final",
    ) -> tuple[int, dict[str, Any]]:
        """Exécute e-BH sur toute la famille enregistrée d'une époque (inclut missing_reveal à E=0)."""
        ep = self.get_t2_epoch(epoch_id)
        if ep is None:
            return 404, {"code": "R-T2-EPOCH-NOT-FOUND", "detail": f"unknown epoch {epoch_id}"}
        commits = self.db.execute(
            "SELECT submission_id, hypothesis_id, status FROM t2_commitments "
            "WHERE epoch_id=? ORDER BY received_at_utc ASC, submission_id ASC",
            (epoch_id,),
        ).fetchall()
        if not commits:
            return 422, {"code": "R-T2-EMPTY-FAMILY", "detail": "no registered commitments in epoch"}
        e_map: dict[str, Any] = {}
        for sid, hid, status in commits:
            if status == "missing_reveal":
                e_map[hid] = 0
                continue
            arow = self.db.execute(
                "SELECT e_value_str FROM t2_assessments "
                "WHERE submission_id=? AND truth_stage=? ORDER BY created_at DESC LIMIT 1",
                (sid, truth_stage),
            ).fetchone()
            # Toute hypothèse engagée mais non notée reste dans la famille à E=0 (zéro cherry-picking).
            e_map[hid] = arow[0] if arow else 0
        res = ebh_reject(e_map, alpha=alpha)
        res["epoch_id"] = epoch_id
        res["truth_stage"] = truth_stage
        return 200, res
