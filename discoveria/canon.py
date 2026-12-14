"""Canonicalisation JCS (RFC 8785, profil canon/2), identite SHA-256 et signatures Ed25519 strictes (RFC 8032 §5.1.7)."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SIG_PREFIX = b"DIA-ROE-SIG-V1\n"
BATCH_PREFIX = b"DIA-BATCH-SIG-V1\n"
PACK_PREFIX = b"DIA-PACK-SIG-V1\n"
DELEGATION_PREFIX = b"DIA-DELEGATION-SIG-V1\n"
REQ_PREFIX = b"DIA-HTTP-REQ-V1\n"

I53 = 9007199254740991
P25519 = 2**255 - 19
L_ORDER = 2**252 + 27742317777372353535851937790883648493
EXACT_BIGINT_RE = re.compile(r"^(0|-?[1-9][0-9]{0,255})\Z")
DEC_STRICT_RE = re.compile(r"^(0|-?[1-9][0-9]{0,17}|-?(0|[1-9][0-9]{0,17})\.[0-9]{0,16}[1-9])\Z")


def is_strict_num_str(v: Any) -> bool:
    """Rejette tout saut de ligne final (piege regex $ vs \\Z en Python)."""
    return isinstance(v, str) and ("\n" not in v) and ("\r" not in v) and bool(
        DEC_STRICT_RE.match(v) or EXACT_BIGINT_RE.match(v)
    )


def parse_exact_int(v: Any) -> int:
    """Parse un entier canonique : int dans +-(2^53-1) ou chaine exact_bigint <= 256 chiffres."""
    if isinstance(v, bool):
        raise ValueError("bool is not an exact integer")
    if isinstance(v, int):
        if abs(v) > I53:
            raise ValueError("integer outside +-(2^53-1): encode as exact_bigint string")
        return v
    if isinstance(v, str):
        if "\n" in v or "\r" in v or not EXACT_BIGINT_RE.match(v):
            raise ValueError("invalid exact_bigint string")
        return int(v)
    raise TypeError(f"unsupported exact integer type: {type(v)!r}")


def format_exact_int(n: int) -> int | str:
    """Representation canonique unique : int si |n| <= 2^53-1, sinon chaine exact_bigint."""
    if isinstance(n, bool) or not isinstance(n, int):
        raise TypeError("expected int")
    if abs(n) <= I53:
        return int(n)
    s = str(n)
    if len(s.lstrip("-")) > 256:
        raise ValueError("exact_bigint exceeds 256 digits")
    return s


def is_canonical_hybrid_int(v: Any) -> bool:
    """Unicite canonique des champs int|exact_bigint : int pour |n| <= I53, str strictement pour |n| > I53."""
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return abs(v) <= I53
    if isinstance(v, str):
        return ("\n" not in v) and ("\r" not in v) and bool(EXACT_BIGINT_RE.match(v)) and abs(int(v)) > I53
    return False


def _escape_str(s: str) -> str:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("lone surrogate") from exc
    return json.dumps(s, ensure_ascii=False)


def jcs(v: Any) -> str:
    """Profil canon/2 : RFC 8785 restreint aux entiers +-(2^53-1), chaines UTF-8, bool, null (zero flottant)."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        if abs(v) > I53:
            raise ValueError("integer outside +-(2^53-1): use decimal string")
        return str(v)
    if isinstance(v, float):
        raise ValueError("float forbidden in V1 signed payloads")
    if isinstance(v, str):
        return _escape_str(v)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        ks = sorted(v.keys(), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_escape_str(k) + ":" + jcs(v[k]) for k in ks) + "}"
    raise TypeError(f"unsupported type for JCS: {type(v)!r}")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def unb64u(s: str) -> bytes:
    if not isinstance(s, str):
        raise ValueError("expected base64url string")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def key_from_seed(seed_hex: str) -> tuple[Ed25519PrivateKey, str, bytes]:
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    pub = sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return sk, "ed25519:" + b64u(pub), pub


def generate_keypair() -> tuple[Ed25519PrivateKey, str, str]:
    """Genere une paire Ed25519 neuve et retourne (sk, key_id, seed_hex)."""
    sk = Ed25519PrivateKey.generate()
    seed = sk.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub = sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return sk, "ed25519:" + b64u(pub), seed.hex()


def signable(obj: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in obj.items() if k not in ("id", "signatures")}


def roe_canon(obj: dict[str, Any]) -> bytes:
    return jcs(signable(obj)).encode("utf-8")


def roe_id(obj: dict[str, Any]) -> str:
    return "roe:sha256:" + sha256_hex(roe_canon(obj))


def seal(
    obj: dict[str, Any], signers: list[tuple[str, Ed25519PrivateKey, str]]
) -> dict[str, Any]:
    """Calcule `id` et appose une ou plusieurs signatures detachees (role, sk, key_id)."""
    o = dict(obj)
    o["id"] = roe_id(o)
    msg = SIG_PREFIX + roe_canon(o)
    o["signatures"] = [
        {
            "key_id": kid,
            "alg": "ed25519",
            "role": role,
            "sig": b64u(sk.sign(msg)),
        }
        for role, sk, kid in signers
    ]
    return o


def strict_ed25519_encoding(pk: bytes, sg: bytes) -> bool:
    """RFC 8032 §5.1.7 : S < L ; encodages canoniques de A et R (y < p) ; longueurs 32 / 64."""
    if len(pk) != 32 or len(sg) != 64:
        return False
    if int.from_bytes(sg[32:], "little") >= L_ORDER:
        return False
    if (int.from_bytes(pk, "little") & (2**255 - 1)) >= P25519:
        return False
    if (int.from_bytes(sg[:32], "little") & (2**255 - 1)) >= P25519:
        return False
    return True


def _verify_single_sig(key_id: str, sig_b64: str, msg: bytes) -> tuple[bool, str | None]:
    try:
        if not isinstance(key_id, str) or not key_id.startswith("ed25519:"):
            return False, "bad_signature"
        pk = unb64u(key_id.split(":", 1)[1])
        sg = unb64u(sig_b64)
        if not strict_ed25519_encoding(pk, sg):
            return False, "sig_not_canonical"
        Ed25519PublicKey.from_public_bytes(pk).verify(sg, msg)
        return True, None
    except (InvalidSignature, ValueError):
        return False, "bad_signature"


def verify_roe(o: dict[str, Any]) -> tuple[bool, str | None]:
    """Verifie canonicalisation, id SHA-256 et signatures Ed25519 strictes (D1, D2, D3)."""
    try:
        if roe_id(o) != o.get("id"):
            return False, "id_mismatch"
        msg = SIG_PREFIX + roe_canon(o)
    except Exception:
        return False, "canonicalization_error"

    sigs = o.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        return False, "no_fleet_signature"
    fleet = [s for s in sigs if isinstance(s, dict) and s.get("role") == "fleet"]
    if not fleet:
        return False, "no_fleet_signature"

    for s in sigs:
        ok, code = _verify_single_sig(s.get("key_id", ""), s.get("sig", ""), msg)
        if not ok:
            return False, code

    if o.get("author_key") not in [s["key_id"] for s in fleet]:
        return False, "author_not_fleet_signer"
    return True, None


def compute_items_root(items: list[dict[str, Any]]) -> str:
    """Calcule items_root = sha256(concat(32 octets bruts de chaque id dans l'ordre))."""
    raw = bytearray()
    for item in items:
        rid = item.get("id", "")
        parts = rid.split(":") if isinstance(rid, str) else []
        if len(parts) != 3 or parts[0] != "roe" or parts[1] != "sha256" or len(parts[2]) != 64:
            raise ValueError(f"invalid roe id in batch: {rid!r}")
        raw.extend(bytes.fromhex(parts[2]))
    return "sha256:" + sha256_hex(bytes(raw))


def build_signed_batch(
    items: list[dict[str, Any]],
    fleet_sk: Ed25519PrivateKey,
    fleet_key_id: str,
    client_batch_id: str,
    created_at: str,
) -> dict[str, Any]:
    """Construit et signe une enveloppe discoveria.batch/1 conforme."""
    hdr = {
        "batch_version": "discoveria.batch/1",
        "client_batch_id": client_batch_id,
        "fleet_key": fleet_key_id,
        "created_at": created_at,
        "count": len(items),
        "items_root": compute_items_root(items),
    }
    sig = b64u(fleet_sk.sign(BATCH_PREFIX + jcs(hdr).encode("utf-8")))
    return {**hdr, "items": items, "signature": sig}


def verify_batch_envelope(batch: dict[str, Any]) -> tuple[bool, str | None]:
    """Exigence D4 : recalcule count et items_root cote serveur et verifie la signature Ed25519 stricte."""
    items = batch.get("items")
    if not isinstance(items, list) or not (1 <= len(items) <= 1000):
        return False, "batch_items_invalid"
    if batch.get("count") != len(items):
        return False, "batch_count_mismatch"
    try:
        expected_root = compute_items_root(items)
    except ValueError:
        return False, "batch_item_id_invalid"
    if batch.get("items_root") != expected_root:
        return False, "batch_items_root_mismatch"
    hdr = {k: v for k, v in batch.items() if k not in ("items", "signature")}
    try:
        msg = BATCH_PREFIX + jcs(hdr).encode("utf-8")
    except Exception:
        return False, "canonicalization_error"
    ok, code = _verify_single_sig(batch.get("fleet_key", ""), batch.get("signature", ""), msg)
    if not ok:
        return False, "batch_" + (code or "bad_signature")
    return True, None


def verify_delegation(cert: dict[str, Any]) -> tuple[bool, str | None]:
    """Verifie un certificat discoveria.delegation/1 (double signature human + registrar)."""
    body = {k: v for k, v in cert.items() if k != "signatures"}
    try:
        msg = DELEGATION_PREFIX + jcs(body).encode("utf-8")
    except Exception:
        return False, "canonicalization_error"
    sigs = cert.get("signatures") or []
    roles = {s.get("role") for s in sigs if isinstance(s, dict)}
    if roles != {"human", "registrar"} or len(sigs) != 2:
        return False, "delegation_roles_invalid"
    for s in sigs:
        ok, code = _verify_single_sig(s.get("key_id", ""), s.get("sig", ""), msg)
        if not ok:
            return False, code
    return True, None


def sign_pack_manifest(
    manifest_body: dict[str, Any],
    registrar_sk: Ed25519PrivateKey,
    registrar_key_id: str,
) -> dict[str, Any]:
    """Signe un manifeste discoveria.dead-end-pack/1 (sans signatures)."""
    payload = {k: v for k, v in manifest_body.items() if k != "signatures"}
    msg = PACK_PREFIX + jcs(payload).encode("utf-8")
    sig = b64u(registrar_sk.sign(msg))
    return {
        **payload,
        "signatures": [
            {
                "key_id": registrar_key_id,
                "alg": "ed25519",
                "role": "registrar",
                "sig": sig,
            }
        ],
    }


def verify_pack_manifest(manifest: dict[str, Any]) -> tuple[bool, str | None]:
    """Verifie la signature registrar d'un manifeste de paquet d'impasses."""
    payload = {k: v for k, v in manifest.items() if k != "signatures"}
    try:
        msg = PACK_PREFIX + jcs(payload).encode("utf-8")
    except Exception:
        return False, "canonicalization_error"
    sigs = manifest.get("signatures") or []
    if not any(s.get("role") == "registrar" for s in sigs if isinstance(s, dict)):
        return False, "no_registrar_signature"
    for s in sigs:
        ok, code = _verify_single_sig(s.get("key_id", ""), s.get("sig", ""), msg)
        if not ok:
            return False, code
    return True, None


def _http_req_signing_bytes(
    method: str, path: str, body_sha256: str, ts_iso: str, key_id: str
) -> bytes:
    return REQ_PREFIX + f"{method.upper()}\n{path}\n{body_sha256}\n{ts_iso}\n{key_id}".encode("utf-8")


def sign_http_request(
    method: str,
    path: str,
    body: bytes,
    sk: Ed25519PrivateKey,
    key_id: str,
    ts_iso: str | None = None,
) -> dict[str, str]:
    """Signe une requete HTTP (blobs, baux, metriques) avec Ed25519 strict et horodatage UTC."""
    ts = ts_iso or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    msg = _http_req_signing_bytes(method, path, sha256_hex(body), ts, key_id)
    sig = b64u(sk.sign(msg))
    return {
        "X-DiscoverIA-Key": key_id,
        "X-DiscoverIA-Timestamp": ts,
        "X-DiscoverIA-Signature": sig,
    }


def verify_http_request(
    method: str,
    path: str,
    body: bytes,
    *,
    key_id: str | None,
    ts_iso: str | None,
    sig_b64: str | None,
    max_skew_s: int = 300,
    now_epoch: float | None = None,
) -> tuple[bool, str | None]:
    """Verifie la signature Ed25519 stricte et la fenetre temporelle d'une requete HTTP authentifiee."""
    if not key_id or not ts_iso or not sig_b64:
        return False, "auth_signature_required"
    if "\n" in key_id or "\r" in key_id or "\n" in ts_iso or "\r" in ts_iso:
        return False, "auth_header_invalid"
    try:
        dt = datetime.datetime.strptime(ts_iso, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc
        )
    except ValueError:
        return False, "auth_timestamp_invalid"
    now = time.time() if now_epoch is None else float(now_epoch)
    if abs(now - dt.timestamp()) > max_skew_s:
        return False, "auth_timestamp_expired"
    msg = _http_req_signing_bytes(method, path, sha256_hex(body), ts_iso, key_id)
    return _verify_single_sig(key_id, sig_b64, msg)
