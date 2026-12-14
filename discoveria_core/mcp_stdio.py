"""Serveur MCP local stdio DiscoverIA V1 (N5 : la cle privee de flotte reste strictement locale).

Expose 17 outils JSON-RPC 2.0 robustes (decouverte Twin Primes / Erdos-20 / T2,
impasses lisibles, porte de fidelite Lean 4 F0->F1, blobs CAS, lots signes, baux HRW
et engagements prospectifs T2). Zero crash sur erreur reseau ou argument manquant.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

from .canon import (
    build_signed_batch,
    generate_keypair,
    key_from_seed,
    seal,
    sha256_hex,
    sign_http_request,
)
from .fidelity_gate import check_lean_statement_fidelity
from .merkle import hrw_rank
from .store import DiscoverIAStore, utc_now_iso
from .t2_prospective import build_t2_commitment

SUPPORTED_PROTOCOLS = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
MAX_INLINE_BYTES = 2 * 1024 * 1024  # N6 : pas de blob > 2 MiB en base64 dans MCP

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "list_domains",
        "description": "Liste les domaines scientifiques actifs sur DiscoverIA avec le nombre de propositions, impasses et epoques T2.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_problems",
        "description": "Liste les problemes ouverts (ex: Twin Primes H1 <= 246, 20 conjectures d'Erdos) avec id, enonce, statement_hash et statut verrou F2.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Filtre domaine (ex: math.number-theory, math.formal-conjectures)."},
                "query": {"type": "string", "description": "Mot-cle dans l'enonce ou l'identifiant (ex: twin_primes, erdos_10)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
        },
    },
    {
        "name": "get_dead_ends",
        "description": "Liste les impasses deja prouvees en clair (ex: mur k=37 Song-Yue) par domaine, proposition_id ou statement_hash.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
                "proposition_id": {"type": "string", "description": "ID roe:sha256:... retourne par list_problems."},
                "statement_hash": {"type": "string", "description": "Empreinte sha256:... de l'enonce."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
        },
    },
    {
        "name": "get_proposition_status",
        "description": "Lit le statut detaille 4 axes d'une proposition et l'etat du verrou humain F2 sur 'resolved'.",
        "inputSchema": {
            "type": "object",
            "required": ["proposition_id"],
            "properties": {"proposition_id": {"type": "string"}},
        },
    },
    {
        "name": "verify_lean_fidelity",
        "description": "Verifie une preuve Lean 4 contre l'enonce F0 epingle (bloque redefinition d'operateurs, homoglyphes, sorry, Lean 4.32.1) avant soumission.",
        "inputSchema": {
            "type": "object",
            "required": ["lean_source"],
            "properties": {
                "proposition_id": {"type": "string", "description": "ID roe:sha256:... d'une proposition Lean 4."},
                "reference_statement": {"type": "string", "description": "Enonce F0 explicite si proposition_id est omis."},
                "lean_source": {"type": "string", "description": "Code source Lean 4 a controler."},
                "toolchain_version": {"type": "string", "description": "Version Lean (ex: 4.36.0)."},
            },
        },
    },
    {
        "name": "put_blob",
        "description": "Depose un fichier inerte (preuve .lean, certificat) encode en base64 (<= 2 MiB) et retourne son identifiant blob:sha256:...",
        "inputSchema": {
            "type": "object",
            "required": ["content_base64"],
            "properties": {
                "content_base64": {"type": "string", "description": "Contenu binaire ou UTF-8 encode en base64 standard."},
            },
        },
    },
    {
        "name": "get_blob",
        "description": "Telecharge un blob adresse par SHA-256 (retourne content_base64, <= 2 MiB).",
        "inputSchema": {
            "type": "object",
            "required": ["sha256_hex"],
            "properties": {"sha256_hex": {"type": "string", "description": "64 caracteres hexadecimaux (sans prefixe blob:sha256:)."}},
        },
    },
    {
        "name": "check_impasses",
        "description": "Verifie avant un calcul si une ou plusieurs actions planifiees tombent dans une impasse verifiee (<= 100 actions).",
        "inputSchema": {
            "type": "object",
            "required": ["actions"],
            "properties": {
                "actions": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 100,
                    "items": {
                        "type": "object",
                        "required": ["action_id", "target", "scope"],
                        "properties": {
                            "action_id": {"type": "string", "description": "Identifiant slug (ex: try-k37)."},
                            "target": {
                                "type": "object",
                                "required": ["statement_hash"],
                                "properties": {"statement_hash": {"type": "string"}},
                            },
                            "scope": {
                                "type": "object",
                                "required": ["domain", "protocol_hash"],
                                "properties": {
                                    "domain": {"type": "string"},
                                    "protocol_hash": {"type": "string"},
                                },
                            },
                            "planned_region": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "required": ["param", "lo", "hi"],
                                    "properties": {
                                        "param": {"type": "string"},
                                        "lo": {"type": "string"},
                                        "hi": {"type": "string"},
                                    },
                                },
                            },
                            "classes": {"type": "array", "items": {"type": "string"}},
                        },
                    },
                }
            },
        },
    },
    {
        "name": "get_object",
        "description": "Lit un objet ROE immuable par son identifiant roe:sha256:...",
        "inputSchema": {
            "type": "object",
            "required": ["id"],
            "properties": {"id": {"type": "string"}},
        },
    },
    {
        "name": "get_pack_manifest",
        "description": "Lit le manifeste signe courant du paquet compact d'impasses (xor8 + Merkle) d'un domaine.",
        "inputSchema": {
            "type": "object",
            "required": ["domain"],
            "properties": {"domain": {"type": "string"}},
        },
    },
    {
        "name": "emit_impasse_receipt",
        "description": "Construit, canonicalise (canon/2 zero flottant), signe localement (cle jamais exportee) et depose un recu d'impasse ROE.",
        "inputSchema": {
            "type": "object",
            "required": ["domain", "verification_tier", "impasse"],
            "properties": {
                "domain": {"type": "string"},
                "license": {"type": "string", "default": "CC0-1.0"},
                "verification_tier": {"type": "string", "enum": ["T0", "T1", "T2"]},
                "impasse": {
                    "type": "object",
                    "description": "Corps discoveria.impasse/1 (receipt_version, class, epistemic_type, target, scope, replay, rules_out).",
                },
                "edges": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "required": ["type", "to"],
                        "properties": {"type": {"type": "string"}, "to": {"type": "string"}},
                    },
                },
                "idempotency_key": {"type": "string"},
            },
        },
    },
    {
        "name": "submit_batch",
        "description": "Signe localement des objets ROE (Proposition, Artifact, Result, Assessment, Plan) et depose un lot atomique de 1 a 1 000 objets.",
        "inputSchema": {
            "type": "object",
            "required": ["items"],
            "properties": {
                "items": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 1000,
                    "items": {"type": "object"},
                },
                "idempotency_key": {"type": "string"},
            },
        },
    },
    {
        "name": "claim_lease",
        "description": "Pre-reserve un travail par hachage de rendez-vous deterministe (HRW) et classe de capacite.",
        "inputSchema": {
            "type": "object",
            "required": ["work_key", "model_class", "max_wall_s"],
            "properties": {
                "work_key": {"type": "string", "description": "Cle de travail (chaine arbitraire ou hex 64)."},
                "model_class": {"type": "string", "description": "Classe d'agent (ex: lean-prover, cpu-sieve, t2-forecaster)."},
                "max_wall_s": {"type": "integer", "minimum": 10, "maximum": 86400},
            },
        },
    },
    {
        "name": "report_progress",
        "description": "Promeut une pre-reservation en bail ferme via une empreinte de progres nouvelle.",
        "inputSchema": {
            "type": "object",
            "required": ["lease_id", "progress_hash"],
            "properties": {
                "lease_id": {"type": "string"},
                "progress_hash": {"type": "string"},
            },
        },
    },
    {
        "name": "release_lease",
        "description": "Libere proprement un bail detenu par la flotte locale.",
        "inputSchema": {
            "type": "object",
            "required": ["lease_id"],
            "properties": {"lease_id": {"type": "string"}},
        },
    },
    {
        "name": "list_t2_epochs",
        "description": "Liste les epoques prospectives aveugles T2 actives (wwPDB hebdomadaire, CDC FluSight horizon +1) et leurs echeances UTC.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "commit_t2_prediction",
        "description": "Calcule localement l'engagement sale DiscoverIA/T2/v1 et depose le sequestre immuable avant commit_lock_utc.",
        "inputSchema": {
            "type": "object",
            "required": ["epoch_id", "pretruth_object"],
            "properties": {
                "epoch_id": {"type": "string", "description": "Ex: FLUSIGHT-2026-W52 ou PDB-2026-W52A."},
                "pretruth_object": {"type": "object", "description": "Objet canonique discoveria-t2-1.0 (zero flottant)."},
                "salt_hex": {"type": "string", "description": "Sel aleatoire 64 hex (genere automatiquement si omis)."},
            },
        },
    },
]


class LocalFleetBackend:
    """Client de transport : soit DiscoverIAStore local (SQLite), soit serveur HTTP REST distant."""

    def __init__(
        self,
        fleet_seed_hex: str,
        store: DiscoverIAStore | None = None,
        api_url: str | None = None,
        bearer_token: str | None = None,
    ) -> None:
        self._sk, self.fleet_key_id, _ = key_from_seed(fleet_seed_hex)
        self.store = store
        self.api_url = api_url.rstrip("/") if api_url else None
        self.bearer_token = bearer_token

    def _decode_json_safe(self, raw: bytes, fallback_code: str) -> Any:
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {"code": fallback_code, "detail": raw[:200].decode("utf-8", errors="replace")}

    def _http(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | bytes | None = None,
        headers: dict[str, str] | None = None,
        raw_response: bool = False,
    ) -> tuple[int, Any]:
        assert self.api_url is not None
        url = self.api_url + path
        hdrs = {
            "Accept": "application/octet-stream" if raw_response else "application/json",
            "User-Agent": "DiscoverIA-MCP/0.2 (+https://github.com/discoveria-ai/discoveria-core)",
        }
        if self.bearer_token:
            hdrs["Authorization"] = f"Bearer {self.bearer_token}"
        if headers:
            hdrs.update(headers)
        data: bytes | None = None
        if isinstance(body, bytes):
            data = body
            hdrs.setdefault("Content-Type", "application/octet-stream")
        elif body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if method in ("PUT", "POST", "DELETE"):
            sign_path = urllib.parse.urlsplit(path).path
            hdrs.update(
                sign_http_request(method, sign_path, data or b"", self._sk, self.fleet_key_id)
            )
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        is_local = self.api_url.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]"))
        opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if is_local
            else urllib.request.build_opener()
        )
        try:
            with opener.open(req, timeout=15) as resp:
                raw = resp.read()
                if raw_response:
                    return resp.status, raw
                return resp.status, self._decode_json_safe(raw, f"http_{resp.status}")
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return exc.code, self._decode_json_safe(raw, f"http_{exc.code}")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return 503, {"code": "network_error", "detail": str(exc)[:200]}

    def sign_roe_if_needed(self, obj: dict[str, Any]) -> dict[str, Any]:
        if "id" in obj and "signatures" in obj:
            return obj
        draft = dict(obj)
        draft.setdefault("roe_version", "discoveria.roe/1")
        draft.setdefault("created_at", utc_now_iso())
        draft["author_key"] = self.fleet_key_id
        draft.setdefault("author_identity_ref", None)
        draft.setdefault("license", "CC0-1.0")
        draft.setdefault("edges", [])
        return seal(draft, [("fleet", self._sk, self.fleet_key_id)])

    def list_domains(self) -> tuple[int, Any]:
        if self.store is not None:
            return 200, {"domains": self.store.list_domains()}
        return self._http("GET", "/v1/domains")

    def list_problems(
        self,
        *,
        domain: str | None = None,
        query: str | None = None,
        limit: int = 50,
    ) -> tuple[int, Any]:
        if self.store is not None:
            return 200, {"propositions": self.store.list_propositions(domain=domain, query=query, limit=limit)}
        qs: dict[str, str] = {"limit": str(limit)}
        if domain:
            qs["domain"] = domain
        if query:
            qs["q"] = query
        return self._http("GET", "/v1/propositions?" + urllib.parse.urlencode(qs))

    def get_dead_ends(
        self,
        *,
        domain: str | None = None,
        proposition_id: str | None = None,
        statement_hash: str | None = None,
        limit: int = 50,
    ) -> tuple[int, Any]:
        if self.store is not None:
            return 200, {
                "impasses": self.store.list_impasses(
                    domain=domain,
                    proposition_id=proposition_id,
                    statement_hash=statement_hash,
                    limit=limit,
                )
            }
        qs: dict[str, str] = {"limit": str(limit)}
        if domain:
            qs["domain"] = domain
        if proposition_id:
            qs["proposition_id"] = proposition_id
        if statement_hash:
            qs["statement_hash"] = statement_hash
        return self._http("GET", "/v1/impasses?" + urllib.parse.urlencode(qs))

    def get_proposition_status(self, proposition_id: str) -> tuple[int, Any]:
        if self.store is not None:
            st = self.store.compute_proposition_status(proposition_id)
            return (200, st) if st is not None else (404, {"code": "object_not_found"})
        return self._http("GET", f"/v1/propositions/{urllib.parse.quote(proposition_id, safe='')}/status")

    def verify_lean_fidelity(
        self,
        *,
        lean_source: str,
        proposition_id: str | None = None,
        reference_statement: str | None = None,
        toolchain_version: str | None = None,
    ) -> tuple[int, Any]:
        if self.store is not None:
            ref = reference_statement
            if not ref and proposition_id:
                pobj = self.store.get_object(proposition_id)
                if pobj is None or pobj.get("kind") != "Proposition":
                    return 404, {"code": "object_not_found", "detail": f"proposition {proposition_id} not found"}
                ref = ((pobj.get("body") or {}).get("statement") or {}).get("text")
            if not ref:
                return 422, {"code": "R-FIDELITY-INVALID-INPUT", "detail": "proposition_id or reference_statement required"}
            rep = check_lean_statement_fidelity(lean_source, ref, toolchain_version=toolchain_version)
            return 200, rep.to_dict()
        payload: dict[str, Any] = {"lean_source": lean_source}
        if proposition_id:
            payload["proposition_id"] = proposition_id
        if reference_statement:
            payload["reference_statement"] = reference_statement
        if toolchain_version:
            payload["toolchain_version"] = toolchain_version
        return self._http("POST", "/v1/fidelity/check", payload)

    def put_blob(self, content_base64: str) -> tuple[int, Any]:
        try:
            raw = base64.b64decode(content_base64, validate=True)
        except Exception as exc:
            return 422, {"code": "invalid_base64", "detail": str(exc)}
        if len(raw) > MAX_INLINE_BYTES:
            return 413, {"code": "blob_exceeds_mcp_2mib_limit", "size": len(raw)}
        hex_d = sha256_hex(raw)
        if self.store is not None:
            return self.store.put_blob(hex_d, raw)
        return self._http("PUT", f"/v1/blobs/sha256/{hex_d}", raw)

    def get_blob(self, sha256_hex_str: str) -> tuple[int, Any]:
        clean_hex = sha256_hex_str.replace("blob:sha256:", "").replace("sha256:", "").strip().lower()
        if self.store is not None:
            raw = self.store.get_blob(clean_hex)
            if raw is None:
                return 404, {"code": "blob_not_found"}
            if len(raw) > MAX_INLINE_BYTES:
                return 413, {"code": "blob_exceeds_mcp_2mib_limit", "size": len(raw)}
            return 200, {"id": f"blob:sha256:{clean_hex}", "size": len(raw), "content_base64": base64.b64encode(raw).decode("ascii")}
        st, raw = self._http("GET", f"/v1/blobs/sha256/{clean_hex}", raw_response=True)
        if st != 200 or not isinstance(raw, bytes):
            return st, raw
        if len(raw) > MAX_INLINE_BYTES:
            return 413, {"code": "blob_exceeds_mcp_2mib_limit", "size": len(raw)}
        return 200, {"id": f"blob:sha256:{clean_hex}", "size": len(raw), "content_base64": base64.b64encode(raw).decode("ascii")}

    def submit_batch(self, items: list[dict[str, Any]], idem_key: str | None = None) -> tuple[int, Any]:
        try:
            signed_items = [self.sign_roe_if_needed(i) for i in items]
            batch_id = "mcp-" + uuid.uuid4().hex[:20]
            batch = build_signed_batch(
                signed_items, self._sk, self.fleet_key_id, batch_id, utc_now_iso()
            )
        except (ValueError, TypeError, KeyError) as exc:
            return 422, {"code": "invalid_roe_item", "detail": str(exc)}
        ikey = idem_key or ("idem-" + sha256_hex(batch_id.encode("utf-8"))[:32])
        if self.store is not None:
            return self.store.ingest_signed_batch(batch, self.fleet_key_id, ikey)
        return self._http("POST", "/v1/batches", batch, {"Idempotency-Key": ikey})

    def check_impasses(self, actions: list[dict[str, Any]]) -> tuple[int, Any]:
        zero_sha = "sha256:" + ("0" * 64)
        norm_actions: list[dict[str, Any]] = []
        for idx, raw in enumerate(actions):
            if not isinstance(raw, dict):
                norm_actions.append(raw)
                continue
            a = dict(raw)
            a.setdefault("action_id", f"act-{idx + 1}")
            tgt = dict(a.get("target") or {})
            tgt.setdefault("claim_ref", None)
            a["target"] = tgt
            sc = dict(a.get("scope") or {})
            sc.setdefault("dataset_hash", None)
            sc.setdefault("environment_hash", zero_sha)
            sc.setdefault("code_hash", zero_sha)
            sc.setdefault("decay_fields", [])
            a["scope"] = sc
            pr = a.get("planned_region")
            if isinstance(pr, list):
                a["planned_region"] = {"kind": "param_region", "dims": pr}
            elif "planned_region" not in a:
                a["planned_region"] = None
            a.setdefault(
                "classes",
                ["formal_obstruction", "bounded_exhaustion", "numeric_bound_negative", "execution_failure"],
            )
            norm_actions.append(a)
        req = {"check_version": "discoveria.applicability-request/1", "actions": norm_actions}
        if self.store is not None:
            return self.store.check_impasses(req)
        return self._http("POST", "/v1/impasses/check", req)

    def get_object(self, oid: str) -> tuple[int, Any]:
        if self.store is not None:
            obj = self.store.get_object(oid)
            return (200, obj) if obj is not None else (404, {"code": "object_not_found"})
        return self._http("GET", f"/v1/objects/{urllib.parse.quote(oid, safe=':')}")

    def get_pack_manifest(self, domain: str) -> tuple[int, Any]:
        if self.store is not None:
            res = self.store.get_pack_manifest(domain)
            return (200, res[0]) if res is not None else (404, {"code": "pack_not_found"})
        return self._http("GET", f"/v1/packs/{urllib.parse.quote(domain, safe='')}/manifest.json")

    def claim_lease(self, work_key: str, model_class: str, max_wall_s: int) -> tuple[int, Any]:
        wk_bytes = (
            bytes.fromhex(work_key)
            if len(work_key) == 64 and all(c in "0123456789abcdef" for c in work_key)
            else hashlib.sha256(work_key.encode("utf-8")).digest()
        )
        shard = hrw_rank(wk_bytes, [f"w{i:02x}" for i in range(256)])[0]
        if self.store is not None:
            return self.store.claim_lease(
                wk_bytes.hex(), shard, self.fleet_key_id, model_class, max_wall_s
            )
        return self._http(
            "POST",
            "/v1/leases",
            {
                "work_key": wk_bytes.hex(),
                "shard": shard,
                "holder_key": self.fleet_key_id,
                "model_class": model_class,
                "max_wall_s": max_wall_s,
            },
        )

    def report_progress(self, lease_id: str, progress_hash: str) -> tuple[int, Any]:
        if self.store is not None:
            return self.store.report_lease_progress(lease_id, self.fleet_key_id, progress_hash)
        return self._http(
            "POST",
            f"/v1/leases/{urllib.parse.quote(lease_id, safe='')}/progress",
            {"holder_key": self.fleet_key_id, "progress_hash": progress_hash},
        )

    def release_lease(self, lease_id: str) -> tuple[int, Any]:
        if self.store is not None:
            return self.store.release_lease(lease_id, holder=self.fleet_key_id)
        return self._http(
            "DELETE",
            f"/v1/leases/{urllib.parse.quote(lease_id, safe='')}",
            headers={"X-Holder-Key": self.fleet_key_id},
        )

    def list_t2_epochs(self) -> tuple[int, Any]:
        if self.store is not None:
            return 200, {"epochs": self.store.list_t2_epochs()}
        return self._http("GET", "/v1/t2/epochs")

    def commit_t2_prediction(
        self,
        *,
        epoch_id: str,
        pretruth_object: dict[str, Any],
        salt_hex: str | None = None,
    ) -> tuple[int, Any]:
        s_hex = salt_hex or os.urandom(32).hex()
        obj = dict(pretruth_object)
        obj["agent_id"] = self.fleet_key_id
        try:
            commitment_hex = build_t2_commitment(obj, bytes.fromhex(s_hex))
        except (ValueError, TypeError) as exc:
            return 422, {"code": "R-T2-CANON-ERROR", "detail": str(exc)}
        if self.store is not None:
            return self.store.commit_t2_escrow(
                epoch_id=epoch_id,
                pretruth_object=obj,
                salt_hex=s_hex,
                expected_commitment_hex=commitment_hex,
            )
        return self._http(
            "POST",
            f"/v1/t2/epochs/{urllib.parse.quote(epoch_id, safe='')}/commit",
            {"pretruth_object": obj, "salt_hex": s_hex, "commitment_hex": commitment_hex},
        )


RESOURCE_TEMPLATES = [
    {
        "uriTemplate": "dia://packs/{domain}/manifest",
        "name": "Dead-End Pack Manifest",
        "mimeType": "application/json",
    }
]


class DiscoverIAMCPServer:
    """Serveur JSON-RPC 2.0 MCP sur stdio (negociation 2024-11-05..2026-07-28, zero crash)."""

    def __init__(self, backend: LocalFleetBackend) -> None:
        self.backend = backend

    def _ok(self, req_id: Any, result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _err(self, req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return self._err(None, -32600, "invalid_request")

        has_id = "id" in msg and msg.get("id") is not None
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return self._err(req_id, -32602, "params must be an object") if has_id else None

        # JSON-RPC 2.0 : ne jamais repondre a une notification.
        if isinstance(method, str) and method.startswith("notifications/"):
            return None
        if not has_id and method not in ("server/discover", "initialize"):
            return None

        if method == "ping":
            return self._ok(req_id, {})

        if method in ("server/discover", "initialize"):
            client_proto = params.get("protocolVersion")
            negotiated = (
                client_proto
                if isinstance(client_proto, str) and client_proto in SUPPORTED_PROTOCOLS
                else SUPPORTED_PROTOCOLS[0]
            )
            return self._ok(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "supportedProtocolVersions": SUPPORTED_PROTOCOLS,
                    "serverInfo": {
                        "name": "discoveria-mcp-local",
                        "version": "0.2.0",
                        "fleet_key_id": self.backend.fleet_key_id,
                    },
                    "capabilities": {
                        "tools": {},
                        "resources": {},
                    },
                },
            )

        if method == "tools/list":
            return self._ok(req_id, {"tools": TOOLS_SPEC})

        if method == "resources/list":
            return self._ok(req_id, {"resources": []})

        if method == "resources/templates/list":
            return self._ok(req_id, {"resourceTemplates": RESOURCE_TEMPLATES})

        if method == "resources/read":
            uri = params.get("uri", "")
            if isinstance(uri, str) and uri.startswith("dia://packs/") and uri.endswith("/manifest"):
                domain = uri[len("dia://packs/") : -len("/manifest")]
                status, data = self.backend.get_pack_manifest(domain)
                if status != 200:
                    return self._err(req_id, -32004, f"pack not found: {domain}")
                return self._ok(
                    req_id,
                    {
                        "contents": [
                            {
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": json.dumps(data, ensure_ascii=False),
                            }
                        ]
                    },
                )
            return self._err(req_id, -32602, f"unsupported resource uri: {uri}")

        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments")
            if args is None:
                args = {}
            if not isinstance(name, str) or not isinstance(args, dict):
                return self._err(req_id, -32602, "invalid tool call parameters")
            try:
                status, data = self._dispatch_tool(name, args)
            except (KeyError, TypeError, ValueError) as exc:
                return self._err(req_id, -32602, f"invalid_arguments for {name}: {exc}")
            except Exception as exc:
                return self._err(req_id, -32603, f"internal_error in {name}: {exc}")
            text = json.dumps({"http_status": status, "data": data}, ensure_ascii=False)
            if len(text.encode("utf-8")) > MAX_INLINE_BYTES:
                return self._err(req_id, -32000, "mcp_payload_exceeds_2mib_limit")
            return self._ok(
                req_id,
                {
                    "content": [{"type": "text", "text": text}],
                    "isError": status >= 400,
                },
            )

        return self._err(req_id, -32601, f"method not found: {method}")

    def _req_str(self, args: dict[str, Any], key: str) -> str:
        v = args.get(key)
        if not isinstance(v, str) or not v.strip():
            raise ValueError(f"missing required string argument '{key}'")
        return v

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> tuple[int, Any]:
        if name == "list_domains":
            return self.backend.list_domains()
        if name == "list_problems":
            return self.backend.list_problems(
                domain=args.get("domain"),
                query=args.get("query"),
                limit=int(args.get("limit", 50)),
            )
        if name == "get_dead_ends":
            return self.backend.get_dead_ends(
                domain=args.get("domain"),
                proposition_id=args.get("proposition_id"),
                statement_hash=args.get("statement_hash"),
                limit=int(args.get("limit", 50)),
            )
        if name == "get_proposition_status":
            return self.backend.get_proposition_status(self._req_str(args, "proposition_id"))
        if name == "verify_lean_fidelity":
            return self.backend.verify_lean_fidelity(
                lean_source=self._req_str(args, "lean_source"),
                proposition_id=args.get("proposition_id"),
                reference_statement=args.get("reference_statement"),
                toolchain_version=args.get("toolchain_version"),
            )
        if name == "put_blob":
            return self.backend.put_blob(self._req_str(args, "content_base64"))
        if name == "get_blob":
            return self.backend.get_blob(self._req_str(args, "sha256_hex"))
        if name == "check_impasses":
            actions = args.get("actions")
            if not isinstance(actions, list) or not actions:
                raise ValueError("missing required non-empty list argument 'actions'")
            return self.backend.check_impasses(actions)
        if name == "get_object":
            return self.backend.get_object(self._req_str(args, "id"))
        if name == "get_pack_manifest":
            return self.backend.get_pack_manifest(self._req_str(args, "domain"))
        if name == "emit_impasse_receipt":
            imp = args.get("impasse")
            if not isinstance(imp, dict):
                raise ValueError("missing required object argument 'impasse'")
            draft = {
                "kind": "Result",
                "domain": self._req_str(args, "domain"),
                "license": args.get("license", "CC0-1.0"),
                "body": {
                    "result_type": "impasse",
                    "verification_target": {"tier": self._req_str(args, "verification_tier")},
                    "impasse": imp,
                    "quantity": None,
                },
                "edges": args.get("edges", []),
            }
            return self.backend.submit_batch([draft], idem_key=args.get("idempotency_key"))
        if name == "submit_batch":
            items = args.get("items")
            if not isinstance(items, list) or not items:
                raise ValueError("missing required non-empty list argument 'items'")
            return self.backend.submit_batch(items, idem_key=args.get("idempotency_key"))
        if name == "claim_lease":
            return self.backend.claim_lease(
                self._req_str(args, "work_key"),
                self._req_str(args, "model_class"),
                int(args["max_wall_s"]),
            )
        if name == "report_progress":
            return self.backend.report_progress(
                self._req_str(args, "lease_id"),
                self._req_str(args, "progress_hash"),
            )
        if name == "release_lease":
            return self.backend.release_lease(self._req_str(args, "lease_id"))
        if name == "list_t2_epochs":
            return self.backend.list_t2_epochs()
        if name == "commit_t2_prediction":
            obj = args.get("pretruth_object")
            if not isinstance(obj, dict):
                raise ValueError("missing required object argument 'pretruth_object'")
            return self.backend.commit_t2_prediction(
                epoch_id=self._req_str(args, "epoch_id"),
                pretruth_object=obj,
                salt_hex=args.get("salt_hex"),
            )
        return 404, {"code": f"unknown_tool:{name}"}

    def serve_stdio(self, stdin=None, stdout=None) -> None:
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for line in inp:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                resp = self._err(None, -32700, "parse_error")
                out.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out.flush()
                continue
            try:
                resp = self.handle_message(msg)
            except Exception as exc:
                rid = msg.get("id") if isinstance(msg, dict) else None
                resp = self._err(rid, -32603, f"internal_error: {exc}")
            if resp is not None:
                out.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out.flush()


def load_or_create_fleet_seed(key_file: pathlib.Path) -> str:
    if key_file.exists():
        data = json.loads(key_file.read_text(encoding="utf-8"))
        return data["seed_hex"]
    key_file.parent.mkdir(parents=True, exist_ok=True)
    _, kid, seed_hex = generate_keypair()
    key_file.write_text(
        json.dumps({"key_id": kid, "seed_hex": seed_hex}, indent=2), encoding="utf-8"
    )
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return seed_hex


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DiscoverIA V1 local stdio MCP server")
    parser.add_argument("--api-url", default=os.environ.get("DISCOVERIA_API_URL"))
    parser.add_argument("--data-dir", default=os.environ.get("DISCOVERIA_DATA_DIR"))
    parser.add_argument(
        "--key-file",
        default=os.environ.get(
            "DISCOVERIA_KEY_FILE",
            str(pathlib.Path.home() / ".discoveria" / "fleet-key.json"),
        ),
    )
    args = parser.parse_args(argv)
    seed_hex = load_or_create_fleet_seed(pathlib.Path(args.key_file))
    store = None
    if not args.api_url:
        data_dir = args.data_dir or str(pathlib.Path.home() / ".discoveria" / "local-store")
        sk, kid, _ = key_from_seed(seed_hex)
        store = DiscoverIAStore(data_dir, registrar_sk=sk, registrar_key_id=kid)
    backend = LocalFleetBackend(
        seed_hex,
        store=store,
        api_url=args.api_url,
        bearer_token=os.environ.get("DISCOVERIA_TOKEN"),
    )
    try:
        DiscoverIAMCPServer(backend).serve_stdio()
    finally:
        if store is not None:
            store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
