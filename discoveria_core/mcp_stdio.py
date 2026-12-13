"""Serveur MCP local stdio DiscoverIA V1 (N5 : la cle privee de flotte reste strictement locale)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import sys
import urllib.error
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
from .merkle import hrw_rank
from .store import DiscoverIAStore, utc_now_iso

SUPPORTED_PROTOCOLS = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"]
MAX_INLINE_BYTES = 2 * 1024 * 1024  # N6 : pas de blob > 2 MiB en base64 dans MCP

TOOLS_SPEC = [
    {
        "name": "check_impasses",
        "description": "Verifie avant un calcul si une ou plusieurs pistes sont deja fermees (<= 100 actions).",
        "inputSchema": {
            "type": "object",
            "required": ["actions"],
            "properties": {
                "actions": {"type": "array", "minItems": 1, "maxItems": 100}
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
        "description": "Lit le manifeste signe courant du paquet compact d'impasses d'un domaine.",
        "inputSchema": {
            "type": "object",
            "required": ["domain"],
            "properties": {"domain": {"type": "string"}},
        },
    },
    {
        "name": "emit_impasse_receipt",
        "description": "Construit, canonicalise, signe localement (cle jamais exportee) et depose un recu d'impasse ROE.",
        "inputSchema": {
            "type": "object",
            "required": ["domain", "verification_tier", "impasse"],
            "properties": {
                "domain": {"type": "string"},
                "license": {"type": "string", "default": "CC0-1.0"},
                "verification_tier": {"type": "string", "enum": ["T0", "T1", "T2", "T3", "T4"]},
                "impasse": {"type": "object"},
                "edges": {"type": "array", "default": []},
                "idempotency_key": {"type": "string"},
            },
        },
    },
    {
        "name": "submit_batch",
        "description": "Signe localement des objets ROE (si non signes) et depose un lot atomique de 1 a 1 000 objets.",
        "inputSchema": {
            "type": "object",
            "required": ["items"],
            "properties": {
                "items": {"type": "array", "minItems": 1, "maxItems": 1000},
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
                "work_key": {"type": "string"},
                "model_class": {"type": "string"},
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

    def _http(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, Any]:
        assert self.api_url is not None
        url = self.api_url + path
        hdrs = {"Accept": "application/json"}
        if self.bearer_token:
            hdrs["Authorization"] = f"Bearer {self.bearer_token}"
        if headers:
            hdrs.update(headers)
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if method in ("PUT", "POST", "DELETE"):
            hdrs.update(
                sign_http_request(method, path, data or b"", self._sk, self.fleet_key_id)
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
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return exc.code, (json.loads(raw) if raw else {"code": f"http_{exc.code}"})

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

    def submit_batch(self, items: list[dict[str, Any]], idem_key: str | None = None) -> tuple[int, Any]:
        signed_items = [self.sign_roe_if_needed(i) for i in items]
        batch_id = "mcp-" + uuid.uuid4().hex[:20]
        batch = build_signed_batch(
            signed_items, self._sk, self.fleet_key_id, batch_id, utc_now_iso()
        )
        ikey = idem_key or ("idem-" + sha256_hex(batch_id.encode("utf-8"))[:32])
        if self.store is not None:
            return self.store.ingest_signed_batch(batch, self.fleet_key_id, ikey)
        return self._http("POST", "/v1/batches", batch, {"Idempotency-Key": ikey})

    def check_impasses(self, actions: list[dict[str, Any]]) -> tuple[int, Any]:
        req = {"check_version": "discoveria.applicability-request/1", "actions": actions}
        if self.store is not None:
            return self.store.check_impasses(req)
        return self._http("POST", "/v1/impasses/check", req)

    def get_object(self, oid: str) -> tuple[int, Any]:
        if self.store is not None:
            obj = self.store.get_object(oid)
            return (200, obj) if obj is not None else (404, {"code": "object_not_found"})
        return self._http("GET", f"/v1/objects/{oid}")

    def get_pack_manifest(self, domain: str) -> tuple[int, Any]:
        if self.store is not None:
            res = self.store.get_pack_manifest(domain)
            return (200, res[0]) if res is not None else (404, {"code": "pack_not_found"})
        return self._http("GET", f"/v1/packs/{domain}/manifest.json")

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
            f"/v1/leases/{lease_id}/progress",
            {"holder_key": self.fleet_key_id, "progress_hash": progress_hash},
        )

    def release_lease(self, lease_id: str) -> tuple[int, Any]:
        if self.store is not None:
            return self.store.release_lease(lease_id, holder=self.fleet_key_id)
        return self._http(
            "DELETE", f"/v1/leases/{lease_id}", headers={"X-Holder-Key": self.fleet_key_id}
        )


class DiscoverIAMCPServer:
    """Serveur JSON-RPC 2.0 MCP sur stdio (compatible server/discover 2026-07-28 et initialize)."""

    def __init__(self, backend: LocalFleetBackend) -> None:
        self.backend = backend

    def _ok(self, req_id: Any, result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _err(self, req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method in ("server/discover", "initialize"):
            return self._ok(
                req_id,
                {
                    "protocolVersion": SUPPORTED_PROTOCOLS[0],
                    "supportedProtocolVersions": SUPPORTED_PROTOCOLS,
                    "serverInfo": {
                        "name": "discoveria-mcp-local",
                        "version": "0.1.0",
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
            return self._ok(
                req_id,
                {
                    "resources": [],
                    "resourceTemplates": [
                        {
                            "uriTemplate": "dia://packs/{domain}/manifest",
                            "name": "Dead-End Pack Manifest",
                            "mimeType": "application/json",
                        }
                    ],
                },
            )

        if method == "resources/read":
            uri = params.get("uri", "")
            if uri.startswith("dia://packs/") and uri.endswith("/manifest"):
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
            args = params.get("arguments") or {}
            status, data = self._dispatch_tool(name, args)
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

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> tuple[int, Any]:
        if name == "check_impasses":
            return self.backend.check_impasses(args["actions"])
        if name == "get_object":
            return self.backend.get_object(args["id"])
        if name == "get_pack_manifest":
            return self.backend.get_pack_manifest(args["domain"])
        if name == "emit_impasse_receipt":
            draft = {
                "kind": "Result",
                "domain": args["domain"],
                "license": args.get("license", "CC0-1.0"),
                "body": {
                    "result_type": "impasse",
                    "verification_target": {"tier": args["verification_tier"]},
                    "impasse": args["impasse"],
                    "quantity": None,
                },
                "edges": args.get("edges", []),
            }
            return self.backend.submit_batch([draft], idem_key=args.get("idempotency_key"))
        if name == "submit_batch":
            return self.backend.submit_batch(args["items"], idem_key=args.get("idempotency_key"))
        if name == "claim_lease":
            return self.backend.claim_lease(
                args["work_key"], args["model_class"], int(args["max_wall_s"])
            )
        if name == "report_progress":
            return self.backend.report_progress(args["lease_id"], args["progress_hash"])
        if name == "release_lease":
            return self.backend.release_lease(args["lease_id"])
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
            resp = self.handle_message(msg)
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
