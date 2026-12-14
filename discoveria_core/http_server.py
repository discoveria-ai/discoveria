"""Serveur HTTP REST V1 durci DiscoverIA (auth Ed25519, delai global, garde Content-Length, fils bornes, admission L0..L3, verrou F2)."""

from __future__ import annotations

import json
import re
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .admission import AdmissionPolicy, WriteLevel
from .canon import sha256_hex, verify_batch_envelope, verify_http_request
from .fidelity_gate import check_lean_statement_fidelity
from .store import DiscoverIAStore

MAX_BATCH_BYTES = 4 * 1024 * 1024
MAX_BLOB_BYTES = 32 * 1024 * 1024
DEFAULT_SOCKET_TIMEOUT = 10.0
DEFAULT_MAX_CONCURRENT = 128
MAX_KEEPALIVE_REQUESTS = 100

BAD_RAW_PATH_RE = re.compile(r"%2[fF]|%5[cC]|%00|\\")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'",
}

VALID_POST_PREFIXES = (
    "/v1/batches",
    "/v1/impasses/check",
    "/v1/fidelity/check",
    "/v1/leases",
    "/v1/propositions/",
    "/v1/ops/",
    "/v1/t2/",
)


def _problem(status: int, code: str, detail: str = "", extra: dict[str, Any] | None = None) -> bytes:
    body: dict[str, Any] = {
        "type": f"https://discoveria.ai/problems/{code}",
        "title": code,
        "status": status,
        "code": code,
    }
    if detail:
        body["detail"] = detail
    if extra:
        body.update(extra)
    return json.dumps(body, ensure_ascii=False).encode("utf-8")


def _safe_route_path(raw_url: str) -> tuple[str | None, str | None]:
    """Rejette toute tentative de traversee ou separateur encode (%2f/%5c/%00/..)."""
    parsed = urllib.parse.urlsplit(raw_url)
    raw_path = parsed.path
    if BAD_RAW_PATH_RE.search(raw_path):
        return None, "invalid_path"
    segs = raw_path.split("/")
    decoded_segs: list[str] = []
    for seg in segs:
        dec = urllib.parse.unquote(seg)
        if dec in ("..", ".") or "/" in dec or "\\" in dec or "\x00" in dec:
            return None, "invalid_path"
        decoded_segs.append(dec)
    return "/".join(decoded_segs), None


class HardenedHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer durci : daemon_threads, timeout global, concurrence bornee, fermeture SQLite par thread."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        *,
        store: DiscoverIAStore,
        socket_timeout: float = DEFAULT_SOCKET_TIMEOUT,
        max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT,
        admission: AdmissionPolicy | None = None,
    ) -> None:
        self.store = store
        self.socket_timeout = float(socket_timeout)
        self.max_concurrent_requests = max(1, int(max_concurrent_requests))
        self.admission = admission
        self._sem = threading.BoundedSemaphore(self.max_concurrent_requests)
        self._reject_sem = threading.BoundedSemaphore(16)
        super().__init__(server_address, RequestHandlerClass)

    def _reject_overloaded(self, request: Any) -> None:
        payload = _problem(503, "R-OVERLOADED", "Too many concurrent requests.")
        raw = (
            b"HTTP/1.1 503 Service Unavailable\r\n"
            b"Content-Type: application/problem+json; charset=utf-8\r\n"
            b"Retry-After: 2\r\n"
            b"X-Content-Type-Options: nosniff\r\n"
            b"Content-Security-Policy: default-src 'none'\r\n"
            b"Connection: close\r\n"
            + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
            + payload
        )
        try:
            # Draine les octets deja recus sans bloquer pour eviter un TCP RST Windows qui detruirait la reponse 503
            request.setblocking(False)
            try:
                request.recv(4096)
            except (BlockingIOError, OSError):
                pass
            request.settimeout(0.25)
            request.sendall(raw)
            try:
                request.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            try:
                request.settimeout(0.03)
                request.recv(64)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            self.shutdown_request(request)
            self._reject_sem.release()
            if self.admission is not None:
                self.admission.record_request(
                    status=503, latency_ms=0.0, rejection_code="R-OVERLOADED"
                )

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._sem.acquire(blocking=False):
            if self._reject_sem.acquire(blocking=False):
                t = threading.Thread(target=self._reject_overloaded, args=(request,), daemon=True)
                t.start()
            else:
                self.shutdown_request(request)
                if self.admission is not None:
                    self.admission.record_request(
                        status=503, latency_ms=0.0, rejection_code="R-OVERLOADED"
                    )
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.store.close_thread_connection()
            self._sem.release()


def make_handler(
    store: DiscoverIAStore,
    admission: AdmissionPolicy | None = None,
    socket_timeout: float = DEFAULT_SOCKET_TIMEOUT,
):
    class DiscoverIAHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            self.request.settimeout(socket_timeout)
            self._conn_started = time.monotonic()
            self._max_conn_s = max(socket_timeout * 6.0, 5.0)
            self._req_count = 0
            super().setup()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def log_error(self, format: str, *args: Any) -> None:  # noqa: A002
            if format.startswith("Request timed out") and not getattr(self, "_response_sent", False):
                # Sur une connexion keep-alive inactive entre deux requetes, fermer silencieusement sans faux 408
                if getattr(self, "_req_count", 0) > 1 and not getattr(self, "raw_requestline", b""):
                    self.close_connection = True
                    return
                if not hasattr(self, "request_version"):
                    self.request_version = "HTTP/1.1"
                if not hasattr(self, "command"):
                    self.command = "GET"
                self.close_connection = True
                self._send_problem(408, "request_timeout", "Connection timed out.", close=True)

        def handle_one_request(self) -> None:
            self._req_count = getattr(self, "_req_count", 0) + 1
            if (
                self._req_count > MAX_KEEPALIVE_REQUESTS
                or (time.monotonic() - getattr(self, "_conn_started", time.monotonic()))
                > getattr(self, "_max_conn_s", 60.0)
            ):
                self.close_connection = True
                return
            self._t0 = time.perf_counter()
            self._response_sent = False
            self._last_status = 200
            self._last_code: str | None = None
            self._last_is_write = False
            self._last_key_id: str | None = None
            self.raw_requestline = b""
            try:
                super().handle_one_request()
            except (socket.timeout, TimeoutError):
                self.close_connection = True
                if not self._response_sent and (self._req_count == 1 or bool(self.raw_requestline)):
                    if not hasattr(self, "request_version"):
                        self.request_version = "HTTP/1.1"
                    if not hasattr(self, "command"):
                        self.command = "GET"
                    self._send_problem(408, "request_timeout", "Connection timed out.", close=True)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.close_connection = True
            except Exception:
                self.close_connection = True
                if not self._response_sent:
                    if not hasattr(self, "request_version"):
                        self.request_version = "HTTP/1.1"
                    if not hasattr(self, "command"):
                        self.command = "GET"
                    self._send_problem(500, "internal_error", "Unexpected server error.", close=True)

        def _client_ip(self) -> str:
            peer = self.client_address[0] if self.client_address else "127.0.0.1"
            if (
                admission is not None
                and admission.trust_proxy_headers
                and peer in admission.trusted_proxies
            ):
                if admission.proxy_header == "CF-Connecting-IP":
                    cf = self.headers.get("CF-Connecting-IP")
                    if cf:
                        return cf.strip()
                    return peer
                xff_all = self.headers.get_all("X-Forwarded-For") or []
                if xff_all:
                    # Joint tous les en-tetes X-Forwarded-For et prend la valeur la plus a droite (ajoutee par le proxy)
                    parts = [p.strip() for hdr in xff_all for p in hdr.split(",") if p.strip()]
                    if parts:
                        return parts[-1]
            return peer

        def _verify_signed_http(self, path: str, body: bytes) -> tuple[str | None, str | None]:
            key_id = (self.headers.get("X-DiscoverIA-Key") or "").strip()
            ts_iso = (self.headers.get("X-DiscoverIA-Timestamp") or "").strip()
            sig_b64 = (self.headers.get("X-DiscoverIA-Signature") or "").strip()
            ok, code = verify_http_request(
                self.command,
                path,
                body,
                key_id=key_id,
                ts_iso=ts_iso,
                sig_b64=sig_b64,
            )
            if not ok:
                return None, code or "auth_signature_invalid"
            return key_id, None

        def _send_bytes(
            self,
            status: int,
            payload: bytes,
            content_type: str = "application/json; charset=utf-8",
            extra_headers: dict[str, str] | None = None,
            *,
            close: bool = False,
            rejection_code: str | None = None,
        ) -> None:
            self._response_sent = True
            self._last_status = status
            if rejection_code:
                self._last_code = rejection_code
            if close:
                self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            for sk, sv in SECURITY_HEADERS.items():
                self.send_header(sk, sv)
            if close:
                self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            try:
                self.end_headers()
                if payload and getattr(self, "command", "GET") != "HEAD":
                    self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                self.close_connection = True
            if admission is not None:
                admission.record_request(
                    status=status,
                    latency_ms=(time.perf_counter() - getattr(self, "_t0", time.perf_counter())) * 1000.0,
                    rejection_code=rejection_code,
                    is_write=getattr(self, "_last_is_write", False),
                    key_id=getattr(self, "_last_key_id", None),
                )

        def _send_json(
            self,
            status: int,
            obj: Any,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, raw, "application/json; charset=utf-8", extra_headers)

        def _send_problem(
            self,
            status: int,
            code: str,
            detail: str = "",
            *,
            retry_after: int | None = None,
            extra: dict[str, Any] | None = None,
            close: bool = False,
        ) -> None:
            hdrs: dict[str, str] = {}
            if retry_after is not None:
                hdrs["Retry-After"] = str(max(1, int(retry_after)))
            self._send_bytes(
                status,
                _problem(status, code, detail, extra=extra),
                "application/problem+json; charset=utf-8",
                hdrs or None,
                close=close or status in (400, 408, 411, 413, 500),
                rejection_code=code,
            )

        def _read_body(self, max_bytes: int, *, require_length: bool = False) -> bytes | None:
            if "Transfer-Encoding" in self.headers:
                self._send_problem(
                    411, "chunked_not_supported", "Explicit Content-Length required.", close=True
                )
                return None

            all_lens = self.headers.get_all("Content-Length")
            if not all_lens:
                if require_length:
                    self._send_problem(
                        411, "content_length_required", "Content-Length header is required.", close=True
                    )
                    return None
                return b""
            if len(all_lens) > 1:
                self._send_problem(
                    400, "duplicate_content_length", "Multiple Content-Length headers.", close=True
                )
                return None

            raw_len = all_lens[0]
            if not raw_len or not raw_len.isascii() or not raw_len.isdigit():
                self._send_problem(
                    400, "invalid_content_length", "Content-Length must be a non-negative integer.", close=True
                )
                return None

            length = int(raw_len)
            if length > max_bytes:
                self._send_problem(
                    413, "payload_too_large", f"limit={max_bytes}", close=True
                )
                return None
            if length == 0:
                return b""

            chunks: list[bytes] = []
            remaining = length
            deadline = time.monotonic() + socket_timeout
            try:
                while remaining > 0:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise TimeoutError("body_deadline_exceeded")
                    self.request.settimeout(left)
                    chunk = self.rfile.read1(min(remaining, 65536))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
            except (socket.timeout, TimeoutError):
                self._send_problem(408, "request_timeout", "Body read timed out.", close=True)
                return None
            finally:
                try:
                    self.request.settimeout(socket_timeout)
                except OSError:
                    pass

            data = b"".join(chunks)
            if len(data) < length:
                self._send_problem(
                    400, "incomplete_body", f"expected={length} received={len(data)}", close=True
                )
                return None
            return data

        def _principal(self) -> str:
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                return "bearer:" + sha256_hex(auth[7:].encode("utf-8"))[:16]
            return "anon"

        def do_GET(self) -> None:  # noqa: N802
            path, perr = _safe_route_path(self.path)
            if perr or path is None:
                self._send_problem(400, "invalid_path", close=True)
                return

            if path == "/healthz":
                wl = (
                    admission.get_write_level().value
                    if admission is not None
                    else WriteLevel.L0.value
                )
                self._send_json(200, {"status": "ok", "version": "discoveria.v1", "write_level": wl})
                return

            if path == "/v1/ops/metrics":
                if admission is None:
                    self._send_problem(404, "metrics_disabled")
                    return
                key_id, auth_err = self._verify_signed_http(path, b"")
                if auth_err or not key_id:
                    self._send_problem(403, "R-AUTH-REQUIRED", f"Signed founder request required ({auth_err}).")
                    return
                if not admission.is_founder(key_id):
                    self._send_problem(403, "R-FOUNDER-REQUIRED", "Founder key required for metrics.")
                    return
                self._send_json(200, admission.metrics_snapshot(store))
                return

            if path.startswith("/v1/propositions/") and path.endswith("/status"):
                prop_id = path[len("/v1/propositions/") : -len("/status")]
                st = store.compute_proposition_status(prop_id)
                if st is None:
                    self._send_problem(404, "object_not_found")
                    return
                self._send_json(200, st)
                return

            if path.startswith("/v1/objects/"):
                oid = path[len("/v1/objects/") :]
                obj = store.get_object(oid)
                if obj is None:
                    self._send_problem(404, "object_not_found")
                    return
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                etag = f'"sha256:{sha256_hex(raw)}"'
                if self.headers.get("If-None-Match") == etag:
                    self._send_bytes(304, b"", extra_headers={"ETag": etag})
                    return
                self._send_bytes(
                    200,
                    raw,
                    extra_headers={
                        "ETag": etag,
                        "Cache-Control": "public, max-age=31536000, immutable",
                    },
                )
                return

            if path.startswith("/v1/blobs/sha256/"):
                hex_d = path[len("/v1/blobs/sha256/") :]
                data = store.get_blob(hex_d)
                if data is None:
                    self._send_problem(404, "blob_not_found")
                    return
                self._send_bytes(
                    200,
                    data,
                    "application/octet-stream",
                    extra_headers={
                        "ETag": f'"sha256:{hex_d}"',
                        "Cache-Control": "public, max-age=31536000, immutable",
                    },
                )
                return

            if path.startswith("/v1/packs/"):
                parts = path[len("/v1/packs/") :].split("/")
                if len(parts) == 2 and parts[1] == "manifest.json":
                    res = store.get_pack_manifest(parts[0])
                    if res is None:
                        self._send_problem(404, "pack_not_found")
                        return
                    _, raw = res
                    etag = f'"sha256:{sha256_hex(raw)}"'
                    if self.headers.get("If-None-Match") == etag:
                        self._send_bytes(304, b"", extra_headers={"ETag": etag})
                        return
                    self._send_bytes(200, raw, extra_headers={"ETag": etag})
                    return
                if len(parts) >= 3 and parts[1].startswith("g"):
                    domain, gen_seg = parts[0], parts[1]
                    rel = "/".join(parts[2:])
                    data = store.get_pack_asset(domain, gen_seg, rel)
                    if data is None:
                        self._send_problem(404, "pack_asset_not_found")
                        return
                    ctype = (
                        "application/x-ndjson"
                        if rel.endswith(".ndjson")
                        else "application/octet-stream"
                    )
                    self._send_bytes(
                        200,
                        data,
                        ctype,
                        extra_headers={
                            "ETag": f'"sha256:{sha256_hex(data)}"',
                            "Cache-Control": "public, max-age=31536000, immutable",
                        },
                    )
                    return

            if path == "/v1/domains":
                self._send_json(200, {"domains": store.list_domains()})
                return

            if path == "/v1/propositions":
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                dom = qs.get("domain", [None])[0]
                q = qs.get("q", [None])[0]
                try:
                    lim = int(qs.get("limit", ["50"])[0])
                except ValueError:
                    lim = 50
                self._send_json(200, {"propositions": store.list_propositions(domain=dom, query=q, limit=lim)})
                return

            if path == "/v1/impasses":
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                dom = qs.get("domain", [None])[0]
                sh = qs.get("statement_hash", [None])[0]
                pid = qs.get("proposition_id", [None])[0]
                try:
                    lim = int(qs.get("limit", ["50"])[0])
                except ValueError:
                    lim = 50
                self._send_json(
                    200,
                    {"impasses": store.list_impasses(domain=dom, statement_hash=sh, proposition_id=pid, limit=lim)},
                )
                return

            if path == "/v1/t2/epochs":
                self._send_json(200, {"epochs": store.list_t2_epochs()})
                return

            if path.startswith("/v1/t2/epochs/"):
                eid = path[len("/v1/t2/epochs/") :]
                ep = store.get_t2_epoch(eid)
                if ep is None:
                    self._send_problem(404, "R-T2-EPOCH-NOT-FOUND")
                    return
                self._send_json(200, ep)
                return

            if path.startswith("/v1/t2/commitments/"):
                rest = path[len("/v1/t2/commitments/") :]
                if rest.endswith("/proof"):
                    sid = rest[: -len("/proof")]
                    proof = store.get_t2_merkle_proof(sid)
                    if proof is None:
                        self._send_problem(404, "R-T2-PROOF-NOT-FOUND")
                        return
                    self._send_json(200, proof)
                    return
                rec = store.get_t2_commitment_public(rest)
                if rec is None:
                    self._send_problem(404, "R-T2-SUBMISSION-NOT-FOUND")
                    return
                self._send_json(200, rec)
                return

            self._send_problem(404, "not_found")

        def do_PUT(self) -> None:  # noqa: N802
            path, perr = _safe_route_path(self.path)
            if perr or path is None:
                self._send_problem(400, "invalid_path", close=True)
                return
            if not path.startswith("/v1/blobs/sha256/"):
                self._send_problem(404, "not_found", close=True)
                return

            self._last_is_write = True
            if admission is not None:
                st_p, code_p, det_p, ra_p = admission.check_pre_auth_write(
                    client_ip=self._client_ip()
                )
                if st_p != 200:
                    self._send_problem(st_p, code_p, det_p, retry_after=ra_p, close=True)
                    return

            hex_d = path[len("/v1/blobs/sha256/") :]
            body = self._read_body(MAX_BLOB_BYTES, require_length=True)
            if body is None:
                return

            if admission is not None:
                key_id, auth_err = self._verify_signed_http(path, body)
                if auth_err or not key_id:
                    self._send_problem(
                        403, "R-AUTH-REQUIRED", f"Signed request required for PUT blob ({auth_err})."
                    )
                    return
                self._last_key_id = key_id
                st_a, code_a, det_a, ra_a = admission.check_authenticated_write(
                    key_id=key_id, incoming_items=1, incoming_open_items=0
                )
                if st_a != 200:
                    self._send_problem(st_a, code_a, det_a, retry_after=ra_a)
                    return

            status, resp = store.put_blob(hex_d, body)
            if status >= 400:
                self._send_problem(status, resp.get("code", "blob_error"))
            else:
                self._send_json(status, resp)

        def do_POST(self) -> None:  # noqa: N802
            path, perr = _safe_route_path(self.path)
            if perr or path is None:
                self._send_problem(400, "invalid_path", close=True)
                return

            is_batch = path == "/v1/batches"
            is_check = path == "/v1/impasses/check"
            is_fidelity_check = path == "/v1/fidelity/check"
            is_resolve = path.startswith("/v1/propositions/") and path.endswith("/resolve")
            is_lease_claim = path == "/v1/leases"
            is_lease_prog = path.startswith("/v1/leases/") and path.endswith("/progress")
            is_ops_level = path == "/v1/ops/write-level"
            is_t2_epoch_create = path == "/v1/t2/epochs"
            is_t2_commit = path.startswith("/v1/t2/epochs/") and path.endswith("/commit")
            is_t2_reveal = path.startswith("/v1/t2/epochs/") and path.endswith("/reveal")
            is_t2_abort = path.startswith("/v1/t2/epochs/") and path.endswith("/abort-targets")
            is_t2_seal = path.startswith("/v1/t2/epochs/") and path.endswith("/merkle-seal")

            if not (
                is_batch
                or is_check
                or is_fidelity_check
                or is_resolve
                or is_lease_claim
                or is_lease_prog
                or is_ops_level
                or is_t2_epoch_create
                or is_t2_commit
                or is_t2_reveal
                or is_t2_abort
                or is_t2_seal
            ):
                self._send_problem(404, "not_found", close=True)
                return

            if is_t2_epoch_create or is_t2_reveal or is_t2_abort or is_t2_seal:
                body = self._read_body(MAX_BATCH_BYTES)
                if body is None:
                    return
                if admission is not None:
                    key_id, auth_err = self._verify_signed_http(path, body)
                    if auth_err or not key_id:
                        self._send_problem(
                            403, "R-AUTH-REQUIRED", f"Signed founder request required ({auth_err})."
                        )
                        return
                    if not admission.is_founder(key_id):
                        self._send_problem(
                            403, "R-FOUNDER-REQUIRED", "Founder key required for T2 epoch control."
                        )
                        return
                try:
                    payload = json.loads(body.decode("utf-8")) if body else {}
                except Exception:
                    self._send_problem(422, "invalid_json")
                    return
                if not isinstance(payload, dict):
                    self._send_problem(422, "invalid_json")
                    return
                if is_t2_epoch_create:
                    status, resp = store.register_t2_epoch(
                        epoch_id=str(payload.get("epoch_id", "")),
                        stream_id=str(payload.get("stream_id", "")),
                        manifest_uri=str(payload.get("manifest_uri", "")),
                        manifest_sha256=str(payload.get("manifest_sha256", "")),
                        commit_lock_utc=str(payload.get("commit_lock_utc", "")),
                        reveal_deadline_utc=str(payload.get("reveal_deadline_utc", "")),
                        truth_not_before_utc=str(payload.get("truth_not_before_utc", "")),
                        metadata=payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {},
                    )
                elif is_t2_reveal:
                    eid = path[len("/v1/t2/epochs/") : -len("/reveal")]
                    # Toujours l'horloge UTC serveur reelle : jamais d'override client `now_utc`.
                    status, resp = store.reveal_t2_epoch(eid)
                elif is_t2_abort:
                    eid = path[len("/v1/t2/epochs/") : -len("/abort-targets")]
                    targets = payload.get("leaked_targets")
                    if not isinstance(targets, list):
                        self._send_problem(422, "R-T2-INVALID-PAYLOAD", "leaked_targets must be a list")
                        return
                    status, resp = store.abort_t2_targets(
                        eid, targets, reason=str(payload.get("reason", "LEAKED_PRELOCK"))
                    )
                else:
                    eid = path[len("/v1/t2/epochs/") : -len("/merkle-seal")]
                    status, resp = store.seal_t2_merkle_batch(eid)
                if status >= 400:
                    self._send_problem(status, resp.get("code", "t2_error"), resp.get("detail", ""))
                else:
                    self._send_json(status, resp)
                return

            if is_ops_level:
                if admission is None:
                    self._send_problem(404, "ops_disabled")
                    return
                body = self._read_body(4096)
                if body is None:
                    return
                key_id, auth_err = self._verify_signed_http(path, body)
                if auth_err or not key_id:
                    self._send_problem(
                        403,
                        "R-AUTH-REQUIRED",
                        f"Signed founder request required ({auth_err}).",
                    )
                    return
                if not admission.is_founder(key_id):
                    self._send_problem(
                        403,
                        "R-FOUNDER-REQUIRED",
                        "Founder key required to change write_level.",
                    )
                    return
                try:
                    payload = json.loads(body.decode("utf-8")) if body else {}
                except Exception:
                    self._send_problem(422, "invalid_json")
                    return
                if not isinstance(payload, dict):
                    self._send_problem(422, "invalid_json")
                    return
                raw_level = payload.get("level")
                raw_reason = payload.get("reason", "")
                if not isinstance(raw_level, str) or raw_level not in ("L0", "L1", "L2", "L3"):
                    self._send_problem(422, "invalid_write_level", "level must be one of L0, L1, L2, L3.")
                    return
                if not isinstance(raw_reason, str) or len(raw_reason) > 200:
                    self._send_problem(422, "invalid_reason", "reason must be a string <= 200 chars.")
                    return
                rec = admission.set_write_level(raw_level, actor=key_id, reason=raw_reason)
                self._send_json(200, rec)
                return

            # Controle pre-corps (evite de lire 4 Mio quand L3 ou /64 bloque deja ; ferme la connexion pour zero desync)
            if admission is not None:
                if is_batch or is_lease_claim or is_lease_prog or is_t2_commit:
                    self._last_is_write = True
                    st_p, code_p, det_p, ra_p = admission.check_pre_auth_write(
                        client_ip=self._client_ip()
                    )
                    if st_p != 200:
                        self._send_problem(st_p, code_p, det_p, retry_after=ra_p, close=True)
                        return
                elif is_check or is_resolve or is_fidelity_check:
                    st_t, code_t, det_t, ra_t = admission.check_trial_read(
                        client_ip=self._client_ip()
                    )
                    if st_t != 200:
                        self._send_problem(st_t, code_t, det_t, retry_after=ra_t, close=True)
                        return

            body = self._read_body(MAX_BATCH_BYTES)
            if body is None:
                return
            try:
                payload = json.loads(body.decode("utf-8")) if body else {}
            except Exception:
                self._send_problem(422, "invalid_json")
                return
            if not isinstance(payload, dict):
                self._send_problem(422, "invalid_json")
                return

            if is_t2_commit:
                eid = path[len("/v1/t2/epochs/") : -len("/commit")]
                pretruth = payload.get("pretruth_object")
                salt_hex = payload.get("salt_hex")
                exp_commit = payload.get("commitment_hex")
                if not isinstance(pretruth, dict) or not isinstance(salt_hex, str):
                    self._send_problem(422, "R-T2-INVALID-PAYLOAD", "pretruth_object and salt_hex required")
                    return
                if admission is not None:
                    key_id, auth_err = self._verify_signed_http(path, body)
                    if auth_err or not key_id:
                        self._send_problem(
                            403, "R-AUTH-REQUIRED", f"Signed invited key required ({auth_err})."
                        )
                        return
                    if pretruth.get("agent_id") != key_id:
                        self._send_problem(
                            403, "R-AUTH-REQUIRED", "pretruth_object.agent_id must match signed key."
                        )
                        return
                    self._last_key_id = key_id
                    st_a, code_a, det_a, ra_a = admission.check_authenticated_write(
                        key_id=key_id, incoming_items=1, incoming_open_items=1
                    )
                    if st_a != 200:
                        self._send_problem(st_a, code_a, det_a, retry_after=ra_a)
                        return
                    ep_obj = store.get_t2_epoch(eid)
                    if (
                        ep_obj is not None
                        and admission.domain_allowlist is not None
                        and ep_obj["domain"] not in admission.domain_allowlist
                    ):
                        self._send_problem(403, "R-FAMILLE", f"domain {ep_obj['domain']} not allowed")
                        return
                status, resp = store.commit_t2_escrow(
                    epoch_id=eid,
                    pretruth_object=pretruth,
                    salt_hex=salt_hex,
                    expected_commitment_hex=exp_commit if isinstance(exp_commit, str) else None,
                )
                if status >= 400:
                    self._send_problem(status, resp.get("code", "t2_commit_error"), resp.get("detail", ""))
                else:
                    self._send_json(status, resp)
                return

            if is_batch:
                self._last_is_write = True
                idem = self.headers.get("Idempotency-Key", "")
                if not idem or not (16 <= len(idem) <= 128):
                    self._send_problem(422, "idempotency_key_required")
                    return

                if admission is not None:
                    # Verifie la signature cryptographique de l'enveloppe AVANT de consommer le quota de la cle (anti-DoS B2)
                    ok_env, env_code = verify_batch_envelope(payload)
                    if not ok_env:
                        self._send_problem(422, env_code or "batch_bad_signature")
                        return
                    fleet_key = payload["fleet_key"]
                    self._last_key_id = fleet_key
                    items_raw = payload["items"]
                    domains: list[str] = []
                    open_delta = 0
                    for it in items_raw:
                        if not isinstance(it, dict):
                            continue
                        if isinstance(it.get("domain"), str):
                            domains.append(it["domain"])
                        # Interdit tout relais cross-key (B5) : chaque flotte ne depose que ses propres objets signes
                        if it.get("author_key") != fleet_key:
                            self._send_problem(
                                403,
                                "R-INVITE-REQUIRED",
                                "Batch item author_key must match authenticated fleet_key.",
                            )
                            return
                        if it.get("kind") in ("Proposition", "Result", "Artifact"):
                            open_delta += 1

                    with admission.write_quota_lock:
                        is_replay = store.is_idempotent_replay(fleet_key, idem)
                        st_a, code_a, det_a, ra_a = admission.check_authenticated_write(
                            key_id=fleet_key,
                            incoming_items=len(items_raw),
                            incoming_open_items=open_delta,
                            domains=domains,
                            skip_db_quotas=is_replay,
                        )
                        if st_a != 200:
                            self._send_problem(st_a, code_a, det_a, retry_after=ra_a)
                            return
                        try:
                            status, resp = store.ingest_signed_batch(payload, fleet_key, idem)
                        except Exception as exc:
                            self._send_problem(503, "storage_unavailable", str(exc)[:120])
                            return
                else:
                    principal = (
                        payload.get("fleet_key")
                        if isinstance(payload.get("fleet_key"), str)
                        else self._principal()
                    )
                    try:
                        status, resp = store.ingest_signed_batch(payload, principal, idem)
                    except Exception as exc:
                        self._send_problem(503, "storage_unavailable", str(exc)[:120])
                        return

                if status >= 400:
                    self._send_problem(status, resp.get("code", "batch_rejected"), resp.get("detail", ""))
                else:
                    self._send_json(status, resp)
                return

            if is_fidelity_check:
                lean_src = payload.get("lean_source")
                ref_stmt = payload.get("reference_statement")
                prop_id = payload.get("proposition_id")
                toolchain = payload.get("toolchain_version")
                if not isinstance(lean_src, str) or not lean_src.strip():
                    self._send_problem(422, "R-FIDELITY-INVALID-INPUT", "lean_source (string) is required")
                    return
                if not ref_stmt and isinstance(prop_id, str) and prop_id.strip():
                    pobj = store.get_object(prop_id)
                    if pobj is None or pobj.get("kind") != "Proposition":
                        self._send_problem(404, "object_not_found", f"proposition {prop_id} not found")
                        return
                    ref_stmt = ((pobj.get("body") or {}).get("statement") or {}).get("text")
                if not isinstance(ref_stmt, str) or not ref_stmt.strip():
                    self._send_problem(
                        422,
                        "R-FIDELITY-INVALID-INPUT",
                        "either proposition_id or reference_statement is required",
                    )
                    return
                rep = check_lean_statement_fidelity(
                    lean_src,
                    ref_stmt,
                    toolchain_version=str(toolchain) if toolchain else None,
                )
                self._send_json(200, rep.to_dict())
                return

            if is_check:
                status, resp = store.check_impasses(payload)
                if status >= 400:
                    self._send_problem(status, resp.get("code", "check_invalid"), resp.get("detail", ""))
                else:
                    self._send_json(status, resp)
                return

            if is_resolve:
                prop_id = path[len("/v1/propositions/") : -len("/resolve")]
                status, resp = store.attempt_resolve_proposition(prop_id)
                if status >= 400:
                    self._send_problem(
                        status,
                        resp.get("code", "R-RESOLVED-LOCKED"),
                        "Le statut 'resolved' exige un controle mecanique, une signature humaine F2 independante et une exposition signee.",
                        extra={
                            k: v
                            for k, v in resp.items()
                            if k in ("public_status", "resolved_lock_reasons")
                        },
                    )
                else:
                    self._send_json(status, resp)
                return

            if is_lease_claim:
                required = ("work_key", "shard", "holder_key", "model_class", "max_wall_s")
                if not all(k in payload for k in required):
                    self._send_problem(422, "lease_fields_missing")
                    return
                wk, sh, hk, mc, mws = (
                    payload["work_key"],
                    payload["shard"],
                    payload["holder_key"],
                    payload["model_class"],
                    payload["max_wall_s"],
                )
                if (
                    not all(isinstance(x, str) and x for x in (wk, sh, hk, mc))
                    or isinstance(mws, bool)
                    or not isinstance(mws, int)
                    or not (1 <= mws <= 86400)
                ):
                    self._send_problem(422, "lease_fields_invalid")
                    return
                if admission is not None:
                    key_id, auth_err = self._verify_signed_http(path, body)
                    if auth_err or not key_id or key_id != hk:
                        self._send_problem(
                            403, "R-AUTH-REQUIRED", f"Signed holder_key required ({auth_err or 'holder_mismatch'})."
                        )
                        return
                    self._last_key_id = key_id
                    st_a, code_a, det_a, ra_a = admission.check_authenticated_write(
                        key_id=key_id, incoming_items=0, incoming_open_items=0
                    )
                    if st_a != 200:
                        self._send_problem(st_a, code_a, det_a, retry_after=ra_a)
                        return
                status, resp = store.claim_lease(wk, sh, hk, mc, mws)
                if status >= 400:
                    self._send_problem(status, resp.get("code", "lease_conflict"))
                else:
                    self._send_json(status, resp)
                return

            if is_lease_prog:
                lease_id = path[len("/v1/leases/") : -len("/progress")]
                hk, ph = payload.get("holder_key"), payload.get("progress_hash")
                if not isinstance(hk, str) or not hk or not isinstance(ph, str) or not ph:
                    self._send_problem(422, "progress_fields_missing")
                    return
                if admission is not None:
                    key_id, auth_err = self._verify_signed_http(path, body)
                    if auth_err or not key_id or key_id != hk:
                        self._send_problem(
                            403, "R-AUTH-REQUIRED", f"Signed holder_key required ({auth_err or 'holder_mismatch'})."
                        )
                        return
                    self._last_key_id = key_id
                    st_a, code_a, det_a, ra_a = admission.check_authenticated_write(
                        key_id=key_id, incoming_items=0, incoming_open_items=0
                    )
                    if st_a != 200:
                        self._send_problem(st_a, code_a, det_a, retry_after=ra_a)
                        return
                status, resp = store.report_lease_progress(lease_id, hk, ph)
                if status >= 400:
                    self._send_problem(status, resp.get("code", "lease_progress_error"))
                else:
                    self._send_json(status, resp)
                return

        def do_DELETE(self) -> None:  # noqa: N802
            path, perr = _safe_route_path(self.path)
            if perr or path is None:
                self._send_problem(400, "invalid_path", close=True)
                return
            if not path.startswith("/v1/leases/"):
                self._send_problem(404, "not_found")
                return

            self._last_is_write = True
            lease_id = path[len("/v1/leases/") :]
            if admission is not None:
                st_p, code_p, det_p, ra_p = admission.check_pre_auth_write(
                    client_ip=self._client_ip()
                )
                if st_p != 200:
                    self._send_problem(st_p, code_p, det_p, retry_after=ra_p)
                    return
                key_id, auth_err = self._verify_signed_http(path, b"")
                if auth_err or not key_id:
                    self._send_problem(403, "R-AUTH-REQUIRED", f"Signed holder request required ({auth_err}).")
                    return
                self._last_key_id = key_id
                st_a, code_a, det_a, ra_a = admission.check_authenticated_write(
                    key_id=key_id, incoming_items=0, incoming_open_items=0
                )
                if st_a != 200:
                    self._send_problem(st_a, code_a, det_a, retry_after=ra_a)
                    return
                holder = key_id
            else:
                holder = self.headers.get("X-Holder-Key")

            status, resp = store.release_lease(lease_id, holder=holder)
            if status == 204:
                self._send_bytes(204, b"")
            else:
                self._send_problem(status, resp.get("code", "lease_error"))

    return DiscoverIAHandler


def create_http_server(
    store: DiscoverIAStore,
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    admission: AdmissionPolicy | None = None,
    socket_timeout: float = DEFAULT_SOCKET_TIMEOUT,
    max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT,
) -> HardenedHTTPServer:
    handler_cls = make_handler(store, admission=admission, socket_timeout=socket_timeout)
    return HardenedHTTPServer(
        (host, port),
        handler_cls,
        store=store,
        socket_timeout=socket_timeout,
        max_concurrent_requests=max_concurrent_requests,
        admission=admission,
    )
