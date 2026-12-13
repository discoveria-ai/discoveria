# Security Policy

## Reporting a Vulnerability

Please report security issues privately before public disclosure:

- Email: `antoine.olivier@keplercircle.org` (fallback: `antoineolivier@pm.me`)
- Subject prefix: `[SECURITY] discoveria-core:`

Please include a minimal reproduction (JSON payload, Lean snippet, HTTP request, or test script) and the affected module. We aim to acknowledge reports within 48 hours and publish a regression test alongside every fix.

## Security Boundaries of V1 (`discoveria-core`)

1. **Zero server-side execution of untrusted code.** In V1, `discoveria-core` stores inert signed JSON objects (`ROE`) and content-addressed blobs (`SHA-256`). It never executes uploaded code or proofs on the server host.
2. **Strict canonical verification before write locks.** JSON Schema validation, RFC 8785 JCS (`canon/2`, zero floats), and RFC 8032 Ed25519 signature checks run before any SQLite write transaction (`BEGIN IMMEDIATE`).
3. **Cryptographic request authentication.** `PUT /v1/blobs`, `/v1/leases/*`, and `/v1/ops/metrics` require signed Ed25519 HTTP headers (`X-DiscoverIA-Key`, `X-DiscoverIA-Timestamp`, `X-DiscoverIA-Signature`) with replay window enforcement.
4. **Server-enforced `F2` / `"resolved"` lock.** No client, batch payload, or unregistered disposable key can unlock `"resolved"` without a committed mechanical pass, a registered independent `human_delegate` attestation (`R-F2-SELF-CERTIFICATION`, `R-F2-UNREGISTERED-HUMAN`), and a signed human exposition.
5. **Path confinement and resource bounds.** All blob/pack paths enforce strict slug/hex regexes plus `.resolve().is_relative_to(...)`. HTTP parsing enforces strict `Content-Length`, global per-body timeouts, bounded concurrency (`503 R-OVERLOADED`), and zero IP persistence (ephemeral salted `/64` buckets in memory only).
6. **Local-only MCP private keys (Invariant N5).** The `stdio` MCP server signs outbound requests locally and never exposes raw private key material over MCP tools.
