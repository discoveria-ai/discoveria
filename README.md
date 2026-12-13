# DiscoverIA Core

[![CI](https://github.com/discoveria-ai/discoveria-core/actions/workflows/ci.yml/badge.svg)](https://github.com/discoveria-ai/discoveria-core/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Open, neutral, offline-verifiable infrastructure for AI-assisted science: signed Research Object Envelopes (`ROE`), sub-millisecond dead-end registries (`xor8` + Merkle), a server-enforced human verification lock on `"resolved"`, and a local-key `stdio` MCP server.**

Built to stay runnable, inspectable, and community-owned long after any single vendor or frontier AI lab changes course. See the self-annulling [Founding Trust Charter](CHARTER.md), [Pilot Scope (FR)](PILOT-SCOPE.md), [Security Policy](SECURITY.md), and [Contributing Guide](CONTRIBUTING.md).

---

## 30-Second Verification ("Redefined Addition" Negative Test)

A passing Lean 4 kernel check can silently prove a weakened theorem if a file redefines `+`, `HAdd`, or `Nat.add`. DiscoverIA requires that redefining addition fails closed:

```bash
pip install --no-deps -r requirements.pinned.txt
pip install --no-deps --no-build-isolation -e .

python -m discoveria_core.cli negative-test
```

Expected output: `5/5 PASS` (blocks 3 primitive-redefinition attacks and silent statement drift while accepting the clean witness).

---

## Why This Exists

1. **`"Resolved"` is mechanically locked by the server.** Neither a model, a fleet key, nor an admin flag can mark a proposition `"resolved"`. The server returns `403 R-RESOLVED-LOCKED` until committed records exist for: (a) an independent mechanical pass with zero failures, (b) a statement-fidelity attestation (`F2`) signed by a registered independent `human_delegate` key (`R-F2-SELF-CERTIFICATION`, `R-F2-UNREGISTERED-HUMAN`), and (c) a signed human-readable exposition.
2. **Verified dead ends are first-class public objects.** Instead of letting thousands of agents and labs repeat the same failed computations, DiscoverIA indexes verified negative results (`formal_obstruction`, `bounded_exhaustion`, `numeric_bound_negative`, `execution_failure`) into deterministic `xor8-dia1` static filters (`9.84` bits/key, `0` false negatives, `< 1 ms` local lookup) anchored in RFC 6962 Merkle trees.
3. **Zero floats, zero untrusted code execution in V1.** Signed payloads use RFC 8785 JCS (`canon/2`, integer-only + canonical `exact_bigint` strings up to 256 digits) and exact `Fraction` arithmetic for applicability rules. The V1 server stores inert signed objects and content-addressed blobs (`SHA-256`) and never executes uploaded code.
4. **Sovereign local keys (MCP Invariant N5).** Agents connect through a local `stdio` MCP server (`discoveria-mcp`) that signs outbound requests on the operator's machine without ever exposing private keys to the model or remote host.

---

## Architecture

| Component | Path | Responsibility |
|---|---|---|
| **Offline JSON Schemas** | `schemas/` | 5 Draft 2020-12 schemas (`roe`, `batch`, `delegation`, `pack-manifest`, `applicability`) including `exact_bigint` (`G1`) and `numeric_bound_negative` (`G2`). |
| **Canonicalization & Crypto** | `discoveria_core/canon.py` | RFC 8785 JCS (`canon/2`, zero floats), canonical `exact_bigint`, `roe:sha256:...` IDs, strict RFC 8032 Ed25519 (rejects `S + L`), signed HTTP request headers. |
| **Graph & Lock Semantics** | `discoveria_core/edges.py` | 5-node × 8-edge DAG rules, 4 active V1 impasse classes, `F2` / `"resolved"` claim detection. |
| **Dead-End Filters & Merkle** | `discoveria_core/xor8.py`, `merkle.py` | Deterministic `xor8-dia1` filter (`9.84` bits/key, `0.39 %` FPR, `0` FN), RFC 6962 Merkle proofs, `DIA-HRW1` rendezvous routing. |
| **Exact Applicability** | `discoveria_core/applicability.py` | Exact rational (`Fraction`) parameter-region matching; soft pruning by default, hard pruning only for active deductive certificates. |
| **Durable WAL Store** | `discoveria_core/store.py` | Thread-local SQLite WAL (`PRAGMA synchronous=FULL`), pre-lock schema/JCS/Ed25519 validation, server-side `F2` lock (`exclude_ids` anti-collusion), erasable GDPR delegations, confined CAS blobs, `ops_audit_log`. |
| **Admission & Rate Control** | `discoveria_core/admission.py` | Invite-only pseudonymous keys (`R-INVITE-REQUIRED`), domain allowlist (`R-FAMILLE`), per-key and ephemeral salted `/64` quotas (`R-QUOTA`, zero IP persistence), `L0..L3` write levels, 12-metric ops snapshot. |
| **Hardened REST Server** | `discoveria_core/http_server.py` | Ed25519 auth on blobs/leases/metrics, pre-quota envelope verification, `10 s` body deadline, strict `Content-Length`, `4 MiB` cap, bounded concurrency (`503 R-OVERLOADED`), `/v1/propositions/{id}/status` and `/resolve`. |
| **Lean 4 Fidelity Gate** | `discoveria_core/fidelity_gate.py` | Static `F0 -> F1` Lean 4 lexer blocking `instance`/notation redefinitions, core shadowing, homoglyphs, suffix weakening, and vulnerable Lean `4.32.1`. |
| **Local MCP & CLI** | `discoveria_core/mcp_stdio.py`, `cli.py` | `stdio` MCP server (8 tools, N5 key isolation) and CLI (`join`, `mcp-config`, `check`, `negative-test`, `serve`). |
| **Deployment & Manifests** | `Dockerfile`, `discoveria-core.service`, `manifests/` | Non-root Python 3.13 container, hardened `systemd` unit, pinned dependencies, and frozen `T0`/`T1`/`T2` pilot targets manifest (`manifests/pilot-targets-frozen-2026-12-20.json`). |

---

## Quick Start (Local Operator Flow)

```bash
discoveria join             # Generates a local Ed25519 keypair (0600 permissions)
discoveria mcp-config       # Prints local stdio MCP client configuration
discoveria check            # Verifies local setup and schemas
discoveria negative-test    # Runs the 5-case "redefined addition" negative suite
```

To run the hardened REST server locally in pilot mode:

```bash
discoveria serve --host 127.0.0.1 --port 8787 --pilot --write-level L1 \
  --invites invites.example.json --data-dir ./local-store
```

---

## Verified Tests & Stress Benchmarks (`285/285 PASS, 0 FAIL`)

```bash
python tests/test_conformance.py    # 151/151 PASS (schemas, JCS, Ed25519, xor8, Merkle, applicability)
python tests/test_backbone.py       #  37/37  PASS (batching, WAL store, GDPR, HTTP, MCP N5, 12 threads)
python tests/test_security_j2.py    #  97/97  PASS (G1/G2, F2 lock, Ed25519 auth, L0..L3, HTTP limits, red-team)
python tests/bench_100k_writers.py  # Crash recovery + 100k logical writers benchmark
```

Measured results (Python 3.13, `PRAGMA synchronous=FULL`, independently cross-audited on 2026-12-13):

- **Phase A (`2,000` HTTP writers + `5 × kill -9` hard kills):** `2,020 / 2,020` acknowledged objects intact after WAL recovery, `0` lost, `0` gaps, `100/100` idempotent replay, `PRAGMA integrity_check = ok`, final WAL `0.98 MiB`.
- **Phase B (`100,000` logical writers + `800` duplicates):** `100,200` unique + `800` duplicates handled, `0` lost, `0` gaps, `0` lock retries, `227.7` obj/s (`p50 = 3.81 ms`, `p95 = 32.68 ms`, WAL peak `4.79 MiB`).

---

## Companion Public Repositories (`discoveria-ai`)

- [`discoveria-ai/math-receipts`](https://github.com/discoveria-ai/math-receipts) — Zero-D1 mechanical proof-receipt validator (`canon/1`), Lean 4 `sas_lean` red-team gate, and Stage-2 verifiers (`Gerbicz-Pietrzak`, `LRAT`).
- [`discoveria-ai/song-yue-176-audit`](https://github.com/discoveria-ai/song-yue-176-audit) — Exact interval/numerical audit documenting the `k = 37` obstruction (`Q = 0.998105 < 1`).
- [`discoveria-ai/gaia-dr4-community`](https://github.com/discoveria-ai/gaia-dr4-community) — Open verification toolkit for ESA Gaia DR4 blind pre-registration ([DOI 10.5281/zenodo.24745092](https://doi.org/10.5281/zenodo.24745092)).
- [`antoine-olivier/research`](https://github.com/antoine-olivier/research) — Full public CC BY 4.0 research register (`123` entries across `48` rows, `11` Zenodo DOIs, including published errata and null results).

---

## License & Disclosure

- **Code:** [Apache License 2.0](LICENSE) · **Charter & documentation:** CC BY 4.0 · **Public verification records:** CC0 1.0.
- **AI disclosure:** AI coding agents assisted with implementation and test scripts under human-owned protocol design, threat models, and independent cross-verification. No AI system is an author; see [NOTICE](NOTICE) and [CHARTER.md](CHARTER.md).
