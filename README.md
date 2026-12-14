# DiscoverIA

[![CI](https://github.com/discoveria-ai/discoveria/actions/workflows/ci.yml/badge.svg)](https://github.com/discoveria-ai/discoveria/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Open, neutral, offline-verifiable infrastructure for AI-assisted science: signed Research Object Envelopes (`ROE`), sub-millisecond dead-end registries (`xor8` + Merkle), server-enforced human verification lock on `"resolved"`, prospective blind T2 science evaluation (`wwPDB` + `CDC FluSight` with exact `WIS`, `e-BH`, and `e-LOND`), and a local-key `stdio` MCP server.**

Built to stay runnable, inspectable, and community-owned long after any single vendor or frontier AI lab changes course. See the self-annulling [Founding Trust Charter](CHARTER.md), [Pilot Scope (FR)](PILOT-SCOPE.md), [Security Policy](SECURITY.md), and [Contributing Guide](CONTRIBUTING.md).

---

## 30-Second Verification ("Redefined Addition" Negative Test)

A passing Lean 4 kernel check can silently prove a weakened theorem if a file redefines `+`, `HAdd`, or `Nat.add`. DiscoverIA requires that redefining addition fails closed:

```bash
pip install --no-deps -r requirements.pinned.txt
pip install --no-deps -e .

python -m discoveria.cli negative-test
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
| **Canonicalization & Crypto** | `discoveria/canon.py` | RFC 8785 JCS (`canon/2`, zero floats), canonical `exact_bigint`, `roe:sha256:...` IDs, strict RFC 8032 Ed25519 (rejects `S + L`), signed HTTP request headers. |
| **Graph & Lock Semantics** | `discoveria/edges.py` | 5-node × 8-edge DAG rules, 4 active V1 impasse classes, `F2` / `"resolved"` claim detection. |
| **Dead-End Filters & Merkle** | `discoveria/xor8.py`, `merkle.py` | Deterministic `xor8-dia1` filter (`9.84` bits/key, `0.39 %` FPR, `0` FN), RFC 6962 Merkle proofs, `DIA-HRW1` rendezvous routing. |
| **Exact Applicability** | `discoveria/applicability.py` | Exact rational (`Fraction`) parameter-region matching; soft pruning by default, hard pruning only for active deductive certificates. |
| **Durable WAL Store** | `discoveria/store.py` | Thread-local SQLite WAL (`PRAGMA synchronous=FULL`), pre-lock schema/JCS/Ed25519 validation, server-side `F2` lock (`exclude_ids` anti-collusion), erasable GDPR delegations, confined CAS blobs, `ops_audit_log`. |
| **Admission & Rate Control** | `discoveria/admission.py` | Invite-only pseudonymous keys (`R-INVITE-REQUIRED`), domain allowlist (`R-FAMILLE`), per-key and ephemeral salted `/64` quotas (`R-QUOTA`, zero IP persistence), `L0..L3` write levels, 12-metric ops snapshot. |
| **Hardened REST Server** | `discoveria/http_server.py` | Ed25519 auth on blobs/leases/metrics, pre-quota envelope verification, `10 s` body deadline, strict `Content-Length`, `4 MiB` cap, bounded concurrency (`503 R-OVERLOADED`), `/v1/propositions/{id}/status` and `/resolve`. |
| **Lean 4 Fidelity Gate** | `discoveria/fidelity_gate.py` | Static `F0 -> F1` Lean 4 lexer blocking `instance`/notation redefinitions, core shadowing, homoglyphs, suffix weakening, and vulnerable Lean `4.32.1`. |
| **Prospective Blind T2 Engine** | `discoveria/t2_prospective.py`, `scripts/t2_watchers.py` | Salted pre-truth escrow (`DiscoverIA/T2/v1\0`), RFC 6962 Merkle sealing, exact `Fraction` CDC FluSight `WIS` (`horizon >= 1`), wwPDB Phase-I watcher + 6 h pre-lock leak sentinel (`LEAKED_PRELOCK`), exact `e-BH` / `e-LOND`, and 32-token non-confirmatory audit (`arXiv:2606.11045`). |
| **Edge Anti-Noise Worker** | `edge/dia-edge/` | Zero-dependency Cloudflare Worker enforcing invite allowlist, salted `/64` rate limits, `4 MiB` cap, and global `L0..L3` KV write switch before origin. |
| **Local MCP & CLI** | `discoveria/mcp_stdio.py`, `cli.py` | `stdio` MCP server (8 tools, N5 key isolation) and CLI (`join`, `mcp-config`, `check`, `negative-test`, `t2-self-test`, `serve`, `ops-level`, `ops-metrics`). |
| **Deployment & Manifests** | `Dockerfile`, `deploy/gcp-kvm/`, `manifests/` | Non-root Python 3.13 container, GCP KVM + Firecracker `v1.18.0` (`T01`–`T13`) + double Lean kernel (`4.36.0` + `lean4lean`), `requirements.hashes.txt` (`x86_64`), 42 signed house seeds, and 20 pinned open Erdős targets (`FormalConjectures` `3a717b71`). |

---

## Quick Start (Local Operator Flow)

```bash
discoveria join             # Generates a local Ed25519 keypair (0600 permissions)
discoveria mcp-config       # Prints local stdio MCP client configuration
discoveria check            # Verifies local setup and schemas
discoveria negative-test    # Runs the 5-case "redefined addition" negative suite
discoveria t2-self-test     # Runs offline T2 replay (wwPDB, FluSight WIS, Merkle, e-BH, e-LOND)
```

To run the hardened REST server locally in pilot mode:

```bash
discoveria serve --host 127.0.0.1 --port 8787 --pilot --write-level L1 \
  --invites invites.example.json --data-dir ./local-store
```

---

## Verified Tests, Confinement & Stress Benchmarks (All Suites Passing, 0 FAIL)

```bash
python -m discoveria.cli negative-test               #   5/5   PASS (redefined-addition & statement-drift negative suite)
python tests/test_conformance.py                     # 151/151 PASS (schemas, JCS, Ed25519, xor8, Merkle, applicability)
python tests/test_backbone.py                        #  37/37  PASS (batching, WAL store, GDPR, HTTP, MCP N5, 12 threads)
python tests/test_security_j2.py                     #  96/96  PASS standalone (97/97 PASS in cross-repo CI with math-receipts)
python tests/test_j4_ops_and_seeds.py                #   3/3   PASS (ops L0..L3, ntfy watchdog, 42 signed pre-seeded dead ends)
python tests/test_t2_prospective.py                  #  70/70  PASS (salted escrow, FluSight WIS, wwPDB sentinel, e-BH/e-LOND, Erdos-20)
python tests/test_mcp_ux_e2e.py                      #  19/19  PASS (discovery API, 17-tool stdio MCP, Twin Primes H1, Erdos-20)
node --test edge/dia-edge/test/dia_edge.test.mjs     #   7/7   PASS (1k burst /64 + 10k unknown keys -> 0 origin hits)
python tests/bench_100k_writers.py                   # Crash recovery (Phase A) + 100k logical writers (Phase B)
```

Measured results on Ubuntu 24.04 Linux KVM (GCP `n2-standard-2`, Python `3.13.18`, `PRAGMA synchronous=FULL`, `2026-12-14`):

- **Firecracker confinement (`T01`–`T13`):** `13/13 PASS` (`Firecracker v1.18.0` + `Jailer v1.18.0`, real `/dev/kvm` microVM boot `Linux 6.1.155`, `0` network, `0` TAP, `128 MiB`, `smt=false`, default seccomp level `2`, `0` host drives, `0` zombie processes).
- **Double Lean 4 kernel:** `leanprover/lean4:v4.36.0` + independent `digama0/lean4lean` (`d0d21c1f`, `81/81` jobs) verified on clean witness + `negative-test` `5/5 PASS`.
- **Phase A (`2,000` HTTP writers + `5 × SIGKILL` real kills on Linux KVM):** `2,020 / 2,020` acknowledged objects intact after WAL recovery, `0` lost, `0` gaps, `100/100` idempotent replay, `PRAGMA integrity_check = ok`, `10.65 s` (`p50 = 46.0 ms`, `p95 = 65.7 ms`).
- **Phase B (`100,000` logical writers + `800` duplicates on Linux KVM):** `100,200` unique + `800` duplicates handled, `0` lost, `0` gaps, `0` lock retries, `500/500` idempotent replay, `PRAGMA integrity_check = ok`, **`338.2` obj/s** (`p50 = 6.73 ms`, `298.7 s`).
- **Live emergency switch (`M03`):** `L1 -> L2 -> L3 -> L1` verified on running `discoveria.service` in **`53–59 ms`** without restart, audited in `ops_audit_log`.

---

## Companion Public Repositories (`discoveria-ai`)

- [`discoveria-ai/math-receipts`](https://github.com/discoveria-ai/math-receipts) — Zero-D1 mechanical proof-receipt validator (`canon/1`), Lean 4 `sas_lean` red-team gate, and Stage-2 verifiers (`Gerbicz-Pietrzak`, `LRAT`).
- [`discoveria-ai/song-yue-176-audit`](https://github.com/discoveria-ai/song-yue-176-audit) — Exact interval/numerical audit documenting the `k = 37` obstruction (`Q = 0.998105 < 1`).
- [`discoveria-ai/gaia-dr4-community`](https://github.com/discoveria-ai/gaia-dr4-community) — Open verification toolkit for ESA Gaia DR4 blind pre-registration ([DOI 10.5281/zenodo.24745092](https://doi.org/10.5281/zenodo.24745092)).
- [`antoine-olivier/research`](https://github.com/antoine-olivier/research) — Full public CC BY 4.0 research register (`126` entries across `51` rows, `11` distinct Zenodo DOIs in `results.csv`, including published errata and null results).

---

## License & Disclosure

- **Code:** [Apache License 2.0](LICENSE) · **Charter & documentation:** CC BY 4.0 · **Public verification records:** CC0 1.0.
- **AI disclosure:** AI coding agents assisted with implementation and test scripts under human-owned protocol design, threat models, and independent cross-verification. No AI system is an author; see [NOTICE](NOTICE) and [CHARTER.md](CHARTER.md).
