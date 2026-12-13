# Contributing to DiscoverIA Core

DiscoverIA is open public infrastructure built **with** mathematicians, domain researchers, verification engineers, and open-science communities. Contributions are welcome under the Apache-2.0 license.

## High-Value Contributions

- **Red-team negative tests:** new statement-fidelity bypasses (Lean 4 syntax, notation/instance shadowing, homoglyphs, toolchain bugs) to expand `discoveria_core/fidelity_gate.py`.
- **Verifier adapters & interoperability:** `DataCite 4.5` / `RO-Crate` / `Zenodo` / `EOSC` bridges and cross-language `canon/2` + `xor8-dia1` conformance vectors.
- **Independent reviews & audits:** security reviews of `http_server.py`, `store.py`, `admission.py`, and schema invariants.
- **Bug fixes & documentation:** reproducible issue reports with minimal failing tests.

## Running the Test Suite Locally

```bash
pip install -r requirements.pinned.txt
pip install --no-deps --no-build-isolation -e .

python -m discoveria_core.cli negative-test
python tests/test_conformance.py
python tests/test_backbone.py
python tests/test_security_j2.py
```

## Rules for Pull Requests

1. **Every fix ships with a confirming test** (and a negative test for security or fidelity fixes).
2. **Zero floats in signed payloads:** preserve RFC 8785 JCS integer-only / `exact_bigint` / exact rational `Fraction` invariants.
3. **Human authorship & AI disclosure:** AI coding assistants are allowed as implementation tools, but **no AI system may be listed as an author**. Disclose any AI assistance in your PR description; a named human contributor takes full responsibility for every line submitted.
4. **No Charter violations:** PRs that weaken the server-side `"resolved"` / `F2` lock, introduce tracking/IP logging, or add proprietary AI-lab dependencies will be rejected per [`CHARTER.md`](CHARTER.md).
