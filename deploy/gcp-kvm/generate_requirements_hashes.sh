#!/usr/bin/env bash
# Genere requirements.hashes.txt (SHA-256 wheels Linux x86_64 Python 3.13) depuis requirements.pinned.txt
# puis valide une installation propre `pip install --require-hashes --no-deps` dans un venv vierge.

set -euo pipefail

APP_DIR="${1:-/opt/discoveria-core}"
OUT_FILE="${2:-/tmp/requirements.hashes.txt}"
PY_BIN="${APP_DIR}/.venv/bin/python"
PIP_BIN="${APP_DIR}/.venv/bin/pip"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

"${PIP_BIN}" download --no-deps --dest "${WORK}/wheels" -r "${APP_DIR}/requirements.pinned.txt" >/dev/null

{
  echo "# Generated on $(uname -s) $(uname -m) ($("${PY_BIN}" --version)) from requirements.pinned.txt"
  echo "# Verify with: pip install --no-deps --require-hashes -r requirements.hashes.txt"
} > "${OUT_FILE}"

"${PY_BIN}" - "${APP_DIR}/requirements.pinned.txt" "${WORK}/wheels" >> "${OUT_FILE}" <<'PY'
import hashlib, pathlib, re, sys

req_file = pathlib.Path(sys.argv[1])
wheels_dir = pathlib.Path(sys.argv[2])

def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name).lower()

wheel_map = {}
for p in sorted(wheels_dir.iterdir()):
    if not p.is_file():
        continue
    pkg_part = p.name.split("-", 1)[0]
    wheel_map.setdefault(norm(pkg_part), []).append(p)

for raw_line in req_file.read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if not line or line.startswith("#"):
        continue
    pkg = line.split("==", 1)[0].strip()
    files = wheel_map.get(norm(pkg), [])
    if not files:
        raise SystemExit(f"Missing downloaded artifact for {line}")
    hashes = []
    for f in files:
        h = hashlib.sha256(f.read_bytes()).hexdigest()
        hashes.append(f"    --hash=sha256:{h}")
    print(f"{line} \\")
    print(" \\\n".join(hashes))
PY

# Validation reelle --require-hashes dans un venv vierge
"${PY_BIN}" -m venv "${WORK}/verify-venv"
"${WORK}/verify-venv/bin/pip" install --no-deps --require-hashes --no-index --find-links "${WORK}/wheels" -r "${OUT_FILE}" >/dev/null
echo "REQUIRE_HASHES_VERIFY=PASS ($(grep -c -- '--hash=sha256:' "${OUT_FILE}") hashes)"
