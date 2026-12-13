#!/usr/bin/env bash
# Bascule synchronisee de l'interrupteur global L0..L3 (< 60 s, porte M03).
# Met a jour l'origine DiscoverIA (POST /v1/ops/write-level signe) et Cloudflare KV (dia-edge).
# Usage : bash switch_level.sh L2 "incident pic trafic"

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage : $0 <L0|L1|L2|L3> [raison]" >&2
  exit 2
fi

LEVEL="$1"
REASON="${2:-operator_switch}"

case "${LEVEL}" in
  L0|L1|L2|L3) ;;
  *)
    echo "ERREUR : niveau invalide '${LEVEL}' (attendu : L0, L1, L2 ou L3)." >&2
    exit 2
    ;;
esac

API_URL="${DISCOVERIA_API_URL:-http://127.0.0.1:8787}"
KEY_FILE="${DISCOVERIA_KEY_FILE:-/var/lib/discoveria/registrar-key.json}"
PY_BIN="${DISCOVERIA_PYTHON:-/opt/discoveria-core/.venv/bin/python}"
KV_NAMESPACE_ID="${CLOUDFLARE_EDGE_KV_ID:-}"

T0_MS="$(date +%s%3N)"

echo "[1/2] Bascule origine (${API_URL}) -> ${LEVEL}"
"${PY_BIN}" -m discoveria_core.cli ops-level \
  --api-url "${API_URL}" \
  --key-file "${KEY_FILE}" \
  --level "${LEVEL}" \
  --reason "${REASON}"

if [[ -n "${KV_NAMESPACE_ID}" ]] && command -v npx >/dev/null 2>&1; then
  echo "[2/2] Bascule Cloudflare KV (${KV_NAMESPACE_ID}) -> ${LEVEL}"
  npx wrangler kv key put --namespace-id="${KV_NAMESPACE_ID}" "write_level" "${LEVEL}" --remote
else
  echo "[2/2] Cloudflare KV ignore (definir CLOUDFLARE_EDGE_KV_ID et npx wrangler pour synchroniser le bord)."
fi

T1_MS="$(date +%s%3N)"
echo "Bascule ${LEVEL} terminee en $((T1_MS - T0_MS)) ms."
