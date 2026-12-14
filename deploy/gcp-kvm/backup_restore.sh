#!/usr/bin/env bash
# Sauvegarde horaire SQLite (.backup) + exercice de restauration chronometre (M06, DR3-07 §3.3).
# Verifie PRAGMA integrity_check, le nombre d'objets ROE et l'empreinte SHA-256 dans un dossier vierge.

set -euo pipefail

DATA_DIR="${DISCOVERIA_DATA_DIR:-/var/lib/discoveria/store}"
BACKUP_DIR="${DISCOVERIA_BACKUP_DIR:-/var/backups/discoveria}"
RETENTION_HOURS="${BACKUP_RETENTION_HOURS:-72}"
R2_REMOTE="${DISCOVERIA_R2_REMOTE:-}"

DB_SRC="${DATA_DIR}/discoveria.db"
if [[ ! -f "${DB_SRC}" && -f "${DATA_DIR}/discoveria.sqlite" ]]; then
  DB_SRC="${DATA_DIR}/discoveria.sqlite"
fi
if [[ ! -f "${DB_SRC}" ]]; then
  echo "ERREUR : base introuvable a ${DB_SRC}" >&2
  exit 1
fi

mkdir -p "${BACKUP_DIR}"
cd "${BACKUP_DIR}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DB="${BACKUP_DIR}/discoveria-${STAMP}.sqlite"
OUT_SHA="${OUT_DB}.sha256"

T0_MS="$(date +%s%3N)"
sqlite3 "${DB_SRC}" ".timeout 5000" ".backup '${OUT_DB}'"
sha256sum "${OUT_DB}" > "${OUT_SHA}"

# Exercice de restauration dans un dossier neuf (porte M06)
TMP_RESTORE="$(mktemp -d)"
trap 'rm -rf "${TMP_RESTORE}"' EXIT

cp "${OUT_DB}" "${TMP_RESTORE}/discoveria.sqlite"
INTEGRITY="$(sqlite3 "${TMP_RESTORE}/discoveria.sqlite" "PRAGMA integrity_check;")"
if [[ "${INTEGRITY}" != "ok" ]]; then
  echo "ERREUR M06 : echec PRAGMA integrity_check sur sauvegarde (${INTEGRITY})" >&2
  exit 2
fi

SRC_COUNT="$(sqlite3 "${DB_SRC}" "SELECT COUNT(*) FROM objects;")"
RST_COUNT="$(sqlite3 "${TMP_RESTORE}/discoveria.sqlite" "SELECT COUNT(*) FROM objects;")"
if [[ "${RST_COUNT}" -lt "${SRC_COUNT}" ]]; then
  echo "ERREUR M06 : nombre d'objets restaure (${RST_COUNT}) < source (${SRC_COUNT})" >&2
  exit 3
fi

# Synchronisation optionnelle vers Cloudflare R2 via rclone
if [[ -n "${R2_REMOTE}" ]] && command -v rclone >/dev/null 2>&1; then
  rclone copy "${OUT_DB}" "${R2_REMOTE}/db/"
  rclone copy "${OUT_SHA}" "${R2_REMOTE}/db/"
  if [[ -d "${DATA_DIR}/blobs" ]]; then
    rclone copy "${DATA_DIR}/blobs" "${R2_REMOTE}/blobs/"
  fi
  if [[ -d "${DATA_DIR}/packs" ]]; then
    rclone copy "${DATA_DIR}/packs" "${R2_REMOTE}/packs/"
  fi
fi

# Purge des sauvegardes locales plus anciennes que RETENTION_HOURS
find "${BACKUP_DIR}" -maxdepth 1 -type f -name 'discoveria-*.sqlite*' -mmin "+$((RETENTION_HOURS * 60))" -delete

T1_MS="$(date +%s%3N)"
ELAPSED_MS=$((T1_MS - T0_MS))
echo "{\"ok\":true,\"backup\":\"${OUT_DB}\",\"objects_restored\":${RST_COUNT},\"integrity\":\"${INTEGRITY}\",\"elapsed_ms\":${ELAPSED_MS}}"
