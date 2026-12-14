#!/usr/bin/env bash
# Bootstrap idempotent de la VM Ubuntu 24.04 LTS KVM pour DiscoverIA V1 (J1/J3).
# A executer en root (sudo bash bootstrap_vm.sh) sur la VM GCP n2-standard-2.
# Aucune cle secrete n'est ecrite par ce script ; completer /etc/discoveria/ops.env ensuite.

set -euo pipefail

APP_USER="discoveria"
APP_DIR="/opt/discoveria-core"
DATA_DIR="/var/lib/discoveria"
BACKUP_DIR="/var/backups/discoveria"
CONF_DIR="/etc/discoveria"
REPO_URL="${DISCOVERIA_REPO_URL:-https://github.com/discoveria-ai/discoveria-core.git}"
REPO_REF="${DISCOVERIA_REPO_REF:-main}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERREUR : executer en root (sudo bash $0)." >&2
  exit 1
fi

echo "=== [1/8] Controle materiel KVM imbrique (porte Firecracker T01..T13) ==="
VMX_COUNT="$(grep -cwE 'vmx|svm' /proc/cpuinfo || true)"
echo "CPU virtualization flags (vmx/svm) count: ${VMX_COUNT}"
if [[ "${VMX_COUNT}" -gt 0 ]]; then
  modprobe kvm || true
  modprobe kvm_intel || modprobe kvm_amd || true
fi
if [[ -e /dev/kvm ]]; then
  ls -la /dev/kvm
  echo "KVM_GATE=READY"
else
  echo "ALERTE : /dev/kvm absent (non bloquant pour J7 sans execution de code, bloquant pour Firecracker)."
  echo "KVM_GATE=PENDING"
fi

echo "=== [2/8] Paquets systeme de base et pare-feu UFW ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  ca-certificates curl git gnupg jq sqlite3 ufw unattended-upgrades \
  software-properties-common cpu-checker
if ! command -v python3.13 >/dev/null 2>&1; then
  add-apt-repository -y ppa:deadsnakes/ppa
  apt-get update -y
  apt-get install -y --no-install-recommends python3.13 python3.13-venv
fi

# Pare-feu local : tout entrant bloque hors loopback et SSH IAP GCP (35.235.240.0/20)
ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw allow in on lo
ufw allow from 35.235.240.0/20 to any port 22 proto tcp comment 'GCP IAP SSH'
ufw --force enable

echo "=== [3/8] Utilisateur systeme et arborescence ==="
if ! id -u "${APP_USER}" >/dev/null 2>&1; then
  useradd --system --create-home --home-dir "${DATA_DIR}" --shell /usr/sbin/nologin "${APP_USER}"
fi
mkdir -p "${APP_DIR}" "${DATA_DIR}/store" "${BACKUP_DIR}" "${CONF_DIR}"
chown -R "${APP_USER}:${APP_USER}" "${DATA_DIR}" "${BACKUP_DIR}"
chown root:"${APP_USER}" "${CONF_DIR}"
chmod 750 "${DATA_DIR}" "${BACKUP_DIR}" "${CONF_DIR}"

echo "=== [4/8] Deploiement du depot discoveria-core ==="
if [[ ! -d "${APP_DIR}/.git" ]]; then
  git clone --branch "${REPO_REF}" --single-branch "${REPO_URL}" "${APP_DIR}"
else
  git -c safe.directory="${APP_DIR}" -C "${APP_DIR}" fetch origin "${REPO_REF}"
  git -c safe.directory="${APP_DIR}" -C "${APP_DIR}" checkout "${REPO_REF}"
  git -c safe.directory="${APP_DIR}" -C "${APP_DIR}" pull --ff-only origin "${REPO_REF}"
fi

# Exige Python 3.13 (profil M21, PEP 696 TypeVar default requis par referencing epingle)
PY_BIN="$(command -v python3.13)"
if [[ -d "${APP_DIR}/.venv" ]] && ! "${APP_DIR}/.venv/bin/python" --version 2>/dev/null | grep -q "3\.13"; then
  rm -rf "${APP_DIR}/.venv"
fi
"${PY_BIN}" -m venv "${APP_DIR}/.venv"
"${APP_DIR}/.venv/bin/pip" install --upgrade pip
"${APP_DIR}/.venv/bin/pip" install --no-deps -r "${APP_DIR}/requirements.pinned.txt"
"${APP_DIR}/.venv/bin/pip" install --no-deps -e "${APP_DIR}"
chown -R "${APP_USER}:${APP_USER}" "${APP_DIR}"

echo "=== [5/8] Fichiers de configuration initiaux ==="
if [[ ! -f "${CONF_DIR}/invites.json" ]]; then
  cp "${APP_DIR}/invites.example.json" "${CONF_DIR}/invites.json"
  chown root:"${APP_USER}" "${CONF_DIR}/invites.json"
  chmod 640 "${CONF_DIR}/invites.json"
fi
if [[ ! -f "${CONF_DIR}/ops.env" ]]; then
  cp "${APP_DIR}/deploy/gcp-kvm/env.example" "${CONF_DIR}/ops.env"
  chown root:"${APP_USER}" "${CONF_DIR}/ops.env"
  chmod 640 "${CONF_DIR}/ops.env"
fi

# Generation de la cle registrar locale si absente
if [[ ! -f "${DATA_DIR}/registrar-key.json" ]]; then
  sudo -u "${APP_USER}" "${APP_DIR}/.venv/bin/python" -m discoveria_core.cli join \
    --key-file "${DATA_DIR}/registrar-key.json"
  chmod 600 "${DATA_DIR}/registrar-key.json"
fi

echo "=== [6/8] Service systemd discoveria-core ==="
cp "${APP_DIR}/discoveria-core.service" /etc/systemd/system/discoveria-core.service
chmod 644 /etc/systemd/system/discoveria-core.service

echo "=== [7/8] Timers systemd : sauvegarde horaire (M06) + watchdog ntfy 60s (D7/M13) ==="
cat >/etc/systemd/system/discoveria-backup.service <<'EOF'
[Unit]
Description=DiscoverIA SQLite Hourly Backup and Restore Drill (M06)
After=discoveria-core.service

[Service]
Type=oneshot
User=discoveria
Group=discoveria
EnvironmentFile=-/etc/discoveria/ops.env
ExecStart=/opt/discoveria-core/deploy/gcp-kvm/backup_restore.sh
EOF

cat >/etc/systemd/system/discoveria-backup.timer <<'EOF'
[Unit]
Description=Run DiscoverIA SQLite Backup Hourly

[Timer]
OnBootSec=5min
OnUnitActiveSec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

cat >/etc/systemd/system/discoveria-watchdog.service <<'EOF'
[Unit]
Description=DiscoverIA Emergency Watchdog and ntfy Phone Alert (D7/M13)
After=discoveria-core.service

[Service]
Type=oneshot
User=discoveria
Group=discoveria
EnvironmentFile=-/etc/discoveria/ops.env
ExecStart=/opt/discoveria-core/.venv/bin/python /opt/discoveria-core/deploy/gcp-kvm/watchdog_ntfy.py
EOF

cat >/etc/systemd/system/discoveria-watchdog.timer <<'EOF'
[Unit]
Description=Run DiscoverIA Watchdog Every 60 Seconds

[Timer]
OnBootSec=1min
OnUnitActiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF

chmod +x "${APP_DIR}/deploy/gcp-kvm/backup_restore.sh" "${APP_DIR}/deploy/gcp-kvm/switch_level.sh"

systemctl daemon-reload
systemctl enable --now discoveria-core.service
systemctl enable --now discoveria-backup.timer
systemctl enable --now discoveria-watchdog.timer

echo "=== [8/8] Installation cloudflared (tunnel sortant uniquement) ==="
if ! command -v cloudflared >/dev/null 2>&1; then
  mkdir -p --mode=0755 /usr/share/keyrings
  curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
  echo 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main' \
    >/etc/apt/sources.list.d/cloudflared.list
  apt-get update -y
  apt-get install -y cloudflared
fi

echo ""
echo "=== Bootstrap termine ==="
curl -fsS http://127.0.0.1:8787/healthz && echo ""
echo "Actions operateur restantes :"
echo "  1. Renseigner /etc/discoveria/ops.env (NTFY_URL + topic secret)."
echo "  2. Tester l'alerte telephone reelle (M13) :"
echo "     sudo -u discoveria bash -c 'set -a; source /etc/discoveria/ops.env; /opt/discoveria-core/.venv/bin/python /opt/discoveria-core/deploy/gcp-kvm/watchdog_ntfy.py --test-alert'"
echo "  3. Connecter le tunnel sortant Cloudflare (api.discoveria.ai -> http://127.0.0.1:8787) :"
echo "     sudo cloudflared service install <TOKEN_TUNNEL_CLOUDFLARE>"
