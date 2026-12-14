#!/usr/bin/env bash
# Installe les timers systemd T2 (wwPDB Phase-I samedi 07:00 UTC + CDC FluSight mardi 12:00 UTC)
# sur la VM GCP KVM DiscoverIA. Enregistre les recus JSON signes/hashes dans /var/lib/discoveria/t2-receipts/.

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERREUR : executer en root (sudo bash $0)." >&2
  exit 1
fi

RECEIPT_DIR="/var/lib/discoveria/t2-receipts"
mkdir -p "${RECEIPT_DIR}"
chown discoveria:discoveria "${RECEIPT_DIR}"
chmod 750 "${RECEIPT_DIR}"

cat >/etc/systemd/system/discoveria-t2-wwpdb.service <<'EOF'
[Unit]
Description=DiscoverIA T2 wwPDB Phase-I Weekly Watcher
After=network-online.target discoveria-core.service

[Service]
Type=oneshot
User=discoveria
Group=discoveria
WorkingDirectory=/opt/discoveria-core
ExecStart=/bin/bash -c '/opt/discoveria-core/.venv/bin/python /opt/discoveria-core/scripts/t2_watchers.py wwpdb-phase1 > /var/lib/discoveria/t2-receipts/wwpdb-$(date -u +%%Y%%m%%dT%%H%%M%%SZ).json'
EOF

cat >/etc/systemd/system/discoveria-t2-wwpdb.timer <<'EOF'
[Unit]
Description=Run DiscoverIA T2 wwPDB Phase-I Watcher every Saturday at 07:00 UTC

[Timer]
OnCalendar=Sat *-*-* 07:00:00 UTC
Persistent=true

[Install]
WantedBy=timers.target
EOF

cat >/etc/systemd/system/discoveria-t2-flusight.service <<'EOF'
[Unit]
Description=DiscoverIA T2 CDC FluSight Weekly Sync Watcher
After=network-online.target discoveria-core.service

[Service]
Type=oneshot
User=discoveria
Group=discoveria
WorkingDirectory=/opt/discoveria-core
ExecStart=/bin/bash -c '/opt/discoveria-core/.venv/bin/python /opt/discoveria-core/scripts/t2_watchers.py flusight-sync > /var/lib/discoveria/t2-receipts/flusight-$(date -u +%%Y%%m%%dT%%H%%M%%SZ).json'
EOF

cat >/etc/systemd/system/discoveria-t2-flusight.timer <<'EOF'
[Unit]
Description=Run DiscoverIA T2 CDC FluSight Watcher every Tuesday at 12:00 UTC

[Timer]
OnCalendar=Tue *-*-* 12:00:00 UTC
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now discoveria-t2-wwpdb.timer
systemctl enable --now discoveria-t2-flusight.timer
systemctl is-active discoveria-t2-wwpdb.timer discoveria-t2-flusight.timer
