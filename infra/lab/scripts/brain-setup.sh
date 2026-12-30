#!/bin/bash
# First-boot setup of the Brain VM. Run by cloud-init; log: /var/log/cloud-init-output.log
set -euo pipefail
source /etc/vectorone-lab.env

home="/home/$ADMIN_USER"
repo="$home/VectorOne"
backend="$repo/Brain/VectorOneBackend"
as_admin() { sudo -H -u "$ADMIN_USER" "$@"; }

echo "== Node.js 22 (Vite needs 20.19+, Ubuntu ships 18)"
cd /tmp
base=https://nodejs.org/dist/latest-v22.x
curl -fsSL --retry 5 -o SHASUMS256.txt "$base/SHASUMS256.txt"
archive=$(awk '/linux-x64\.tar\.xz$/ {print $2}' SHASUMS256.txt)
curl -fsSL --retry 5 -O "$base/$archive"
grep " $archive\$" SHASUMS256.txt | sha256sum -c -
tar -xJf "$archive" -C /usr/local --strip-components=1 --no-same-owner

echo "== VectorOne ($REPO_BRANCH)"
as_admin git clone --branch "$REPO_BRANCH" "$REPO_URL" "$repo"
install -o "$ADMIN_USER" -g "$ADMIN_USER" -m 600 /dev/stdin "$backend/.env" <<ENV
VIRUSTOTAL_API_KEY=
ABUSE_CH_API_KEY=
VECTORONE_AGENT_TOKEN=$AGENT_TOKEN
SIEM_ENABLED=$ENABLE_WAZUH
SIEM_TYPE=syslog
SIEM_SYSLOG_HOST=127.0.0.1
SIEM_SYSLOG_PORT=514
SIEM_SYSLOG_PROTOCOL=tcp
SIEM_FORWARD_CLEAN_EVENTS=false
ENV
as_admin python3 -m venv "$backend/venv"
as_admin "$backend/venv/bin/pip" install -q -r "$backend/requirements.txt"
as_admin npm --prefix "$repo/Console" ci

echo "== Analyst account"
export ANALYST_EMAIL ANALYST_PASSWORD
cd "$backend"
sudo -H -u "$ADMIN_USER" --preserve-env=ANALYST_EMAIL,ANALYST_PASSWORD venv/bin/python - <<'PY'
import os
from pathlib import Path
from security import create_analyst, initialize_auth_database

database = Path("vectorone_brain.db").resolve()
initialize_auth_database(database)
create_analyst(database, os.environ["ANALYST_EMAIL"], os.environ["ANALYST_PASSWORD"], "Lab Analyst", "VectorOne Lab")
PY

echo "== Service"
cat > /etc/systemd/system/vectorone.service <<UNIT
[Unit]
Description=VectorOne Brain and Console
After=network-online.target
Wants=network-online.target

[Service]
User=$ADMIN_USER
WorkingDirectory=$repo
Environment=PATH=/usr/local/bin:/usr/bin:/bin PYTHONUNBUFFERED=1
# A lock left by a crash or reboot could name a PID that now belongs to something else.
ExecStartPre=/bin/rm -f .vectorone.lock
# 0.0.0.0 lets the Agents in over the private network; Azure's firewall keeps the internet out.
ExecStart=/usr/bin/python3 vector_one.py start --only brain console --brain-host 0.0.0.0
KillSignal=SIGINT
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now vectorone

# Last, because it is slow: the Brain and Console already work while it installs.
if [ "$ENABLE_WAZUH" = true ]; then
  /opt/vectorone-lab/wazuh-setup.sh
fi
echo "== Brain setup finished"
