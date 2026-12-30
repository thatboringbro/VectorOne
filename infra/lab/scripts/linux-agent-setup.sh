#!/bin/bash
# First-boot setup of the Linux endpoint. Run by cloud-init; log: /var/log/cloud-init-output.log
set -euo pipefail
source /etc/vectorone-lab.env

home="/home/$ADMIN_USER"
repo="$home/VectorOne"
as_admin() { sudo -H -u "$ADMIN_USER" "$@"; }

as_admin git clone --branch "$REPO_BRANCH" "$REPO_URL" "$repo"
# The Agent only watches folders that exist when it starts.
as_admin mkdir -p "$home/Downloads" "$home/Documents"
install -m 600 /dev/stdin "$repo/Brain/VectorOneBackend/.env" <<ENV
VECTORONE_AGENT_TOKEN=$AGENT_TOKEN
VECTORONE_API_URL=http://$BRAIN_IP:8000/api/telemetry
ENV

cat > /etc/systemd/system/vectorone.service <<UNIT
[Unit]
Description=VectorOne Agent
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=$repo
# Root is needed for host isolation. HOME makes it watch $ADMIN_USER's folders,
# and the other two keep root-owned build files out of them.
Environment=HOME=$home DOTNET_CLI_HOME=/root NUGET_PACKAGES=/root/.nuget/packages PYTHONUNBUFFERED=1
# Stop the build's helper processes from staying in memory afterwards.
Environment=MSBUILDDISABLENODEREUSE=1 UseSharedCompilation=false
ExecStartPre=/bin/rm -f .vectorone.lock
ExecStart=/usr/bin/python3 vector_one.py start --only agent
KillSignal=SIGINT
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now vectorone
echo "== Agent setup finished"
