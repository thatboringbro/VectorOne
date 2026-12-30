#!/bin/bash
# Checks the lab end to end. Run on the Brain VM: sudo lab-check
set -uo pipefail
source /etc/vectorone-lab.env
backend="/home/$ADMIN_USER/VectorOne/Brain/VectorOneBackend"
failed=0
check() { # check "description" command...
  local label=$1
  shift
  if "$@" > /dev/null 2>&1; then echo "ok    $label"; else echo "FAIL  $label"; failed=1; fi
}
retry() { for _ in $(seq 20); do "$@" && return 0; sleep 3; done; return 1; }

agents() {
  (cd "$backend" && venv/bin/python - <<'PY'
import sqlite3
with sqlite3.connect("file:vectorone_brain.db?mode=ro", uri=True) as db:
    db.row_factory = sqlite3.Row
    for row in db.execute("SELECT * FROM agents"):
        print(f"      {row['hostname']}  {row['ip_address']}  last seen {row['last_seen']}")
PY
  )
}

check "Brain answers" curl -fsS http://127.0.0.1:8000/openapi.json
check "Console answers" curl -fsS http://localhost:5173/
echo "      Agents that have reported in:"
agents || failed=1

if [ "$ENABLE_WAZUH" = true ]; then
  for service in wazuh-indexer wazuh-manager wazuh-dashboard filebeat; do
    check "$service is running" systemctl is-active "$service"
  done

  # A fake malicious file, sent the way the Brain sends real ones. A file event
  # is used on purpose: those are the ones the index would otherwise drop.
  marker="lab-check-$(date +%s).exe"
  (cd "$backend" && venv/bin/python - "$marker" <<'PY'
import sys
from siemForwarder import SIEMConfig, SIEMForwarder, normalize_to_ecs

document = normalize_to_ecs("detection", {
    "filename": sys.argv[1], "filepath": f"/tmp/{sys.argv[1]}", "file_size": 1,
    "sha256": "0" * 64, "verdict": "malicious", "hostname": "lab-check",
    "rule_matches": [{"type": "YARA", "title": "Lab check", "severity": "high"}],
})
config = SIEMConfig(enabled=True, sink_type="syslog", syslog_protocol="tcp")
SIEMForwarder(lambda: "unused.db", config)._send_syslog(document)
PY
  ) || failed=1

  in_alerts() { grep -F "$marker" /var/ossec/logs/alerts/alerts.json | grep -q '"id":"100202"'; }
  password=$(sed -n 's/^password: //p' "/home/$ADMIN_USER/wazuh-login.txt")
  in_index() {
    curl -fsSk --config - "https://127.0.0.1:9200/wazuh-alerts-*/_count?q=data.ecs.file.name:%22$marker%22" \
      <<< "user = \"admin:$password\"" | grep -q '"count":1'
  }
  check "Wazuh raises an alert for a VectorOne detection" retry in_alerts
  check "The alert reaches the Wazuh dashboard's index" retry in_index
fi

[ "$failed" = 0 ] && echo "Everything works." || echo "Something failed. Setup log: /var/log/cloud-init-output.log"
exit "$failed"
