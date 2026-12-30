#!/bin/bash
# Installs Wazuh (manager, indexer, dashboard) next to the Brain and teaches it VectorOne's events.
set -euo pipefail
source /etc/vectorone-lab.env
lab=/opt/vectorone-lab

echo "== Swap: a safety net, since Wazuh and the Brain share one VM"
if [ ! -f /swapfile ]; then
  fallocate -l 4G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  echo "/swapfile none swap sw 0 0" >> /etc/fstab
fi

echo "== Wazuh $WAZUH_VERSION"
cd /root
curl -fsSL --retry 5 -o wazuh-install.sh "https://packages.wazuh.com/$WAZUH_VERSION/wazuh-install.sh"
bash wazuh-install.sh -a

echo "== Memory: the installer gives the indexer half the RAM; a quarter leaves room for the rest"
heap=$(($(free -m | awk '/^Mem:/ {print $2}') / 4))
sed -Ei "s/^-Xm([sx])[0-9]+[mg]\$/-Xm\1${heap}m/" /etc/wazuh-indexer/jvm.options
systemctl restart wazuh-indexer

echo "== Receive and decode VectorOne events"
install -o wazuh -g wazuh -m 660 "$lab/vectorone_decoders.xml" /var/ossec/etc/decoders/
install -o wazuh -g wazuh -m 660 "$lab/vectorone_rules.xml" /var/ossec/etc/rules/
config=/var/ossec/etc/ossec.conf
# Vulnerability scanning downloads and unpacks a large feed, which would keep both CPUs busy.
sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' "$config"
if ! grep -q 'VectorOne' "$config"; then
  cat >> "$config" <<'XML'

<ossec_config>
  <!-- VectorOne, from this machine only -->
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>tcp</protocol>
    <allowed-ips>127.0.0.1</allowed-ips>
  </remote>
</ossec_config>
XML
fi
/var/ossec/bin/wazuh-analysisd -t
systemctl restart wazuh-manager

echo "== Keep file events from being dropped by the index"
python3 "$lab/patch_pipeline.py" /usr/share/filebeat/module/wazuh/alerts/ingest/pipeline.json
for _ in $(seq 60); do
  filebeat test output > /dev/null 2>&1 && break
  sleep 5
done
filebeat setup --pipelines
systemctl restart filebeat

password=$(tar -xOf /root/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt |
  grep -A1 "indexer_username: 'admin'" | sed -n "s/.*indexer_password: '\(.*\)'/\1/p")
install -o "$ADMIN_USER" -g "$ADMIN_USER" -m 600 /dev/stdin "/home/$ADMIN_USER/wazuh-login.txt" <<LOGIN
user: admin
password: $password
LOGIN
