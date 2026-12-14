#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Run as root"; exit 1; fi
: "${BACKEND_URL:?Set BACKEND_URL=https://...}"
: "${ENROLLMENT_TOKEN:?Set the single-use ENROLLMENT_TOKEN}"
id forgeguard >/dev/null 2>&1 || useradd --system --home /var/lib/forgeguard --shell /usr/sbin/nologin forgeguard
install -d -o root -g root -m 0755 /opt/forgeguard-agent
install -d -o forgeguard -g forgeguard -m 0700 /var/lib/forgeguard
install -d -o root -g forgeguard -m 0750 /etc/forgeguard
cp -R agent pyproject.toml /opt/forgeguard-agent/
python3 -m venv /opt/forgeguard-agent/venv
/opt/forgeguard-agent/venv/bin/pip install --no-cache-dir /opt/forgeguard-agent
chown -R root:root /opt/forgeguard-agent
chmod -R go-w /opt/forgeguard-agent
cat >/etc/forgeguard/agent.conf <<EOF
BACKEND_URL=$BACKEND_URL
ENROLLMENT_TOKEN=$ENROLLMENT_TOKEN
STATE_DIR=/var/lib/forgeguard
MONITORED_PATHS=/etc/passwd,/etc/group,/etc/sudoers,/etc/ssh/sshd_config
QUEUE_MAX_EVENTS=50000
QUEUE_MAX_BYTES=268435456
EOF
chown root:forgeguard /etc/forgeguard/agent.conf
chmod 0640 /etc/forgeguard/agent.conf
install -o root -g root -m 0644 agent/systemd/forgeguard-agent.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now forgeguard-agent
sleep 3
systemctl --no-pager status forgeguard-agent
systemd-analyze security forgeguard-agent.service || true
sudo -u forgeguard /opt/forgeguard-agent/venv/bin/python -c \
     'from agent.forgeguard_agent.collectors import verify_host_context; print(verify_host_context())'
echo "After successful enrollment, remove ENROLLMENT_TOKEN from /etc/forgeguard/agent.conf."
