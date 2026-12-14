#!/usr/bin/env bash
set -euo pipefail
systemctl disable --now forgeguard-agent 2>/dev/null || true
rm -f /etc/systemd/system/forgeguard-agent.service
systemctl daemon-reload
echo "Code removed only after explicit confirmation:"
read -r -p "Remove /opt/forgeguard-agent? [y/N] " answer
[[ "$answer" == "y" ]] && rm -rf /opt/forgeguard-agent
echo "State and credentials remain in /var/lib/forgeguard; revoke the agent centrally before deleting them."
