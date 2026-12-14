#!/usr/bin/env bash
set -euo pipefail
PY=/opt/forgeguard-agent/venv/bin/python
sudo -u forgeguard "$PY" - <<'PY'
from agent.forgeguard_agent.collectors import collect_network, collect_processes, verify_host_context
context = verify_host_context()
processes = collect_processes(10000)
network = collect_network(10000)
assert context["process_count"] > 1, context
assert any(e["fields"]["pid"] == 1 for e in processes), "PID 1 is not visible"
assert not context["pid_1_exe"].startswith("/usr/bin/dockerd"), context
print({"host_context": context, "process_events": len(processes), "network_events": len(network)})
PY
