#!/usr/bin/env bash
set -euo pipefail
: "${PUBLIC_URL:?Set PUBLIC_URL, e.g. https://forgeguard.example.com}"
echo "1. Liveness"
curl --fail --silent "$PUBLIC_URL/health/live" | python3 -m json.tool
echo "2. Readiness"
curl --fail --silent "$PUBLIC_URL/health/ready" | python3 -m json.tool
echo "3. Confirm HTTPS certificate verification"
curl --fail --proto '=https' --tlsv1.2 "$PUBLIC_URL/health/live" >/dev/null
echo "4. Backend containers"
docker compose ps
echo "5. Run automated non-host tests"
docker compose exec backend pytest -m "not host" -q
cat <<'EOF'
6. On a separate Ubuntu 22.04/24.04 endpoint:
      export BACKEND_URL=https://forgeguard.example.com
      export ENROLLMENT_TOKEN=<single-use token>
      sudo -E bash agent/packaging/install-agent.sh
      sudo bash scripts/verify_host_telemetry.sh
      sudo bash scripts/simulate_attack.sh
7. Open the authenticated dashboard and verify:
      • Agent is healthy.
      • Queue depth returns to zero.
      • FG-LINUX-001 creates one critical incident.
      • Repeating the demo within 10 minutes increments event_count on that incident.
      • A simulated response records mode=simulated and executes nothing.
EOF
