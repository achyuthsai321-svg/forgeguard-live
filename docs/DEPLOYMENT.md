# Deployment and release gates

Use an authorized Ubuntu 22.04 or 24.04 endpoint and separate Ubuntu VPS. Install Docker Engine and Compose plugin on VPS, configure DNS and firewall (only HTTPS/HTTP and restricted SSH). Use at least 8 GB RAM as a starting point, measure usage. Copy `.env.example` to `.env`, replace every placeholder with strong unique secrets, set PUBLIC_HOST/PUBLIC_URL and CORS_ORIGINS. Never commit `.env` or private keys.

Generate OpenSearch certificates with `bash deploy/opensearch/generate-certs.sh`. Keep CA and admin private keys off the runtime host after provisioning; grant the OpenSearch service access only to its node key. Provision the restricted `forgeguard_writer` account and index-management permissions using OpenSearch security administration before starting the backend. This provisioning is an operator prerequisite, not automated or verified in this package. Run `docker compose config` then `docker compose up --build -d` and inspect health/logs. Bootstrap admin with `docker compose exec backend python scripts/bootstrap_admin.py`, then create enrollment token with `docker compose exec backend python scripts/create_enrollment_token.py`. Review and run `agent/packaging/install-agent.sh` on the authorized endpoint. Check `systemctl status forgeguard-agent` and journal logs. Do not expose backend or database ports publicly.

## Acceptance gates (not yet executed)
- Run full CI and security scans; resolve findings.
- Install agent on both Ubuntu versions and verify host telemetry under service account.
- Confirm login, live feed, RBAC, CSRF rejection, invalid TLS rejection, and external /metrics denial.
- Create/modify a harmless monitored test file; confirm incident and audit trail.
- Interrupt backend for 30 minutes; compare event IDs and queue counts before/after; verify recovery and record any evictions.
- Run 24–72 hours, record latency, CPU/RAM, uptime, dropped events and restart behavior.
- Back up PostgreSQL and OpenSearch using supported database dump and snapshot mechanisms; restore into an isolated instance and compare records. Document recovery time and recovery point.
- Capture actual dashboard screenshots, publish test logs with secrets redacted, tag stable release only after gates pass.
