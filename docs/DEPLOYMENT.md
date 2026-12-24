# Deployment and release gates
For the tested single-machine setup and monitoring protocol, use [LAB.md](LAB.md). The steps below are a deployment plan for a separate VPS. They have not been validated on an external server.


Use an authorized Ubuntu 22.04 or 24.04 endpoint and separate Ubuntu VPS. Install Docker Engine and Compose plugin on VPS, configure DNS and firewall (only HTTPS/HTTP and restricted SSH). Use at least 8 GB RAM as a starting point, measure usage. Copy `.env.example` to `.env`, replace every placeholder with strong unique secrets, set PUBLIC_HOST/PUBLIC_URL and CORS_ORIGINS. Never commit `.env` or private keys.

Generate OpenSearch certificates with `bash deploy/opensearch/generate-certs.sh`. Keep CA and admin private keys off the runtime host after provisioning; grant the OpenSearch service access only to its node key. Provision the restricted `forgeguard_writer` account and index-management permissions using OpenSearch security administration before starting the backend. This provisioning is an operator prerequisite, not automated or verified in this package. Run `docker compose config` then `docker compose up --build -d` and inspect health/logs. Bootstrap admin with `docker compose exec backend python scripts/bootstrap_admin.py`, then create enrollment token with `docker compose exec backend python scripts/create_enrollment_token.py`. Review and run `agent/packaging/install-agent.sh` on the authorized endpoint. Check `systemctl status forgeguard-agent` and journal logs. Do not expose backend or database ports publicly.

## Remaining production acceptance gates
- Run full CI and security scans; resolve findings.
- Install agent on both Ubuntu versions and verify host telemetry under service account.
- Confirm login, live feed, RBAC, CSRF rejection, invalid TLS rejection, and external /metrics denial.
- Create/modify a harmless monitored test file; confirm incident and audit trail.
- Interrupt backend for 30 minutes; compare event IDs and queue counts before/after; verify recovery and record any evictions.
- Run 24–72 hours, record latency, CPU/RAM, uptime, dropped events and restart behavior.
- Back up PostgreSQL and OpenSearch using supported database dump and snapshot mechanisms; restore into an isolated instance and compare records. Document recovery time and recovery point.
- Capture actual dashboard screenshots, publish test logs with secrets redacted, tag stable release only after gates pass.

## Operator checks and rollback

1. Save the previous image digest, rule files and configuration securely before changing a deployment. Make a database backup and an OpenSearch snapshot. Verify restore access in an isolated environment.
2. For a new host, inspect the generated OpenSearch configuration and actual service UID before mounting files. Keep signing keys and admin keys outside runtime mounts. Mount the CA certificate, node certificate and node private key only. The writer needs the specific index, template and policy permissions used by backend/app/search.py. Confirm storage readiness before enrolling endpoints.
3. Check the TLS hostname, open /login and verify the dashboard shows an authenticated connection. Query /health/ready using the intended route and confirm both storage dependencies. Check external access to /metrics is blocked.
4. On the authorized endpoint verify the unit using systemctl status forgeguard-agent and journalctl -u forgeguard-agent. Remove the single-use enrollment token from the configuration after registration. Do not delete the queue to hide a delivery fault.
5. For an unexpected deployment failure, stop new enrollment, preserve the endpoint queues and roll back to the recorded image and rules. Restore database or search state only from a verified matching backup when necessary. Confirm readiness, queue drain, live event delivery and incident history before returning to service.

## Deployment review

- The Compose service mounts only the OpenSearch node key, node certificate and root certificate. The certificate generator creates the node key with mode 0600. Arrange ownership so the container service user can read its own key. Never mount the signing key or admin key in the backend.
- Only explicitly listed environment variables reach the API container. Fill the required entries in .env.example. Use a URL-safe database password and ensure the database URL matches the PostgreSQL settings. Validate the rendered Compose configuration privately because it can contain secrets.
- The default Compose backend network is internal. External webhooks require an approved internal relay or a separately reviewed egress configuration. The lab uses a local receiver only.
- Search policy initialization is a startup requirement. If startup fails, verify template, policy, certificate and writer permissions before restarting. Confirm the public reverse proxy blocks the metrics endpoint.
- Run a single API worker. The correlation lock, browser subscribers and anomaly histories are local to one process. Do not deploy multiple replicas without shared coordination and message distribution.
- When a notification fails three times, inspect the notifications table and the receiver before manually reconciling delivery. Pending rows survive restart. An accepted webhook could be repeated after a crash before status commit. The receiver must honor Idempotency-Key to prevent duplicate side effects.
- The default systemd sandbox restricts process visibility. Verify coverage under the service identity. An unreadable file now emits a monitoring health event and retains its last baseline. Review telemetry for private data before enabling collection. Named credential masking is best effort and does not guarantee removal of every secret.
