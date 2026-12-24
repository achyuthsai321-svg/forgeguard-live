# ForgeGuard Live

**Linux endpoint monitoring and incident triage for a security operations lab**

A monitored file changes twice and then disappears. ForgeGuard groups both edits into one incident, raises a separate critical alert for deletion and lets an analyst track the investigation from a live browser console.

[Watch the 35-second walkthrough](docs/demo.mp4) · [Reproduce the lab](docs/LAB.md) · [Review test evidence](docs/VALIDATION.md) · [Deployment guide](docs/DEPLOYMENT.md)

![Live lab dashboard with grouped modification and critical deletion incidents](docs/images/dashboard.png)

**Release candidate · single-host lab** — 87 tests passed. After an API crash the agent recovered 36/36 buffered events. The following 130-second monitoring run ended with 453 indexed documents, including setup traffic. A continuous 24-hour pass is outstanding.

## What failed during testing

A new event could inherit retry delays from the entire backlog. The first outage test exceeded a 90-second recovery deadline. The agent now stores retry timing per event. After the fix, all captured IDs were present in search within 14.57 seconds of API readiness. The agent retains batches until the server accounts for every row as accepted or duplicated.

Incident notifications now enter a PostgreSQL outbox in the same transaction as the incident. A separate delivery worker retries failures with a stable idempotency key. [Engineering notes and known limits](docs/VALIDATION.md) describe the remaining failure modes.

## Detection quality

A per-endpoint IsolationForest runs alongside a median absolute deviation detector. In a seeded synthetic stream, the combined score caught 40 of 50 injected workload shifts with one false alert among 500 normal observations. These are resource signals, not malware verdicts. [Read the comparison](docs/MODEL.md) or open the downloaded [offline review](docs/Review.html) in a browser.

## Reproduce the investigation

1. Follow the [Linux lab setup](docs/LAB.md) to install PostgreSQL 16, OpenSearch 2.18, Python dependencies and Chromium.
2. Run `bash scripts/lab.sh 130` from the project root under a dedicated unprivileged account. The script starts isolated services and enrolls one agent over HTTPS.
3. The test edits and deletes its own temporary file. Inspect [the investigation view](docs/images/triage.png) and compare the hit count with the two webhook deliveries.
4. Inspect the private run directory for your results. The [evidence checker](scripts/check_soak.py) requires a full day by default.

## Why this project exists

| Infrastructure challenge | ForgeGuard approach |
|---|---|
| Fragmented visibility across Linux servers | Centralized endpoint registration, heartbeats and telemetry |
| Suspicious process activity | Configurable YAML detection rules |
| Unexpected changes to sensitive files | Persistent file integrity baselines |
| Intermittent network connectivity | Bounded SQLite queue, retry and backoff |
| Repeated alerts | Time-window incident correlation and deduplication |
| Abnormal resource usage | IsolationForest anomaly scoring |
| Sensitive security information | TLS, agent credentials, browser authentication and RBAC |

## Architecture

![ForgeGuard event pipeline architecture](docs/images/architecture.png)

The intended deployment uses a central Ubuntu VPS and separate monitored Ubuntu endpoints. The agent collects periodic snapshots and queues events locally. Caddy terminates HTTPS; FastAPI validates agent credentials and event payloads. Detection and correlation generate incidents, PostgreSQL stores operational metadata, and OpenSearch indexes telemetry. Authenticated WebSockets stream updates to the browser. Prometheus and OpenTelemetry provide operational instrumentation.

## Core capabilities

- **Endpoint telemetry:** CPU, memory, process and network snapshots, file integrity changes and agent health.
- **Reliable delivery:** persistent SQLite buffering, bounded capacity, retry with exponential backoff and event identifiers. Queue limits can cause eviction; lossless delivery is not guaranteed.
- **Threat detection:** configurable YAML rules with severity levels; suspicious signals are not proof of compromise.
- **Incident management:** group related detections and maintain status and audit records. Response actions are simulation-only.
- **Anomaly scoring:** IsolationForest evaluates resource patterns; it is not a validated malware classifier.
- **Security:** certificate verification, expiring enrollment, token rotation/revocation, session authentication, role checks, CSRF and WebSocket origin checks.
- **Operations:** Docker Compose, systemd, Alembic migrations, metrics, tracing and CI/security workflow definitions.

## Technology stack

| Layer | Technology |
|---|---|
| Agent | Python, psutil, SQLite, systemd |
| Backend | FastAPI, Pydantic, SQLAlchemy |
| Storage | PostgreSQL, OpenSearch, Alembic |
| Detection | YAML rules, scikit-learn IsolationForest |
| Frontend | HTML, CSS, JavaScript, WebSockets |
| Deployment | Docker Compose, Caddy, Ubuntu 22.04/24.04 |
| Observability | Prometheus, OpenTelemetry |
| Quality | Pytest, GitHub Actions, security scanning workflows |

## Repository layout

```text
.
├── .github/workflows/   # CI and security checks
├── agent/               # Collectors, buffering, transport, systemd
├── backend/             # API, detection, storage, dashboard, migrations
├── deploy/              # TLS, reverse proxy, monitoring configuration
├── docs/                # Deployment, validation and visual assets
├── rules/               # Linux detection rules
├── scripts/             # Administrative and demo utilities
├── tests/               # Unit, integration and host tests
├── docker-compose.yml
├── pyproject.toml
├── SECURITY.md
└── README.md
```

## Getting started

### Local development checks

Python 3.12 is recommended. On Linux or WSL:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -c requirements-lab.lock -e '.[dev]'
pytest -m 'not integration and not host'
```

For isolated agent checks:

```bash
pytest --noconftest -q tests/test_buffer.py tests/test_fim.py tests/test_collectors.py tests/test_resource_limits.py -m 'not host'
```

## Limits

This is a single-host development lab. The separate VPS deployment, prolonged outage recovery and multi-host performance remain unverified. Polling may miss short-lived processes. Incident status changes update records only. Always review evidence before acting on a detection.

## Contributing and responsible use

Open an issue describing reproducible behavior, expected results and sanitized logs. For changes, add focused tests and run the CI checks. Report vulnerabilities according to [SECURITY.md](SECURITY.md). Monitor only systems you own or have permission to administer; do not publish credentials or sensitive telemetry.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
