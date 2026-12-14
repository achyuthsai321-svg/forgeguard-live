# ForgeGuard Live

**Continuous Linux endpoint security monitoring, threat detection and incident management.**

![Release candidate](https://img.shields.io/badge/release-v0.1.0--rc-blue) ![License](https://img.shields.io/badge/license-Apache--2.0-green) ![Python](https://img.shields.io/badge/python-3.12-blue)

ForgeGuard Live is an open-source security engineering project that brings Linux endpoint telemetry, security rules, anomaly scoring and incident investigation into one centralized platform. It is designed for small infrastructure teams and security analysts who need visibility into multiple machines, including during temporary network outages.

> **Release status:** Development release candidate. Core agent tests have passed; full backend integration, cloud deployment and continuous uptime are not yet verified. Response actions are simulated, not executed on endpoints.

## Dashboard preview

![ForgeGuard dashboard with sample incidents and live event feed](docs/images/dashboard.png)

The screenshot renders the repository's actual HTML and JavaScript using mocked API and WebSocket data. It demonstrates the interface, not a live security deployment. Agent counts and incident counts are sample values.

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
- **Security:** certificate verification, expiring enrollment, token rotation/revocation, session authentication, role checks, CSRF and WebSocket origin checks. Integration verification remains pending.
- **Operations:** Docker Compose, systemd, Alembic migrations, metrics, tracing and CI/security workflow definitions.

## Authentication interface

![ForgeGuard login interface preview](docs/images/login.png)

The login screen is rendered from the project frontend; successful production authentication has not been demonstrated by this image.

## Example workflow

1. Enroll an authorized Ubuntu endpoint using a short-lived token.
2. Collect baseline telemetry and send events over verified HTTPS.
3. Modify a harmless monitored test file in an isolated lab.
4. Evaluate the file integrity event against configured rules and group matching detections into an incident.
5. Review the incident through the dashboard and record a simulated response.
6. Temporarily interrupt connectivity, then verify queued event delivery after restoration.

This is the intended acceptance demonstration; the complete workflow still requires a deployed backend.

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
python -m pip install -e '.[dev]'
pytest -m 'not integration and not host'
```

For isolated agent checks:

```bash
pytest --noconftest -q tests/test_buffer.py tests/test_fim.py tests/test_collectors.py tests/test_resource_limits.py -m 'not host'
```

### Deploy the central platform

Use a dedicated authorized Ubuntu VPS with Docker Engine, Compose, DNS and a firewall. Copy `.env.example` to `.env`, configure unique secrets and the public hostname, generate certificates and provision the restricted OpenSearch user. **Do not start with placeholder credentials.** Follow the full [deployment guide](docs/DEPLOYMENT.md) before running:

```bash
docker compose config
docker compose up --build -d
docker compose ps
```

Bootstrap the administrator and enrollment token using the documented scripts. Install the systemd agent on a separate authorized Ubuntu endpoint. Never expose database ports or commit private keys.

## Validation and engineering evidence

| Check | Result |
|---|---|
| Isolated agent tests (previous preparation run) | 11 passed; 1 host test deselected |
| Frontend preview | Rendered in Chromium with mocked API and socket |
| Full backend suite | Pending; dependencies unavailable in preparation environment |
| PostgreSQL / OpenSearch integration | Pending |
| Ubuntu host and VPS deployment | Pending |
| Security scans, backup restore and 24–72 hour soak test | Pending |

See [validation notes](docs/VALIDATION.md) and [agent test output](docs/agent-test-results.txt). No uptime, throughput, detection accuracy or production security guarantee is claimed.

## Limitations and roadmap

Polling can miss short-lived processes; the first release is Linux-only and single-server. Cross-database consistency, independent WebSocket queues, full integration testing and operational recovery require further work. Future milestones include eBPF/Falco integration, stronger event delivery guarantees, signed packages, MFA and horizontal scaling.

## Contributing and responsible use

Open an issue describing reproducible behavior, expected results and sanitized logs. For changes, add focused tests and run the CI checks. Report vulnerabilities according to [SECURITY.md](SECURITY.md). Monitor only systems you own or have permission to administer; do not publish credentials or sensitive telemetry.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
