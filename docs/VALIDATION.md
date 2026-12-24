# Release review

**Decision — suitable for a supervised lab demonstration. Production sign-off is pending.**

The [original source](https://github.com/achyuthsai321-svg/forgeguard-live/commit/1546063e844564adcad342d601780cb9f195d343) was revised and tested with one Linux agent, a separate HTTPS API process, PostgreSQL 16, OpenSearch 2.18 and Chromium on one machine. The [live result](evidence/live.json) and [time series](evidence/samples.csv) are from the same run. The two earlier short traces in this directory describe the previous revision only.

| Phase | Observed result |
|---|---|
| Backend | [84 unit and host tests](evidence/tests.txt) passed with 82.73% coverage. [Three integration checks](evidence/integration.txt) verified migration, search policy and document idempotency. |
| Endpoint | HTTPS enrollment passed. Maximum sampled heartbeat age was 5.9 seconds. |
| Collection | Process, network, system metrics and file changes appeared in search. 453 documents included setup traffic and 19 scored records. |
| Browser | Chromium login, live WebSocket, mobile width, investigation, resolution and logout passed. |
| Detection | Two edits grouped into one incident. Deletion raised a critical alert. Two local webhooks arrived. |
| False alerts | The [rule regression](evidence/rules.json) changed from 9/60 to 0/60 benign matches on the tuning set with 7/7 positive controls retained. See [model results](MODEL.md) for a separate experiment. |
| Resource usage | 64 process samples over 130 seconds. No queue evictions were reported. |
| Stability | Pending. The attempted full-day run retained only one sample at 15 seconds and no final summary. Repeat on a persistent host using the [24-hour procedure](LAB.md#complete-a-real-24-hour-run). |
| Deployment | [Lab](LAB.md) and [VPS](DEPLOYMENT.md) procedures included. The VPS and Docker deployment were not executed. |
| Demonstration | [35-second captioned walkthrough](demo.mp4) assembled from seven screenshots of the working lab. |

## Controlled crash

The lab stopped only its own API process. After 12.01 seconds without that process the agent had 36 buffered IDs. Within 14.57 seconds after the replacement was ready, the queue was empty and search returned the same 36 IDs. The short monitoring interval started after the recovery. Matching this snapshot cannot establish lossless delivery for all workloads.

| Process | Mean CPU | Peak CPU | Mean RSS MiB | Peak RSS MiB |
|---|---:|---:|---:|---:|
| AGENT | 1.83% | 5.3% | 45.1 | 45.1 |
| API | 4.15% | 44.2% | 213.87 | 214.81 |

100% is one logical CPU. The two-second profile sampled up to three processes and two sockets. Storage engines and Chromium are excluded. The results include normal variation from other work on the lab host.

## Engineering checks

The isolated Python 3.12 installation passed pip check. The dependency audit initially flagged the previous pytest release. After updating test dependencies, pip-audit reported no known findings on the pinned set. Bandit reported zero medium or high findings in backend, agent and scripts. Ruff, shell syntax, JavaScript syntax and YAML parsing passed. These checks do not certify security. The three integration checks also passed again after updating the test runner, during setup of a separate full-day run. This does not establish its uptime. A Starlette test-client deprecation warning remains.

~~~bash
python -m pytest -q -m 'not integration' --cov=backend --cov=agent --cov-fail-under=80
python -m scripts.check_soak docs/evidence --minimum 130
python -m scripts.evaluate_rules
python -m scripts.evaluate_anomaly
python -m scripts.render_report
~~~

## GitHub checks

The [security workflow](../.github/workflows/security.yml) runs separate container and filesystem scans. Both require the pinned Trivy action to resolve and both fail on matching HIGH or CRITICAL findings. The container job filters findings without a fix. The filesystem job checks dependencies, secrets and configuration. A setup failure leaves the scan result unknown.

Open the [Security runs](https://github.com/achyuthsai321-svg/forgeguard-live/actions/workflows/security.yml) for the exact commit. Inspect the failed step first. When Trivy produces output, download the container-scan or filesystem-scan artifact. A successful Docker build alone does not establish a passing scan.

## Release blockers

- Verify uninterrupted 24-hour observation and a longer network outage with a separate machine.
- Build and scan container images in CI. Validate service permissions, the TLS proxy, outbound delivery and backup restoration in staging.
- Load-test multiple agents. OpenSearch writes and PostgreSQL commits are not atomic across databases. Browser sends and synchronous indexing can delay ingestion. Session logout clears the browser cookie. Global session revocation is not implemented.
- Benchmark independent telemetry with analyst labels before claiming detection accuracy. Responses are simulated.
