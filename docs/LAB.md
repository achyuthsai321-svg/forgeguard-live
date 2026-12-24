# Controlled Linux endpoint lab

## What runs

One local Linux endpoint, Uvicorn, PostgreSQL 16, OpenSearch 2.18.0 with certificate verification, Chromium and a local HTTP notification sink run under an unprivileged lab account. The browser signs in, opens an authenticated WebSocket, and reviews real file events. The agent changes nothing on the endpoint. The test harness writes and deletes only its own disposable policy.conf.

Use a dedicated Ubuntu 24.04 x86-64 VM. Reserve 8 GB RAM and several GB of disk and keep ports 8443, 9200, 9300 and 15432 free on loopback. These are suggested resources, not measured minimums. Do not use production databases or credentials. Telemetry contains process arguments and network metadata. The private .lab directory contains live secrets, sample data and logs. Keep it out of Git and dispose of the test VM after exporting reviewed results.

## Install prerequisites

Install Python 3.12 and its venv support, OpenSSL, a local PostgreSQL 16 binary distribution, and the [OpenSearch 2.18.0 Linux archive](https://artifacts.opensearch.org/releases/bundle/opensearch/2.18.0/opensearch-2.18.0-linux-x64.tar.gz). Verify the archive against its publisher's checksum before unpacking. Use a clean extraction with its bundled JDK, owned by the lab user. The lab starts its own local database and uses a fresh configuration copy. It does not require Docker.

Run from the repository root. Adjust both installation paths for your machine.

~~~bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -c requirements-lab.lock -e '.[dev]' -r lab-requirements.txt
python -m playwright install --with-deps chromium
export FG_OS_HOME="$HOME/opensearch-2.18.0"
export FG_PG_BIN="/usr/lib/postgresql/16/bin"
test -x "$FG_OS_HOME/bin/opensearch"
test -x "$FG_PG_BIN/initdb"
python -m pytest -q -m 'not integration'
python -m scripts.evaluate_rules
bash scripts/lab.sh 130
~~~

The browser installer may need administrative permission to install OS libraries. Run lab.sh itself as a normal user. If Chromium is already installed, LAB_CHROME can point to its executable. The Playwright lab browser pins the generated certificate's public key for its temporary session. The agent and search client validate the issuing CA. The local server uses development settings, loopback URLs and fresh secrets. No public endpoint is created.

## Complete a real 24-hour run

Keep the host awake and powered, ensure adequate free disk, and use a persistent terminal. Choose one method below. Both start a new isolated run. Do not combine results from multiple runs.

~~~bash
bash scripts/lab.sh 86400
~~~

For a host with a persistent user systemd manager, the optional wrapper runs the same command as a user service. A user manager that stops on logout will interrupt the run. Keep the account logged in or use an existing persistent session.

~~~bash
bash scripts/soak24.sh
journalctl --user -u forgeguard-soak -f
~~~

The script prints a private run directory and spends additional time on startup and the browser walkthrough. Use that run's exact path below. The host must not suspend during the test.

~~~bash
RUN_DIR="$(ls -td .lab/run-* | head -1)"
tail -5 "$RUN_DIR/output/samples.csv"
python -m scripts.check_soak "$RUN_DIR/output"
~~~

A completed short run can be checked using **--minimum 130** for a 130-second test. The default check requires 86,400 elapsed seconds. Failure, interruption or a missing summary is incomplete. Inspect output/api.log, output/agent.log, pg.log and os.log privately. Never upload the entire run folder. The launcher stops its child services on exit and retains the local run folder.

## Measurement protocol

- The standalone agent sends a heartbeat every five seconds, samples a maximum of three processes and two connections every two seconds and scans one disposable file every two seconds. This intentionally bounded profile differs from default deployment settings.
- Start the timed window after login, two edits, one deletion, incident status changes, logout and a controlled API crash and recovery. Sample roughly every two seconds for short tests and every 15 seconds for runs of at least ten minutes.
- CPU is psutil process percentage where 100% is one logical CPU. RSS is resident process memory in MiB. Means are arithmetic sample means. Neither includes PostgreSQL, OpenSearch, Chromium or the operating system.
- Require readiness, both processes alive, the expected healthy endpoint, heartbeat age below 30 seconds, no recorded queue evictions, sample gaps below 45 seconds and continuing index growth at least once per minute. Positive queue depth is recorded and may be transient. These checks cannot exclude interruptions between samples.
- The document count includes pre-measurement events from the same endpoint. The independent evidence checker cross-checks the CSV and JSON. It does not establish authenticity of files supplied by third parties.
- Optional outputs to review for sharing include live.json, samples.csv and redacted test summaries. Inspect screenshots separately for identifying data.

## Deployment boundary

For a separate VPS and systemd endpoint use [DEPLOYMENT.md](DEPLOYMENT.md). The local lab exercises the agent process directly, so service sandbox visibility and external firewall rules need separate validation.

## Failure injection and recovery

The harness terminates its own disposable Uvicorn child after browser checks. The agent remains running for at least twelve seconds without the API. The harness snapshots pending SQLite IDs, starts a replacement API, waits for readiness and allows 90 seconds to drain the queue. A search query must return the same IDs for that agent. The reported recovery duration includes refreshing the index and checking the IDs. It excludes service startup. The indexed count includes the warm-up and outage stages. This protocol does not test storage loss or a prolonged network partition.

The model starts scoring after 50 prior valid observations. Runs of 120 seconds or longer must record an indexed score. The standalone checker expects the new recovery fields and rejects older traces. Each call to the launcher starts a fresh database and index.

To regenerate the local walkthrough, run the following after reviewing all screenshots for sensitive information. The renderer requires FFmpeg with drawtext, libx264 and Liberation Sans in /usr/share/fonts/truetype/liberation. It overwrites the target movie, so use a new filename.

~~~bash
python -m scripts.render_demo "$RUN_DIR/output" review-copy.mp4
~~~
