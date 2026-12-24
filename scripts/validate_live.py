"""Local-only integration run. Use an empty, disposable lab DB and separate endpoint state."""

import argparse
import csv
import json
import os
import secrets
import ssl
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import psutil
from playwright.sync_api import sync_playwright
from sqlalchemy import select

from backend.app.auth import hash_password
from backend.app.database import SessionLocal
from backend.app.models import Agent, Role, User
from backend.app.search import client as search

out = Path(os.environ["LAB_DIR"]).resolve()
out.mkdir(mode=0o700, parents=True, exist_ok=True)
url = "https://127.0.0.1:8443"
cert = os.environ["LAB_CERT"]
ca = os.environ.get("LAB_CA", os.environ["OPENSEARCH_CA_CERT"])
email = "analyst@example.com"
password = secrets.token_urlsafe(28)
children = []
hooks = []


class Sink(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        hooks.append(json.loads(self.rfile.read(int(self.headers["content-length"])))["text"])
        self.send_response(204)
        self.end_headers()


def launch(name, args, env):
    with (out / (name + ".log")).open("wb") as log:
        p = subprocess.Popen(
            [sys.executable, "-m", *args], env=env, stdout=log, stderr=subprocess.STDOUT
        )
    children.append(p)
    return psutil.Process(p.pid)


def until(fn, timeout=35):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(c.poll() is not None for c in children):
            raise RuntimeError("Lab service exited. Inspect local logs")
        try:
            result = fn()
            if result:
                return result
        except httpx.TransportError:
            pass
        time.sleep(0.4)
    raise TimeoutError("Condition did not become true")


def run(seconds):
    if os.environ["PUBLIC_URL"] != url or any(
        urlsplit(os.environ[k]).hostname not in ("127.0.0.1", "localhost")
        for k in ("DATABASE_URL", "OPENSEARCH_URL")
    ):
        raise SystemExit("Use dedicated local services only")
    with SessionLocal() as db:
        if db.scalar(select(User)) or db.scalar(select(Agent)):
            raise SystemExit("Use a fresh lab database")
        db.add(User(email=email, role=Role.ADMIN, password_hash=hash_password(password)))
        db.commit()
    sink = ThreadingHTTPServer(("127.0.0.1", 0), Sink)
    threading.Thread(target=sink.serve_forever, daemon=True).start()

    def start_api(name):
        return launch(
            name,
            [
                "uvicorn",
                "--timeout-graceful-shutdown",
                "4",
                "backend.app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                "8443",
                "--ssl-keyfile",
                os.environ["LAB_KEY"],
                "--ssl-certfile",
                cert,
            ],
            {
                **os.environ,
                "NOTIFICATION_WEBHOOK_URL": f"http://127.0.0.1:{sink.server_port}/alert",
            },
        )

    backend = start_api("api")
    api = httpx.Client(
        base_url=url, verify=ssl.create_default_context(cafile=ca), trust_env=False, timeout=10
    )
    until(lambda: api.get("/health/ready").is_success)
    print("Backend ready")
    assert api.get("/").status_code == 401

    def login():
        api.post(
            "/api/v1/auth/login", json={"email": email, "password": password}
        ).raise_for_status()
        api.headers["X-CSRF-Token"] = api.get("/api/v1/auth/me").json()["csrf"]

    login()
    ticket = (
        api.post("/api/v1/enrollment-tokens", json={"label": "local-validation"})
        .raise_for_status()
        .json()["token"]
    )
    state = out / "state"
    watched = state / "policy.conf"
    state.mkdir(mode=0o700)
    watched.write_text("revision=1")
    agent_env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "PYTHONPATH", "LANG")}
    agent_env.update(
        ENROLLMENT_TOKEN=ticket,
        CA_BUNDLE=ca,
        BACKEND_URL=url,
        MONITORED_PATHS=str(watched),
        STATE_DIR=str(state),
        HEARTBEAT_INTERVAL_SECONDS="5",
        COLLECTION_INTERVAL_SECONDS="2",
        FIM_INTERVAL_SECONDS="2",
        PROCESS_LIMIT="3",
        CONNECTION_LIMIT="2",
        NO_PROXY="*",
    )
    agent = launch("agent", ["agent.forgeguard_agent.main"], agent_env)
    until(lambda: (state / "fim-baseline.json").exists())
    aid = json.loads((state / "credentials.json").read_text())["agent_id"]
    print("Agent enrolled")

    def frame(page, n):
        page.wait_for_timeout(350)
        page.screenshot(path=out / f"{n}.png")

    with sync_playwright() as pw:
        import base64
        import hashlib

        public = subprocess.check_output(["openssl", "x509", "-in", cert, "-pubkey", "-noout"])
        encoded = subprocess.check_output(
            ["openssl", "pkey", "-pubin", "-outform", "DER"], input=public
        )
        pin = base64.b64encode(hashlib.sha256(encoded).digest()).decode()
        browser = pw.chromium.launch(
            executable_path=os.getenv("LAB_CHROME"),
            args=["--ignore-certificate-errors-spki-list=" + pin],
        )
        page = browser.new_page(viewport={"width": 1440, "height": 810})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.set_default_timeout(18000)
        page.goto(url + "/login")
        frame(page, 0)
        page.fill("#email", email)
        page.fill("#password", password)
        page.click("button")
        page.wait_for_selector("#socket.live")
        page.wait_for_function("document.querySelector('#healthy').textContent==='1'")
        page.wait_for_selector(".event")
        frame(page, 1)
        print("Dashboard live")
        watched.write_text("revision=2")
        page.wait_for_selector(".item:has-text('Sensitive file modified')")
        page.wait_for_selector(".event:has-text('Sensitive file modified')")
        frame(page, 2)
        watched.write_text("revision=3")
        page.wait_for_selector(".item:has-text('2 hits')")
        frame(page, 3)
        page.get_by_role("button", name="Investigate", exact=True).click()
        page.wait_for_selector(".item:has-text('investigating')")
        frame(page, 4)
        watched.unlink()
        page.wait_for_selector(".item:has-text('Sensitive file deleted')").click()
        frame(page, 5)
        page.get_by_role("button", name="Resolve", exact=True).click()
        page.wait_for_selector(".item:has-text('resolved')")
        frame(page, 6)
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.body.scrollWidth<=innerWidth")
        assert not errors, errors
        page.click("#logout")
        page.wait_for_url(url + "/login")
        browser.close()
    print("Browser passed")
    incidents = api.get("/api/v1/incidents").raise_for_status().json()

    def incident(rule):
        return next(i for i in incidents if i["agent_id"] == aid and i["rule_id"] == rule)

    assert incident("FG-LINUX-003")["event_count"] == 2
    assert incident("FG-LINUX-003")["status"] == "investigating"
    assert incident("FG-LINUX-004")["status"] == "resolved"
    until(lambda: len(hooks) >= 2)
    assert sum("Sensitive file modified" in x for x in hooks) == 1
    assert sum("Sensitive file deleted" in x for x in hooks) == 1
    search().indices.refresh(index="forgeguard-events-*")

    def count():
        return search().count(
            index="forgeguard-events-*", body={"query": {"term": {"agent_id": aid}}}
        )["count"]

    docs = api.get("/api/v1/events?size=500").raise_for_status().json()
    types = sorted({d["event_type"] for d in docs if d["agent_id"] == aid})
    assert {"process", "network", "system_metric", "file_integrity"} <= set(types), types
    print("Webhook, correlation and search passed", types)
    # Stop only the child API created by this harness. Keep the endpoint collecting.
    import sqlite3

    server = next(child for child in children if child.pid == backend.pid)
    server.kill()  # Abrupt failure of this disposable child only.
    server.wait(timeout=15)
    children.remove(server)
    offline = time.monotonic()
    time.sleep(12)

    def queued():
        with sqlite3.connect(state / "events.sqlite3") as queue:
            return queue.execute("SELECT event_id, attempts FROM events").fetchall()

    buffered = queued()
    assert len(buffered) >= 2 and any(attempt for _, attempt in buffered)
    ids = [eid for eid, _ in buffered]
    outage_s = round(time.monotonic() - offline, 2)
    backend = start_api("api-restart")
    until(lambda: api.get("/health/ready").is_success)
    restored = time.monotonic()
    until(lambda: not queued(), timeout=90)
    search().indices.refresh(index="forgeguard-events-*")
    result = search().search(
        index="forgeguard-events-*",
        body={
            "size": len(ids),
            "query": {
                "bool": {"filter": [{"terms": {"event_id": ids}}, {"term": {"agent_id": aid}}]}
            },
        },
    )
    hits = result["hits"]["hits"]
    assert sorted(h["_source"]["event_id"] for h in hits) == sorted(ids)
    assert len(hooks) == 2
    recovery = dict(
        offline_s=outage_s,
        queued=len(ids),
        recovered=len(hits),
        queue_drain_s=round(time.monotonic() - restored, 2),
    )
    print("Restart verified", recovery)
    samples = []
    started = time.monotonic()
    last_login = started
    last_count = count()
    last_progress = started
    for proc in (agent, backend):
        proc.cpu_percent()
    with (out / "samples.csv").open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "elapsed_s",
                "agent_cpu",
                "agent_rss_mib",
                "api_cpu",
                "api_rss_mib",
                "indexed",
                "heartbeat_age_s",
                "queue",
                "drops",
            ]
        )
        while True:
            time.sleep(
                min(15 if seconds >= 600 else 2, max(0.1, seconds - (time.monotonic() - started)))
            )
            now = time.monotonic()
            if now - last_login > 21600:
                login()
                last_login = now
            assert all(c.poll() is None for c in children)
            assert api.get("/health/ready").is_success
            a = api.get("/api/v1/agents").raise_for_status().json()[0]
            assert a["id"] == aid and a["status"] == "healthy"
            age = (
                datetime.now(timezone.utc) - datetime.fromisoformat(a["last_heartbeat_at"])
            ).total_seconds()
            indexed = count()
            if indexed > last_count:
                last_progress = now
            last_count = indexed

            with sqlite3.connect(state / "events.sqlite3") as q:
                drop = q.execute("SELECT value FROM state WHERE key='dropped_events'").fetchone()
            drops = int(drop[0]) if drop else 0
            prev = samples[-1][0] if samples else 0
            row = [round(now - started, 3)]
            for proc in (agent, backend):
                row.extend([proc.cpu_percent(), round(proc.memory_info().rss / 2**20, 2)])
            row.extend([indexed, round(age, 2), a["queue_depth"], drops])
            samples.append(row)
            writer.writerow(row)
            f.flush()
            assert now - last_progress < 60 and age < 30 and not drops and row[0] - prev < 45
            if now - started >= seconds:
                break

    def stats(i):
        vals = [r[i] for r in samples]
        return {"mean": round(statistics.mean(vals), 2), "peak": max(vals)}

    result = dict(
        elapsed_s=samples[-1][0],
        samples=len(samples),
        passed_24h=now - started >= 86400,
        agent_cpu_pct=stats(1),
        agent_rss_mib=stats(2),
        api_cpu_pct=stats(3),
        api_rss_mib=stats(4),
        event_types=types,
        events_indexed=last_count,
        heartbeat_age_s=stats(6),
        queue=stats(7),
        dropped=drops,
        recovery=recovery,
        scored_documents=search().count(
            index="forgeguard-events-*", body={"query": {"exists": {"field": "anomaly_score"}}}
        )["count"],
        webhooks=len(hooks),
        verified=[
            "HTTPS enrollment",
            "heartbeat",
            "search",
            "WebSocket",
            "mobile width",
            "investigate",
            "resolve",
            "logout",
            "grouped modification",
            "deletion",
        ],
    )
    if seconds >= 120:
        assert result["scored_documents"] > 0, "Anomaly warm-up failed"
    print(json.dumps(result))
    (out / "live.json").write_text(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=86400)
    if not __debug__:
        raise SystemExit("Assertions must be enabled")
    try:
        run(parser.parse_args().seconds)
    finally:
        for child in reversed(children):
            child.terminate()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
