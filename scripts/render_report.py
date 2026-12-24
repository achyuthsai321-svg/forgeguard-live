"""Build a portable offline report from reviewed, non-secret validation outputs."""

import base64
import csv
import json
import re
from pathlib import Path

from scripts.check_soak import check


def main():
    root = Path("docs/evidence")
    check(root, 130)
    lab = json.loads((root / "live.json").read_text())
    model = json.loads((root / "anomaly.json").read_text())["combined"]
    recovery = lab["recovery"]

    def tests(name):
        return int(re.search(r"(\d+) passed", (root / name).read_text())[1])

    passed = tests("tests.txt") + tests("integration.txt")
    coverage = re.search(r"Total coverage: ([.\d]+%)", (root / "tests.txt").read_text())[1]
    with (root / "samples.csv").open() as f:
        rows = list(csv.DictReader(f))

    def plot(field, title, color):
        values = [float(r[field]) for r in rows]
        high = max(max(values), 0.0001)
        points = " ".join(
            f"{float(r['elapsed_s']) / lab['elapsed_s'] * 500:.2f},{110 - v / high * 100:.2f}"
            for r, v in zip(rows, values)
        )
        return f"""<article><h3>{title}</h3><small>Peak {max(values):g}</small>
        <svg viewBox="0 0 500 123" aria-label="{title}" role="img">
        <path d="M0 10H500M0 60H500M0 110H500" stroke="#dbe4ed"/>
        <polyline points="{points}" stroke="{color}" stroke-width="2.5" fill="none" /></svg>
        <footer><span>0 s</span><span>{lab["elapsed_s"]:g} s</span></footer></article>"""

    def image(name):
        return base64.b64encode(Path(f"docs/images/{name}.png").read_bytes()).decode()

    cards = "".join(
        f"<article><small>{name}</small><strong>{value}</strong></article>"
        for name, value in [
            ("Passing tests", passed),
            ("Line coverage", coverage),
            ("Documents indexed", lab["events_indexed"]),
            ("Recorded drops", lab["dropped"]),
        ]
    )
    table = "".join(
        f"""<tr><td>{label}</td><td>{lab[k + "_cpu_pct"]["mean"]}%</td><td>{lab[k + "_cpu_pct"]["peak"]}%</td><td>{lab[k + "_rss_mib"]["mean"]:.2f}</td><td>{lab[k + "_rss_mib"]["peak"]:.2f}</td></tr>"""
        for k, label in [("agent", "Agent"), ("api", "API")]
    )
    html = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>ForgeGuard Live | Release review</title>
    <style>*{box-sizing:border-box}body{margin:auto;max-width:1080px;padding:4%;background:#f2f6fa;color:#142638;font:16px/1.55 system-ui,sans-serif}
    header{background:#0b1c2d;color:white;padding:32px;border-radius:16px}header small{color:#60ebc9}
    h1{font-size:clamp(32px,5vw,54px);margin:.2em 0;line-height:1.08;letter-spacing:-.04em}
    h2{letter-spacing:-.03em;margin-top:32px}h3{margin:0}p{max-width:84ch}
    aside{background:#ffedc6;padding:14px 18px;border-left:5px solid #d49021;margin-top:18px}
    section{display:grid;grid-template-columns:repeat(2,1fr);gap:12px;margin-top:16px}.k{grid-template-columns:repeat(4,1fr)}
    article,details{padding:18px;border:1px solid #d8e2eb;border-radius:12px;background:white;break-inside:avoid}
    strong{display:block;font-size:30px}small{color:#456074;font-size:12px;text-transform:uppercase;letter-spacing:.07em;font-weight:bold}
    svg,img{display:block;width:100%;margin-top:12px;border-radius:6px}footer{display:flex;justify-content:space-between;font-size:13px;color:#526e83}
    table{width:100%;text-align:right;border-collapse:collapse}td,th{padding:9px 4px;border-bottom:1px solid #d2dee9}td:first-child,th:first-child{text-align:left}
    summary{cursor:pointer;font-weight:bold}details{margin-top:12px}
    @media(max-width:720px){section{grid-template-columns:1fr}.k{grid-template-columns:1fr 1fr}article{padding:12px}table{font-size:12px}}
    @media print{body{padding:0;font-size:12px}h2{break-after:avoid}header{background:white;color:black}details:not([open]){display:none}}</style>"""
    html += f"""<header><small>Security engineering &nbsp; / &nbsp; Release review</small>
    <h1>ForgeGuard Live</h1>Linux endpoint monitoring · Single-host validation</header>
    <aside><b>Lab verified · Production approval pending</b><br>The monitored window lasted {lab["elapsed_s"]:g} seconds. The required 24-hour stability run has no passing result in this release.</aside>
    <section class="k">{cards}</section>
    <h2>01 &nbsp; Recovery after an API interruption</h2>
    <p>The agent kept collecting while the API was offline for at least {recovery["offline_s"]} seconds.
    The test matched <b>{recovery["recovered"]} of {recovery["queued"]} buffered event IDs</b> in OpenSearch.
    It confirmed an empty queue and indexed records {recovery["queue_drain_s"]} seconds after readiness.
    The monitoring window began after recovery.</p>
    <section>{plot("indexed", "Indexed documents", "#087e78")}{plot("heartbeat_age_s", "Heartbeat age in seconds", "#4257be")}</section>
    <h2>02 &nbsp; What the analyst saw</h2>
    <p>Two edits to a temporary policy file produced one investigation with two hits. Deletion opened a critical incident. The local receiver recorded {lab["webhooks"]} notifications. Resolution updated the incident record only.</p>
    <details open><summary>Dashboard at deletion</summary><img alt="ForgeGuard incident queue after the file deletion" src="data:image/png;base64,{image("dashboard")}"></details>
    <details><summary>Earlier investigation</summary><img alt="Analyst investigating the repeated file edits" src="data:image/png;base64,{image("triage")}"></details>
    <h2>03 &nbsp; Detection quality</h2><section>
    <article><small>Rules · regression set</small><strong>9 → 0</strong>Benign matches on 60 hand-labeled examples after tuning. All seven positive controls still matched. These examples were used in development.</article>
    <article><small>Model · synthetic stream</small><strong>{model["tp"]} / 50</strong>Injected resource shifts detected. {model["fp"]} of 500 normal observations triggered a signal. {model["fn"]} shifts went undetected. This measures workload changes, not malware detection.</article></section>
    <h2>04 &nbsp; Resource measurements</h2>
    <table><tr><th>Process</th><th>Mean CPU</th><th>Peak CPU</th><th>Mean MiB</th><th>Peak MiB</th></tr>{table}</table>
    <p>{lab["samples"]} samples. CPU is relative to one logical core. Memory is resident set size. The agent sampled up to three processes and two network connections every two seconds. Storage engines and browser usage are excluded.</p>
    <section>{plot("agent_cpu", "Agent CPU (%)", "#087e78")}{plot("api_cpu", "API CPU (%)", "#4257be")}</section>
    <h2>05 &nbsp; Before deployment</h2>
    <p>Complete the 24-hour test on a persistent host, validate the systemd service on a separate endpoint, exercise backup restoration and repeat the workload tests at the intended fleet size. Follow docs/LAB.md and docs/DEPLOYMENT.md in the source package.</p></html>"""
    Path("docs/Review.html").write_text(html, encoding="utf-8")


if __name__ == "__main__":
    main()
