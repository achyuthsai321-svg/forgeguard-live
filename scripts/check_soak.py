"""Independently validate the elapsed time, continuity and health evidence of a lab run."""

import argparse
import csv
import json
import math
import statistics
from pathlib import Path


def check(folder, minimum=86400):
    report = json.loads((folder / "live.json").read_text())
    with (folder / "samples.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != report["samples"] or len(rows) < 2:
        raise ValueError("Missing samples")
    if minimum <= 0 or report["dropped"] or report["webhooks"] != 2:
        raise ValueError("Invalid target, drops or notification count")
    if not {"process", "network", "file_integrity", "system_metric"}.issubset(
        report["event_types"]
    ):
        raise ValueError("Missing event type")
    recovery = report.get("recovery", {})
    if (
        not 0 < recovery.get("queued", 0) == recovery.get("recovered")
        or recovery.get("offline_s", 0) < 12
    ):
        raise ValueError("Unverified outage recovery")
    if report["elapsed_s"] >= 120 and report.get("scored_documents", 0) < 1:
        raise ValueError("Missing anomaly scores")
    for column, field in (
        ("agent_cpu", "agent_cpu_pct"),
        ("api_cpu", "api_cpu_pct"),
        ("agent_rss_mib", "agent_rss_mib"),
        ("api_rss_mib", "api_rss_mib"),
        ("heartbeat_age_s", "heartbeat_age_s"),
        ("queue", "queue"),
    ):
        values = [float(row[column]) for row in rows]
        if not all(math.isfinite(v) and v >= 0 for v in values):
            raise ValueError("Invalid measurement")
        if report[field] != {"mean": round(statistics.mean(values), 2), "peak": max(values)}:
            raise ValueError("Measurement disagrees with summary")
    previous = last_progress = count = 0
    for row in rows:
        at = float(row["elapsed_s"])
        new = int(row["indexed"])
        if not 0 < at - previous < 45:
            raise ValueError("Non-monotonic clock or excessive sample gap")
        if new > count:
            last_progress = at
        if new < count or at - last_progress >= 60:
            raise ValueError("Index stalled or lost documents")
        if not 0 <= float(row["heartbeat_age_s"]) < 30 or int(row["drops"]):
            raise ValueError("Stale agent or dropped events")
        previous, count = at, new
    if previous != report["elapsed_s"] or count != report["events_indexed"]:
        raise ValueError("Summary disagrees with trace")
    if previous < minimum or (minimum >= 86400 and not report["passed_24h"]):
        raise ValueError(f"Only {previous:.1f} seconds measured. Need {minimum} seconds.")
    return previous


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--minimum", type=int, default=86400)
    args = parser.parse_args()
    try:
        print(f"Verified {check(args.folder, args.minimum):.1f} seconds of lab monitoring.")
    except (OSError, ValueError, KeyError) as error:
        raise SystemExit(f"INCOMPLETE: {error}")
