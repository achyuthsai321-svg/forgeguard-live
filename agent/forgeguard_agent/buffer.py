"""Bounded durable SQLite event buffer with severity-aware eviction."""

import json
import os
import sqlite3
import threading
from pathlib import Path

PRIORITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class EventBuffer:
    def __init__(self, path: Path, max_events: int, max_bytes: int):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = path
        self.max_events = max_events
        self.max_bytes = max_bytes
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        os.chmod(path, 0o600)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute(
            """CREATE TABLE IF NOT EXISTS events(
                    row_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    priority INTEGER NOT NULL,
                    payload TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    available_at REAL NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL DEFAULT(unixepoch())
               )"""
        )
        self.db.execute(
            "CREATE INDEX IF NOT EXISTS ix_events_delivery ON events(available_at,row_id)"
        )
        self.db.execute(
            """CREATE TABLE IF NOT EXISTS state(
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
               )"""
        )
        self.db.commit()

    def stats(self) -> dict[str, int]:
        row = self.db.execute(
            "SELECT COUNT(*),COALESCE(SUM(payload_bytes),0),COALESCE(SUM(attempts),0) FROM events"
        ).fetchone()
        return {
            "events": row[0],
            "bytes": row[1],
            "attempts": row[2],
            "dropped": int(self.get_state("dropped_events", "0")),
        }

    def get_state(self, key: str, default: str = "") -> str:
        row = self.db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_state(self, key: str, value: str) -> None:
        self.db.execute(
            "INSERT INTO state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )
        self.db.commit()

    def _increment_dropped(self, count: int = 1) -> None:
        current = int(self.get_state("dropped_events", "0"))
        self.set_state("dropped_events", str(current + count))

    def add(self, event: dict) -> bool:
        raw = json.dumps(event, separators=(",", ":"), sort_keys=True)
        size = len(raw.encode())
        if size > self.max_bytes:
            self._increment_dropped()
            return False
        priority = PRIORITY.get(event.get("severity", "info"), 0)
        with self.lock:
            try:
                self.db.execute(
                    "INSERT INTO events(event_id,priority,payload,payload_bytes) VALUES(?,?,?,?)",
                    (event["event_id"], priority, raw, size),
                )
                self.db.commit()
            except sqlite3.IntegrityError:
                return False
            self._enforce_limits()
        return True

    def _enforce_limits(self) -> None:
        stats = self.stats()
        while stats["events"] > self.max_events or stats["bytes"] > self.max_bytes:
            row = self.db.execute(
                "SELECT row_id FROM events ORDER BY priority ASC,row_id ASC LIMIT 1"
            ).fetchone()
            if not row:
                break
            self.db.execute("DELETE FROM events WHERE row_id=?", (row[0],))
            self.db.commit()
            self._increment_dropped()
            stats = self.stats()

    def batch(self, limit: int, now: float) -> list[tuple[int, dict]]:
        rows = self.db.execute(
            "SELECT row_id,payload FROM events WHERE available_at<=? ORDER BY priority DESC,row_id ASC LIMIT ?",
            (now, limit),
        ).fetchall()
        return [(row_id, json.loads(payload)) for row_id, payload in rows]

    def acknowledge(self, row_ids: list[int]) -> None:
        if not row_ids:
            return
        with self.lock, self.db:
            self.db.executemany("DELETE FROM events WHERE row_id=?", [(i,) for i in row_ids])

    def defer(self, row_ids: list[int], available_at: float) -> None:
        with self.lock, self.db:
            self.db.executemany(
                "UPDATE events SET attempts=attempts+1,available_at=? WHERE row_id=?",
                [(available_at, i) for i in row_ids],
            )

    def retry(self, row_ids, now, delay):
        """Schedule each retry from that row's history in one SQLite transaction."""
        with self.lock, self.db:
            for row_id in row_ids:
                row = self.db.execute(
                    "SELECT attempts FROM events WHERE row_id=?", (row_id,)
                ).fetchone()
                if row:
                    self.db.execute(
                        "UPDATE events SET attempts=attempts+1, available_at=? WHERE row_id=?",
                        (now + delay(row[0]), row_id),
                    )
