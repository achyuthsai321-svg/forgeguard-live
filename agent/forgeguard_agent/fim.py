"""Persistent file-integrity baselines. Initial observation is a baseline, not an alert."""

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


def _fingerprint(path: Path) -> dict | None:
    try:
        stat = path.stat()
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        return {
            "sha256": digest.hexdigest(),
            "size": stat.st_size,
            "mode": oct(stat.st_mode & 0o7777),
            "uid": stat.st_uid,
            "gid": stat.st_gid,
            "mtime_ns": stat.st_mtime_ns,
        }
    except FileNotFoundError:
        return None


class FileIntegrityMonitor:
    def __init__(self, baseline_path: Path, monitored_paths: list[Path], hostname: str):
        self.path = baseline_path
        self.paths = monitored_paths
        self.hostname = hostname
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            self.baseline = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self.baseline = {}

    def _save(self) -> None:
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.baseline, sort_keys=True), encoding="utf-8")
        os.chmod(temporary, 0o600)
        temporary.replace(self.path)

    def scan(self) -> list[dict]:
        events = []
        now = datetime.now(timezone.utc).isoformat()
        for path in self.paths:
            key = str(path)
            before = self.baseline.get(key)
            try:
                after = _fingerprint(path)
            except OSError as error:
                # A read error is not evidence that a file disappeared.
                events.append(
                    {
                        "event_id": str(uuid4()),
                        "timestamp": now,
                        "hostname": self.hostname,
                        "event_type": "agent_health",
                        "message": "Monitored file unavailable",
                        "severity": "medium",
                        "fields": {
                            "collector": "file_integrity",
                            "path": key,
                            "error": "access_denied"
                            if isinstance(error, PermissionError)
                            else "read_error",
                        },
                    }
                )
                continue
            if before is None and after is not None:
                self.baseline[key] = after
                continue
            if before is not None and after is None:
                events.append(self._event(now, key, "deleted", before, None))
                self.baseline.pop(key, None)
                continue
            if before is not None and after is not None and before != after:
                changed = [field for field in after if before.get(field) != after.get(field)]
                events.append(self._event(now, key, "modified", before, after, changed))
                self.baseline[key] = after
        self._save()
        return events

    def _event(self, timestamp: str, path: str, change: str, before, after, changed=None) -> dict:
        return {
            "event_id": str(uuid4()),
            "timestamp": timestamp,
            "event_type": "file_integrity",
            "hostname": self.hostname,
            "message": f"Monitored file {change}: {Path(path).name}",
            "severity": "high",
            "fields": {
                "path": path,
                "change": change,
                "old_sha256": before.get("sha256", "") if before else "",
                "new_sha256": after.get("sha256", "") if after else "",
                "changed_attributes": ",".join(changed or []),
            },
        }
