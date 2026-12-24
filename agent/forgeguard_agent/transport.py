"""Verified HTTPS transport, token rotation and jittered exponential backoff."""

import json
import random
import time
from datetime import datetime, timezone

import httpx

from agent.forgeguard_agent.buffer import EventBuffer
from agent.forgeguard_agent.config import AgentSettings

MAX_BACKOFF = 300


class Transport:
    def __init__(self, settings: AgentSettings, buffer: EventBuffer):
        self.settings = settings
        self.buffer = buffer
        verify = str(settings.ca_bundle) if settings.ca_bundle else True
        # httpx verifies the OS trust store when True, or the supplied CA bundle. Never False.
        self.client = httpx.Client(
            base_url=settings.backend_url,
            verify=verify,
            timeout=httpx.Timeout(30, connect=10),
            follow_redirects=False,
            headers={"User-Agent": f"ForgeGuard-Agent/{settings.agent_version}"},
        )
        self.credentials_path = settings.state_dir / "credentials.json"
        self.credentials = self._read_credentials()

    def _read_credentials(self) -> dict | None:
        try:
            return json.loads(self.credentials_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None

    def _save_credentials(self, credentials: dict) -> None:
        temporary = self.credentials_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(credentials), encoding="utf-8")
        temporary.chmod(0o600)
        temporary.replace(self.credentials_path)
        self.credentials = credentials

    @property
    def headers(self) -> dict[str, str]:
        if not self.credentials:
            return {}
        return {
            "X-Agent-ID": self.credentials["agent_id"],
            "X-Agent-Token": self.credentials["token"],
        }

    def enroll(self, hostname: str, os_name: str, os_version: str) -> None:
        if self.credentials:
            return
        if not self.settings.enrollment_token:
            raise RuntimeError("No credentials and ENROLLMENT_TOKEN is missing")
        response = self.client.post(
            "/api/v1/agents/enroll",
            json={
                "enrollment_token": self.settings.enrollment_token,
                "hostname": hostname,
                "os_name": os_name,
                "os_version": os_version,
                "agent_version": self.settings.agent_version,
            },
        )
        response.raise_for_status()
        self._save_credentials(response.json())

    def rotate_if_due(self) -> bool:
        expires = datetime.fromisoformat(self.credentials["expires_at"].replace("Z", "+00:00"))
        remaining = (expires - datetime.now(timezone.utc)).total_seconds()
        if remaining > self.settings.token_rotate_before_seconds:
            return False
        response = self.client.post("/api/v1/agents/token/rotate", headers=self.headers)
        response.raise_for_status()
        self._save_credentials(response.json())
        return True

    def heartbeat(self) -> bool:
        stats = self.buffer.stats()
        try:
            response = self.client.post(
                "/api/v1/agents/heartbeat",
                headers=self.headers,
                json={
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "queue_depth": stats["events"],
                    "queue_bytes": stats["bytes"],
                    "dropped_events": stats["dropped"],
                    "agent_version": self.settings.agent_version,
                },
            )
            response.raise_for_status()
            return True
        except httpx.HTTPError:
            return False

    @staticmethod
    def backoff(attempt: int) -> float:
        ceiling = min(MAX_BACKOFF, 2 ** min(attempt, 8))
        return ceiling / 2 + random.uniform(0, ceiling / 2)

    def flush_once(self) -> int:
        rows = self.buffer.batch(self.settings.batch_size, time.time())
        if not rows:
            return 0
        ids = [row_id for row_id, _ in rows]
        try:
            response = self.client.post(
                "/api/v1/events",
                headers=self.headers,
                json={"events": [event for _, event in rows]},
            )
            if response.status_code == 401:
                raise RuntimeError("Agent credential expired or revoked")
            response.raise_for_status()
            try:
                receipt = response.json()
                if not isinstance(receipt, dict):
                    raise ValueError("Expected a receipt")
                counts = [receipt.get("accepted"), receipt.get("duplicates", 0)]
                if any(type(n) is not int or n < 0 for n in counts) or sum(counts) != len(ids):
                    raise ValueError("Incomplete batch receipt")
            except ValueError:
                self.buffer.retry(ids, time.time(), self.backoff)
                return 0
            self.buffer.acknowledge(ids)
            return len(ids)
        except httpx.HTTPError:
            self.buffer.retry(ids, time.time(), self.backoff)
            return 0
