from uuid import uuid4

import httpx
import respx

from agent.forgeguard_agent.buffer import EventBuffer
from agent.forgeguard_agent.config import AgentSettings
from agent.forgeguard_agent.transport import Transport


def queued_event():
     return {
          "event_id": str(uuid4()), "timestamp": "2026-01-01T00:00:00+00:00",
          "event_type": "process", "hostname": "host", "message": "event",
          "severity": "info", "fields": {"pid": 1},
     }
def transport(tmp_path):
     import os
     from unittest.mock import patch
     settings = AgentSettings(backend_url="https://fg.test", state_dir=tmp_path, batch_size=10)
     buffer = EventBuffer(tmp_path / "events.db", 1000, 1_000_000)
     with patch.dict(os.environ, NO_PROXY="*", no_proxy="*"):
          client = Transport(settings, buffer)
     client._save_credentials({
          "agent_id": str(uuid4()), "token": "token", "expires_at": "2099-01-01T00:00:00+00:00",
     })
     return client, buffer
@respx.mock
def test_outage_defers_without_losing_events(tmp_path):
     client, buffer = transport(tmp_path)
     buffer.add(queued_event())
     respx.post("https://fg.test/api/v1/events").mock(side_effect=httpx.ConnectError("offline"))
     assert client.flush_once() == 0
     assert buffer.stats()["events"] == 1
     assert buffer.stats()["attempts"] == 1
@respx.mock
def test_delivery_recovers_after_outage(tmp_path):
     client, buffer = transport(tmp_path)
     buffer.add(queued_event())
     route = respx.post("https://fg.test/api/v1/events")
     route.mock(side_effect=httpx.ConnectError("offline"))
     client.flush_once()
     buffer.db.execute("UPDATE events SET available_at=0")
     buffer.db.commit()
     route.mock(return_value=httpx.Response(200, json={"accepted": 1}))
     assert client.flush_once() == 1
     assert buffer.stats()["events"] == 0
def test_backoff_is_bounded():
     for attempt in range(100):
          assert 0 <= Transport.backoff(attempt) <= 300
