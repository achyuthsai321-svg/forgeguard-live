from pathlib import Path

import pytest
from pydantic import ValidationError

from agent.forgeguard_agent.config import AgentSettings


def test_agent_rejects_plain_http(tmp_path: Path):
     with pytest.raises(ValidationError):
          AgentSettings(backend_url="http://server.example.com", state_dir=tmp_path)
def test_agent_accepts_verified_https(tmp_path: Path):
     settings = AgentSettings(
          backend_url="https://server.example.com",
          ca_bundle=tmp_path / "root-ca.pem",
          state_dir=tmp_path,
     )
     assert settings.backend_url.startswith("https://")
     assert settings.ca_bundle.name == "root-ca.pem"
def test_transport_never_sets_verify_false(tmp_path, monkeypatch):
     from agent.forgeguard_agent.buffer import EventBuffer
     from agent.forgeguard_agent.transport import Transport
     captured = {}
     monkeypatch.setattr("agent.forgeguard_agent.transport.httpx.Client",
                               lambda **kwargs: captured.update(kwargs) or object())
     settings = AgentSettings(backend_url="https://server.example.com", state_dir=tmp_path)
     buffer = EventBuffer(tmp_path / "queue.db", 1000, 1_000_000)
     Transport(settings, buffer)
     assert captured["verify"] is True
