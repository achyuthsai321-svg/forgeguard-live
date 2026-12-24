from unittest.mock import Mock

import pytest
from starlette.websockets import WebSocketDisconnect

from agent.forgeguard_agent import collectors, fim
from agent.forgeguard_agent.config import AgentSettings
from backend.app.detection import DetectionEngine
from tests.conftest import login


@pytest.mark.parametrize(
    "value",
    [
        "deploy --password personal value",
        "TOKEN=personal",
        "Authorization: Bearer personal",
        "https://user:personal@domain.invalid",
        "tool --api-key=personal",
    ],
)
def test_common_secrets_removed_before_buffering(value):
    assert "personal" not in collectors.redact_command([value])


def test_preserve_detection_context():
    assert collectors.redact_command(["bash", "-i"]) == "bash -i"


def test_restricted_host(tmp_path, monkeypatch):
    denied = Mock(side_effect=PermissionError())
    monkeypatch.setattr(collectors.os, "readlink", denied)
    assert collectors.verify_host_context()["pid_1_exe"] == "unavailable"
    monkeypatch.setattr(collectors.psutil, "net_connections", denied)
    assert collectors.collect_system()["fields"]["connection_count"] is None
    assert collectors.collect_network(2)[0]["event_type"] == "agent_health"


def test_fim_unreadable_retains_baseline(tmp_path, monkeypatch):
    f = tmp_path / "item"
    f.write_text("before")
    monitor = fim.FileIntegrityMonitor(tmp_path / "state", [f], "lab")
    assert monitor.scan() == []
    with monkeypatch.context() as m:
        m.setattr(fim, "_fingerprint", Mock(side_effect=PermissionError()))
        (event,) = monitor.scan()
        assert event["event_type"] == "agent_health" and event["fields"]["error"] == "access_denied"
    f.write_text("after")
    assert monitor.scan()[0]["fields"]["change"] == "modified"


@pytest.mark.parametrize(
    "setting",
    ["queue_max_bytes", "process_limit", "heartbeat_interval_seconds", "fim_interval_seconds"],
)
def test_invalid_sampling_configuration(setting):
    with pytest.raises(ValueError):
        AgentSettings(backend_url="https://fg.test", **{setting: 0})


def test_bad_rule_reload_keeps_current_configuration(tmp_path):
    engine = DetectionEngine("rules/linux.yml")
    before = engine.rules
    engine.rules_path = tmp_path / "unknown.yml"
    with pytest.raises(FileNotFoundError):
        engine.reload()
    for doc in [
        "rules: []",
        "rules: [{id: fg, name: x, severity: high, match: {event_type: process, typo: true}}]",
    ]:
        engine.rules_path.write_text(doc)
        with pytest.raises(ValueError):
            engine.reload()
        assert engine.rules == before


def test_websocket_rechecks_account(client, db, users):
    login(client, "viewer@example.com")
    with client.websocket_connect("/ws/events") as ws:
        users["viewer"].is_active = False
        db.commit()
        ws.send_text("ready")
        with pytest.raises(WebSocketDisconnect) as ex:
            ws.receive_text()
        assert ex.value.code == 4401


def test_cross_origin_socket_denied(client, users):
    login(client, "viewer@example.com")
    with pytest.raises(WebSocketDisconnect) as ex:
        with client.websocket_connect("/ws/events", headers={"origin": "https://other.invalid"}):
            pytest.fail("Unexpected connection")
    assert ex.value.code == 4403


def test_missing_csrf_rejected(client, users):
    login(client, "admin@example.com")
    del client.headers["X-CSRF-Token"]
    assert client.post("/api/v1/enrollment-tokens", json={"label": "lab"}).status_code == 403
