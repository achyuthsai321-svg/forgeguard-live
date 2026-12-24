from datetime import datetime, timezone

from backend.app.search import event_index
from scripts.evaluate_rules import evaluate


def test_string_and_datetime_same_index():
    ts = datetime(2026, 12, 24, tzinfo=timezone.utc)
    assert event_index(ts.isoformat()) == event_index(ts) == "forgeguard-events-2026.12.24"


def test_regression_fixture():
    report = evaluate("rules/linux.yml")
    assert report["benign"] == 60 and report["positive_controls"] == 7
    assert report["false_cases"] == []
    assert report["missed_rules"] == []


def test_full_window_does_not_retrain_every_sample(monkeypatch):
    from backend.app import anomaly

    fits = []

    class Model:
        def __init__(self, **kwargs):
            pass

        def fit(self, values):
            fits.append(len(values))

        def decision_function(self, values):
            return [0.1]

    monkeypatch.setattr(anomaly, "IsolationForest", Model)
    scorer = anomaly.AnomalyScorer()
    for i in range(550):
        scorer.score("node", dict.fromkeys(anomaly.FEATURES, i % 100))
    assert len(fits) == 20
    assert fits[-3:] == [475, 500, 500]


def test_repeated_delivery_is_counted_once(db, agent_credentials, sample_event):
    import asyncio

    from sqlalchemy import select

    from backend.app.anomaly import AnomalyScorer
    from backend.app.detection import DetectionEngine
    from backend.app.models import Incident
    from backend.app.pipeline import Pipeline
    from backend.app.schemas import EventBatch

    documents = []
    engine = Pipeline(DetectionEngine("rules/linux.yml"), AnomalyScorer(), documents.append)
    sample_event["fields"]["process_name"] = "nc"
    batch = EventBatch(events=[sample_event, sample_event])
    result = asyncio.run(engine.process_batch(db, agent_credentials[0], batch))
    assert (result["accepted"], result["duplicates"], result["detections"]) == (1, 1, 1)
    assert len(documents) == 1
    assert db.scalar(select(Incident)).event_count == 1


def test_webhook_config_error_does_not_lose_incident(db, agent_credentials, monkeypatch):
    from sqlalchemy import select

    from backend.app import notifications
    from backend.app.models import Incident, Notification

    def unavailable(*args, **kwargs):
        raise ImportError("Optional proxy dependency unavailable")

    monkeypatch.setattr(notifications.settings, "notification_webhook_url", "https://hook.invalid")
    monkeypatch.setattr(notifications.httpx, "post", unavailable)
    item = Incident(
        agent_id=agent_credentials[0].id,
        title="Lab",
        description="test",
        rule_id="FG-T",
        severity="high",
    )
    db.add(item)
    db.flush()
    notifications.notify_incident(db, item)
    db.commit()
    assert notifications.drain(db) == 1
    record = db.scalar(select(Notification))
    assert record.status == "pending" and record.last_error == "ImportError"
    assert db.get(Incident, item.id) is not None


def test_tls_failure_leaves_queue_intact(tmp_path, monkeypatch):
    from uuid import uuid4

    import httpx

    from agent.forgeguard_agent.buffer import EventBuffer
    from agent.forgeguard_agent.config import AgentSettings
    from agent.forgeguard_agent.transport import Transport

    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")
    queue = EventBuffer(tmp_path / "queue.db", 1000, 1000000)
    queue.add({"event_id": str(uuid4()), "message": "lab", "severity": "info"})
    tx = Transport(AgentSettings(backend_url="https://localhost", state_dir=tmp_path), queue)

    def bad_cert(*args, **kwargs):
        raise httpx.ConnectError("certificate verify failed")

    monkeypatch.setattr(tx.client, "post", bad_cert)
    assert tx.flush_once() == 0 and queue.stats()["events"] == 1
