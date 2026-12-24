from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import httpx
import pytest
from sqlalchemy import select

from backend.app import notifications as outbox
from backend.app.correlation import correlate
from backend.app.detection import Detection
from backend.app.models import Notification
from tests.test_recovery import queued_event, transport


@pytest.mark.parametrize(
    "receipt",
    [
        None,
        [],
        {},
        {"accepted": True},
        {"accepted": 0},
        {"accepted": 2},
        {"accepted": 2, "duplicates": -1},
    ],
)
def test_incomplete_receipts_preserve_queue(tmp_path, receipt):
    client, queue = transport(tmp_path)
    queue.add(queued_event())
    client.client.post = Mock(
        return_value=httpx.Response(
            200, json=receipt, request=httpx.Request("POST", "https://fg.test")
        )
    )
    assert client.flush_once() == 0
    assert queue.stats()["events"] == queue.stats()["attempts"] == 1


def test_duplicate_plus_accepted_is_complete(tmp_path):
    client, queue = transport(tmp_path)
    for _ in range(2):
        queue.add(queued_event())
    client.client.post = Mock(
        return_value=httpx.Response(
            200,
            json={"accepted": 1, "duplicates": 1},
            request=httpx.Request("POST", "https://fg.test"),
        )
    )
    assert client.flush_once() == 2
    assert queue.stats()["events"] == 0


@pytest.fixture
def alert(db, agent_credentials, monkeypatch):
    monkeypatch.setattr(outbox.settings, "notification_webhook_url", "https://hooks.invalid")
    incident, _ = correlate(
        db,
        agent_credentials[0].id,
        Detection("LAB", "File", "Test", "high"),
        datetime.now(timezone.utc),
    )
    outbox.notify_incident(db, incident)
    return incident


def test_no_notification_after_rollback(db, alert, monkeypatch):
    post = Mock()
    monkeypatch.setattr(outbox.httpx, "post", post)
    db.rollback()
    assert outbox.drain(db) == 0
    post.assert_not_called()


def test_retry_with_stable_key(db, alert, monkeypatch):
    db.commit()
    post = Mock(side_effect=[httpx.ConnectError("interruption"), Mock()])
    monkeypatch.setattr(outbox.httpx, "post", post)
    assert outbox.drain(db) == 1
    record = db.scalar(select(Notification))
    assert record.status == "pending" and record.attempts == 1
    assert outbox.drain(db) == 1
    assert record.status == "sent" and record.last_error == ""
    assert outbox.drain(db) == 0
    assert [c.kwargs["headers"]["Idempotency-Key"] for c in post.call_args_list] == [
        str(record.id)
    ] * 2


def test_retry_limit(db, alert, monkeypatch):
    db.commit()
    monkeypatch.setattr(outbox.httpx, "post", Mock(side_effect=httpx.ConnectError("offline")))
    assert [outbox.drain(db) for _ in range(4)] == [1, 1, 1, 0]
    assert db.scalar(select(Notification)).status == "failed"


def test_delayed_events_preserve_bounds(db, agent_credentials):
    agent = agent_credentials[0]
    now = datetime.now(timezone.utc)
    rule = Detection("LAB", "File", "Test", "high")
    a, _ = correlate(db, agent.id, rule, now)
    b, new = correlate(db, agent.id, rule, now - timedelta(minutes=2))
    assert a.id == b.id and not new and b.first_event_at == now - timedelta(minutes=2)
    c, new = correlate(db, agent.id, rule, now - timedelta(minutes=50))
    assert new and c.id != a.id


def test_unrelated_failures_do_not_delay_fresh_rows(tmp_path):
    client, queue = transport(tmp_path)
    for _ in range(20):
        queue.add(queued_event())
    ids = [i for i, _ in queue.batch(20, 10)]
    queue.retry(ids, 10, lambda n: 2**n)
    queue.add(queued_event())
    queue.retry([i for i, _ in queue.batch(21, 11)], 11, lambda n: 2**n)
    assert len(queue.batch(21, 12)) == 1
    assert len(queue.batch(21, 13)) == 21
