from uuid import uuid4

from agent.forgeguard_agent.buffer import EventBuffer


def event(severity="info", message_size=10):
     return {
          "event_id": str(uuid4()), "severity": severity,
          "message": "x" * message_size,
     }
def test_buffer_enforces_event_count(tmp_path):
     buffer = EventBuffer(tmp_path / "events.db", max_events=3, max_bytes=100_000)
     for _ in range(5):
          buffer.add(event())
     assert buffer.stats()["events"] == 3
     assert buffer.stats()["dropped"] == 2
def test_buffer_preserves_high_severity_before_info(tmp_path):
     buffer = EventBuffer(tmp_path / "events.db", max_events=2, max_bytes=100_000)
     critical = event("critical")
     buffer.add(critical)
     buffer.add(event("info"))
     buffer.add(event("info"))
     queued = [payload for _, payload in buffer.batch(10, 10**12)]
     assert any(item["event_id"] == critical["event_id"] for item in queued)
def test_buffer_enforces_byte_limit(tmp_path):
     buffer = EventBuffer(tmp_path / "events.db", max_events=1000, max_bytes=500)
     for _ in range(20):
          buffer.add(event(message_size=100))
     assert buffer.stats()["bytes"] <= 500
def test_acknowledged_events_are_removed(tmp_path):
     buffer = EventBuffer(tmp_path / "events.db", 1000, 1_000_000)
     buffer.add(event())
     rows = buffer.batch(10, 10**12)
     buffer.acknowledge([rows[0][0]])
     assert buffer.stats()["events"] == 0
