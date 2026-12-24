from datetime import datetime, timedelta, timezone

from backend.app.correlation import correlate
from backend.app.detection import Detection
from backend.app.models import Agent, AgentStatus


def make_agent(db):
     agent = Agent(
          hostname="host", os_name="Ubuntu", os_version="24.04",
          agent_version="0.1.0", status=AgentStatus.HEALTHY,
     )
     db.add(agent)
     db.commit()
     return agent
def test_events_within_window_group_into_one_incident(db):
     agent = make_agent(db)
     detection = Detection("FG-1", "Test", "Description", "high")
     now = datetime.now(timezone.utc)
     first, created1 = correlate(db, agent.id, detection, now)
     db.commit()
     second, created2 = correlate(db, agent.id, detection, now + timedelta(minutes=5))
     db.commit()
     assert created1 is True and created2 is False
     assert first.id == second.id
     assert second.event_count == 2
def test_events_outside_window_create_new_incident(db):
     agent = make_agent(db)
     detection = Detection("FG-1", "Test", "Description", "high")
     now = datetime.now(timezone.utc)
     first, _ = correlate(db, agent.id, detection, now)
     db.commit()
     second, created = correlate(db, agent.id, detection, now + timedelta(minutes=11))
     db.commit()
     assert created is True
     assert first.id != second.id
