from datetime import datetime, timezone
from uuid import uuid4
def headers(agent, token):
     return {"X-Agent-ID": str(agent.id), "X-Agent-Token": token}
def test_unknown_event_fields_are_rejected(client, agent_credentials, sample_event):
     agent, token = agent_credentials
     sample_event["unexpected"] = "rejected"
     response = client.post("/api/v1/events", headers=headers(agent, token), json={"events": [sample_event]})
     assert response.status_code == 422
def test_oversized_field_is_rejected(client, agent_credentials, sample_event):
     agent, token = agent_credentials
     sample_event["fields"]["command_line"] = "x" * 5000
     response = client.post("/api/v1/events", headers=headers(agent, token), json={"events": [sample_event]})
     assert response.status_code == 422
def test_naive_timestamp_is_rejected(client, agent_credentials, sample_event):
     agent, token = agent_credentials
     sample_event["timestamp"] = datetime.now().isoformat()
     response = client.post("/api/v1/events", headers=headers(agent, token), json={"events": [sample_event]})
     assert response.status_code == 422
def test_more_than_500_events_are_rejected(client, agent_credentials, sample_event):
     agent, token = agent_credentials
     events = [{**sample_event, "event_id": str(uuid4())} for _ in range(501)]
     response = client.post("/api/v1/events", headers=headers(agent, token), json={"events": events})
     assert response.status_code == 422
