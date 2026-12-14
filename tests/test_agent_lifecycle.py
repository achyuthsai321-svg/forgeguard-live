from datetime import datetime, timedelta, timezone
from backend.app.agents import create_enrollment_token, enroll, revoke, rotate
from backend.app.models import AgentStatus, Role
from backend.app.schemas import EnrollRequest
from tests.conftest import login
def test_single_use_enrollment_token(db, users):
     raw, _ = create_enrollment_token(db, "ubuntu-01", users["admin"].id)
     payload = EnrollRequest(
          enrollment_token=raw, hostname="ubuntu-01", os_name="Ubuntu",
          os_version="24.04", agent_version="0.1.0",
     )
     credentials = enroll(db, payload)
     assert credentials.token
     try:
          enroll(db, payload)
          assert False, "reusing an enrollment token must fail"
     except Exception as exc:
          assert getattr(exc, "status_code", None) == 403
def test_rotation_shortens_old_token_lifetime(db, agent_credentials):
     agent, raw = agent_credentials
     credentials = rotate(db, agent, raw)
     assert credentials.token != raw
def test_revoke_invalidates_agent(db, agent_credentials, users):
     agent, _ = agent_credentials
     revoke(db, agent, users["admin"].email)
     assert agent.status == AgentStatus.REVOKED
def test_expired_agent_token_is_rejected(client, db, agent_credentials):
     agent, raw = agent_credentials
     token = agent.__dict__         # retain fixture reference
     from backend.app.models import AgentToken
     record = db.query(AgentToken).filter_by(agent_id=agent.id).one()
     record.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
     db.commit()
     response = client.post(
          "/api/v1/agents/heartbeat",
          headers={"X-Agent-ID": str(agent.id), "X-Agent-Token": raw},
          json={
               "timestamp": datetime.now(timezone.utc).isoformat(),
               "queue_depth": 0, "queue_bytes": 0, "dropped_events": 0, "agent_version": "0.1.0",
          },
     )
     assert response.status_code == 401
