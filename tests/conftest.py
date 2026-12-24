import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("PUBLIC_URL", "http://testserver")
os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")
os.environ.setdefault("OPENSEARCH_URL", "https://opensearch.test:9200")
os.environ.setdefault("OPENSEARCH_USERNAME", "test-user")
os.environ.setdefault("OPENSEARCH_PASSWORD", "test-password-not-production")
os.environ.setdefault("OPENSEARCH_CA_CERT", "/tmp/test-ca.pem")
os.environ.setdefault("SESSION_SECRET", "test-session-secret-with-more-than-thirty-two-characters")
os.environ.setdefault("RULES_PATH", "rules/linux.yml")
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.auth import hash_password, sha256_hex
from backend.app.database import Base, get_db
from backend.app.main import app
from backend.app.models import Agent, AgentStatus, AgentToken, Role, User

engine = create_engine(
     "sqlite+pysqlite:///:memory:",
     connect_args={"check_same_thread": False},
     poolclass=StaticPool,
)
TestingSession = sessionmaker(bind=engine, expire_on_commit=False)
@pytest.fixture(autouse=True)
def schema():
     Base.metadata.create_all(engine)
     yield
     Base.metadata.drop_all(engine)
@pytest.fixture
def db():
     session = TestingSession()
     try:
          yield session
     finally:
          session.close()
@pytest.fixture
def client(monkeypatch):
     # The in-memory SQLite fixture shares a single connection. Exercise worker
     # transactions separately and concurrently only in the PostgreSQL lab.
     monkeypatch.setattr("backend.app.main.send_pending", lambda: None)
     monkeypatch.setattr("backend.app.auth.SessionLocal", TestingSession)
     monkeypatch.setattr("backend.app.main.ensure_index_lifecycle", lambda: None)
     monkeypatch.setattr("backend.app.main.check_opensearch", lambda: "green")
     monkeypatch.setattr("backend.app.main.SessionLocal", TestingSession)
     monkeypatch.setattr("backend.app.main.limiter.enabled", False)
     def override():
          session = TestingSession()
          try:
                 yield session
          finally:
                session.close()
     app.dependency_overrides[get_db] = override
     with TestClient(app) as test_client:
          yield test_client
     app.dependency_overrides.clear()
@pytest.fixture
def users(db):
     records = {}
     for email, role in (
          ("admin@example.com", Role.ADMIN),
          ("analyst@example.com", Role.ANALYST),
          ("viewer@example.com", Role.VIEWER),
     ):
          user = User(email=email, password_hash=hash_password("Correct-Horse-123!"), role=role)
          db.add(user)
          records[role.value] = user
     db.commit()
     return records
def login(client, email):
     response = client.post("/api/v1/auth/login", json={"email": email, "password": "Correct-Horse-123!"})
     assert response.status_code == 200
     client.headers["X-CSRF-Token"] = client.get("/api/v1/auth/me").json()["csrf"]
     return response
@pytest.fixture
def agent_credentials(db):
     raw = "agent-token-for-test-only"
     agent = Agent(
          hostname="ubuntu-test", os_name="Ubuntu", os_version="24.04",
          agent_version="0.1.0", status=AgentStatus.HEALTHY,
          last_heartbeat_at=datetime.now(timezone.utc),
     )
     db.add(agent)
     db.flush()
     db.add(AgentToken(
          agent_id=agent.id, token_hash=sha256_hex(raw),
          expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
     ))
     db.commit()
     return agent, raw
@pytest.fixture
def sample_event():
     return {
          "event_id": str(uuid4()),
          "timestamp": datetime.now(timezone.utc).isoformat(),
          "event_type": "process",
          "hostname": "ubuntu-test",
          "message": "Observed bash",
          "severity": "info",
          "fields": {"pid": 123, "process_name": "bash", "command_line": "echo safe"},
     }
