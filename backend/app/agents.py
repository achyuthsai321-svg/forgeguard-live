from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.auth import new_secret, sha256_hex, token_ttl
from backend.app.config import get_settings
from backend.app.models import Agent, AgentStatus, AgentToken, AuditLog, EnrollmentToken
from backend.app.schemas import AgentCredentials, EnrollRequest
from backend.app.times import utc

settings = get_settings()
def create_enrollment_token(db: Session, label: str, created_by) -> tuple[str, EnrollmentToken]:
     raw = new_secret()
     record = EnrollmentToken(
          token_hash=sha256_hex(raw),
          label=label,
          created_by=created_by,
          expires_at=datetime.now(timezone.utc) + timedelta(minutes=settings.enrollment_token_ttl_minutes),
     )
     db.add(record)
     db.commit()
     return raw, record
def _issue_token(db: Session, agent: Agent) -> AgentCredentials:
     raw = new_secret()
     expires = datetime.now(timezone.utc) + token_ttl()
     db.add(AgentToken(agent_id=agent.id, token_hash=sha256_hex(raw), expires_at=expires))
     db.commit()
     return AgentCredentials(agent_id=agent.id, token=raw, expires_at=expires)
def enroll(db: Session, payload: EnrollRequest) -> AgentCredentials:
     now = datetime.now(timezone.utc)
     record = db.scalar(
          select(EnrollmentToken).where(EnrollmentToken.token_hash == sha256_hex(payload.enrollment_token)).with_for_update()
     )
     if record is None or record.used_at is not None or utc(record.expires_at) <= now:
          raise HTTPException(403, "Enrollment token invalid, used or expired")
     record.used_at = now
     agent = Agent(
          hostname=payload.hostname,
          os_name=payload.os_name,
          os_version=payload.os_version,
          agent_version=payload.agent_version,
          status=AgentStatus.HEALTHY,
          last_heartbeat_at=now,
     )
     db.add(agent)
     db.flush()
     db.add(AuditLog(actor="agent-enrollment", action="agent.enrolled", target=str(agent.id),
                         detail={"hostname": payload.hostname, "enrollment_label": record.label}))
     return _issue_token(db, agent)
def rotate(db: Session, agent: Agent, current_token: str) -> AgentCredentials:
     """Issue a new token and revoke the one used for this request. Old token stays valid 60s for in-flight batches."""
     now = datetime.now(timezone.utc)
     current = db.scalar(select(AgentToken).where(AgentToken.token_hash == sha256_hex(current_token)))
     if current is not None:
          current.expires_at = min(utc(current.expires_at), now + timedelta(seconds=60))
     db.add(AuditLog(actor=str(agent.id), action="agent.token_rotated", target=str(agent.id)))
     return _issue_token(db, agent)
def revoke(db: Session, agent: Agent, actor: str) -> None:
     now = datetime.now(timezone.utc)
     for token in db.scalars(select(AgentToken).where(AgentToken.agent_id == agent.id)).all():
          token.revoked_at = now
     agent.status = AgentStatus.REVOKED
     agent.revoked_at = now
     db.add(AuditLog(actor=actor, action="agent.revoked", target=str(agent.id)))
     db.commit()
def refresh_statuses(db: Session) -> dict[str, int]:
     """Mark agents stale or offline based on heartbeat age. Called by the scheduler and the readiness probe."""
     now = datetime.now(timezone.utc)
     counts = {"healthy": 0, "stale": 0, "offline": 0, "revoked": 0}
     for agent in db.scalars(select(Agent)).all():
          if agent.status == AgentStatus.REVOKED:
               counts["revoked"] += 1
               continue
          age = (now - utc(agent.last_heartbeat_at)).total_seconds() if agent.last_heartbeat_at else 10**9
          if age > settings.heartbeat_offline_seconds:
               agent.status = AgentStatus.OFFLINE
          elif age > settings.heartbeat_stale_seconds:
               agent.status = AgentStatus.STALE
          else:
               agent.status = AgentStatus.HEALTHY
          counts[agent.status.value] += 1
     db.commit()
     return counts
