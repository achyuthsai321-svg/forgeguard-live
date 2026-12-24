import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from uuid import UUID

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, Header, HTTPException, Request, WebSocket, status
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import SessionLocal, get_db
from backend.app.models import Agent, AgentStatus, AgentToken, Role, User
from backend.app.times import utc

settings = get_settings()
hasher = PasswordHasher()
serializer = URLSafeTimedSerializer(settings.session_secret, salt="forgeguard-session")
SESSION_COOKIE = "fg_session"
SESSION_MAX_AGE = 8 * 3600
ROLE_RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2}
def hash_password(password: str) -> str:
     return hasher.hash(password)
def verify_password(password: str, password_hash: str) -> bool:
     try:
          return hasher.verify(password_hash, password)
     except VerifyMismatchError:
          return False
def sha256_hex(value: str) -> str:
     return hashlib.sha256(value.encode()).hexdigest()
def new_secret() -> str:
     return secrets.token_urlsafe(32)
def create_session(user: User) -> str:
     return serializer.dumps({"uid": str(user.id), "role": user.role.value})
def read_session(value: str | None) -> dict | None:
     if not value:
          return None
     try:
          return serializer.loads(value, max_age=SESSION_MAX_AGE)
     except (BadSignature, SignatureExpired):
          return None
def _load_user(db: Session, data: dict | None) -> User | None:
     if not data:
          return None
     user = db.get(User, UUID(data["uid"]))
     if user is None or not user.is_active:
          return None
     return user
def current_user(request: Request, db: Session = Depends(get_db)) -> User:
     user = _load_user(db, read_session(request.cookies.get(SESSION_COOKIE)))
     if user is None:
          raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Authentication required")
     return user
def require_role(minimum: Role):
     def dependency(user: User = Depends(current_user)) -> User:
          if ROLE_RANK[user.role] < ROLE_RANK[minimum]:
                raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires {minimum.value} role")
          return user
     return dependency
def websocket_user(websocket: WebSocket) -> User | None:
     """Cookie-based auth for WebSocket upgrade. Returns None when unauthenticated."""
     db = SessionLocal()
     try:
          return _load_user(db, read_session(websocket.cookies.get(SESSION_COOKIE)))
     finally:
          db.close()
def authenticate_agent(
     x_agent_id: str = Header(...),
     x_agent_token: str = Header(...),
     db: Session = Depends(get_db),
) -> Agent:
     try:
          agent_id = UUID(x_agent_id)
     except ValueError:
          raise HTTPException(401, "Invalid agent credentials")
     supplied = sha256_hex(x_agent_token)
     now = datetime.now(timezone.utc)
     tokens = db.scalars(
          select(AgentToken).where(AgentToken.agent_id == agent_id, AgentToken.revoked_at.is_(None))
     ).all()
     matched = None
     for token in tokens:
          if hmac.compare_digest(token.token_hash, supplied):
                matched = token
     if matched is None:
          raise HTTPException(401, "Invalid agent credentials")
     if utc(matched.expires_at) <= now:
          raise HTTPException(401, "Agent token expired; re-enrollment required")
     agent = db.get(Agent, agent_id)
     if agent is None or agent.status == AgentStatus.REVOKED:
          raise HTTPException(401, "Agent revoked")
     return agent
def token_ttl() -> timedelta:
     return timedelta(hours=settings.agent_token_ttl_hours)
