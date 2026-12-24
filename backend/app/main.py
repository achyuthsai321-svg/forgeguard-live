import asyncio
import hashlib
import hmac
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app import agents as agent_service
from backend.app.anomaly import AnomalyScorer
from backend.app.auth import (
    SESSION_COOKIE,
    authenticate_agent,
    create_session,
    current_user,
    require_role,
    verify_password,
    websocket_user,
)
from backend.app.config import get_settings
from backend.app.database import SessionLocal, get_db
from backend.app.detection import DetectionEngine
from backend.app.health import check_opensearch, check_postgres
from backend.app.models import (
    Agent,
    AgentStatus,
    AuditLog,
    Incident,
    IncidentStatus,
    Role,
    User,
)
from backend.app.notifications import drain
from backend.app.observability import (
    AGENT_DROPPED,
    AGENT_QUEUE_DEPTH,
    AGENTS_BY_STATUS,
    BATCHES,
    EVENTS_REJECTED,
    configure_tracing,
)
from backend.app.pipeline import Pipeline, StorageUnavailable
from backend.app.responses import create_simulated_action
from backend.app.schemas import (
    AgentCredentials,
    EnrollmentTokenCreate,
    EnrollRequest,
    EventBatch,
    Heartbeat,
    IncidentUpdate,
    LoginRequest,
    ResponseRequest,
)
from backend.app.search import ensure_index_lifecycle, search_events
from backend.app.websocket import manager

settings = get_settings()
limiter = Limiter(key_func=get_remote_address)
detection_engine = DetectionEngine(settings.rules_path)
pipeline = Pipeline(detection_engine, AnomalyScorer())
ingest_lock = asyncio.Lock()


def send_pending():
    with SessionLocal() as db:
        drain(db)


async def delivery_loop():
    import logging

    while True:
        try:
            await asyncio.to_thread(send_pending)
        except Exception as exc:
            logging.getLogger(__name__).error("Outbox unavailable (%s)", type(exc).__name__)
        await asyncio.sleep(2)


async def maintenance_loop():
    """Every 30 s: refresh agent statuses, prune dedup ledger, probe dependencies."""
    from backend.app.correlation import prune_seen_events

    while True:
        db = SessionLocal()
        try:
            counts = agent_service.refresh_statuses(db)
            for name, value in counts.items():
                AGENTS_BY_STATUS.labels(status=name).set(value)
            prune_seen_events(db)
            check_postgres(db)
            check_opensearch()
        except Exception:
            db.rollback()
        finally:
            db.close()
        await asyncio.sleep(30)


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        ensure_index_lifecycle()
    except Exception as exc:
        raise RuntimeError("Cannot initialize search templates or retention policy") from exc
    task = asyncio.create_task(maintenance_loop())
    worker = asyncio.create_task(delivery_loop())
    try:
        yield
    finally:
        task.cancel()
        worker.cancel()
        await asyncio.gather(task, worker, return_exceptions=True)


app = FastAPI(title="ForgeGuard Live", version="0.1.0", lifespan=lifespan)
app.mount(
    "/assets", StaticFiles(directory=Path(__file__).parent / "static" / "assets"), name="assets"
)
app.state.limiter = limiter
configure_tracing(app)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.cors_origins.split(",") if origin.strip()],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Content-Type", "X-Agent-ID", "X-Agent-Token"],
)


@app.exception_handler(RateLimitExceeded)
def rate_limit_handler(_request: Request, _exc: RateLimitExceeded):
    return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})


@app.middleware("http")
async def body_size_limit(request: Request, call_next):
    if request.method in ("POST", "PUT", "PATCH"):
        length = request.headers.get("content-length")
        if length and int(length) > settings.max_body_bytes:
            EVENTS_REJECTED.labels(reason="body_too_large").inc()
            return JSONResponse(status_code=413, content={"detail": "Request body too large"})
    return await call_next(request)


def csrf_token(session: str) -> str:
    return hmac.new(
        settings.session_secret.encode(), ("csrf:" + session).encode(), hashlib.sha256
    ).hexdigest()


@app.middleware("http")
async def browser_csrf(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        origin = request.headers.get("origin")
        if origin and origin != settings.public_url.rstrip("/"):
            return JSONResponse(status_code=403, content={"detail": "Origin rejected"})
        session = request.cookies.get(SESSION_COOKIE)
        if session and request.url.path != "/api/v1/auth/login":
            if not hmac.compare_digest(
                request.headers.get("x-csrf-token", ""), csrf_token(session)
            ):
                return JSONResponse(status_code=403, content={"detail": "CSRF token required"})
    return await call_next(request)


@app.get("/")
def dashboard(_user: User = Depends(current_user)):
    return FileResponse(Path(__file__).parent / "static" / "index.html")


@app.get("/login")
def login_page():
    return FileResponse(Path(__file__).parent / "static" / "login.html")


@app.post("/api/v1/auth/login")
@limiter.limit("5/minute")
def login(
    request: Request, payload: LoginRequest, response: Response, db: Session = Depends(get_db)
):
    user = db.scalar(select(User).where(User.email == payload.email.lower()))
    if (
        user is None
        or not user.is_active
        or not verify_password(payload.password, user.password_hash)
    ):
        raise HTTPException(401, "Invalid credentials")
    response.set_cookie(
        SESSION_COOKIE,
        create_session(user),
        max_age=8 * 3600,
        secure=settings.app_env == "production" or settings.public_url.startswith("https://"),
        httponly=True,
        samesite="strict",
        path="/",
    )
    db.add(AuditLog(actor=user.email, action="auth.login", target=str(user.id)))
    db.commit()
    return {"email": user.email, "role": user.role.value}


@app.post("/api/v1/auth/logout")
def logout(response: Response, user: User = Depends(current_user), db: Session = Depends(get_db)):
    response.delete_cookie(SESSION_COOKIE, path="/")
    db.add(AuditLog(actor=user.email, action="auth.logout", target=str(user.id)))
    db.commit()
    return {"logged_out": True}


@app.get("/api/v1/auth/me")
def me(request: Request, user: User = Depends(current_user)):
    return {
        "id": user.id,
        "email": user.email,
        "role": user.role.value,
        "csrf": csrf_token(request.cookies[SESSION_COOKIE]),
    }


@app.get("/health/live")
def liveness():
    return {"status": "alive", "time": datetime.now(timezone.utc)}


@app.get("/health/ready")
def readiness(db: Session = Depends(get_db)):
    postgres_ok = check_postgres(db)
    opensearch_status = check_opensearch()
    ready = postgres_ok and opensearch_status in ("green", "yellow")
    body = {
        "status": "ready" if ready else "not_ready",
        "postgres": "up" if postgres_ok else "down",
        "opensearch": opensearch_status,
    }
    return JSONResponse(status_code=200 if ready else 503, content=body)


@app.get("/health/startup")
def startup_health(db: Session = Depends(get_db)):
    postgres_ok = check_postgres(db)
    return JSONResponse(
        status_code=200 if postgres_ok else 503,
        content={"status": "started" if postgres_ok else "starting"},
    )


@app.get("/metrics")
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/api/v1/enrollment-tokens")
def issue_enrollment_token(
    payload: EnrollmentTokenCreate,
    user: User = Depends(require_role(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    raw, record = agent_service.create_enrollment_token(db, payload.label, user.id)
    db.add(AuditLog(actor=user.email, action="enrollment.created", target=str(record.id)))
    db.commit()
    return {"token": raw, "expires_at": record.expires_at}


@app.post("/api/v1/agents/enroll", response_model=AgentCredentials)
@limiter.limit("10/hour")
def enroll_agent(request: Request, payload: EnrollRequest, db: Session = Depends(get_db)):
    return agent_service.enroll(db, payload)


@app.post("/api/v1/agents/heartbeat")
def heartbeat(
    payload: Heartbeat,
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
):
    stored = db.get(Agent, agent.id)
    stored.last_heartbeat_at = datetime.now(timezone.utc)
    stored.last_queue_depth = payload.queue_depth
    stored.agent_version = payload.agent_version
    stored.status = AgentStatus.HEALTHY
    AGENT_QUEUE_DEPTH.labels(agent_id=str(agent.id)).set(payload.queue_depth)
    AGENT_DROPPED.labels(agent_id=str(agent.id)).set(payload.dropped_events)
    db.commit()
    return {"accepted": True, "server_time": datetime.now(timezone.utc)}


@app.post("/api/v1/agents/token/rotate", response_model=AgentCredentials)
def rotate_agent_token(
    x_agent_token: str = Header(...),
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
):
    return agent_service.rotate(db, agent, x_agent_token)


@app.post("/api/v1/agents/{agent_id}/revoke")
def revoke_agent(
    agent_id: UUID,
    user: User = Depends(require_role(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    agent = db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(404, "Agent not found")
    agent_service.revoke(db, agent, user.email)
    return {"revoked": True, "agent_id": agent_id}


@app.get("/api/v1/agents")
def list_agents(
    _user: User = Depends(require_role(Role.VIEWER)),
    db: Session = Depends(get_db),
):
    agent_service.refresh_statuses(db)
    rows = db.scalars(select(Agent).order_by(Agent.created_at.desc())).all()
    return [
        {
            "id": row.id,
            "hostname": row.hostname,
            "os_name": row.os_name,
            "os_version": row.os_version,
            "agent_version": row.agent_version,
            "status": row.status.value,
            "last_heartbeat_at": row.last_heartbeat_at,
            "queue_depth": row.last_queue_depth,
        }
        for row in rows
    ]


@app.post("/api/v1/events")
async def ingest_events(
    batch: EventBatch,
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
):
    if len(batch.events) > settings.max_batch_events:
        EVENTS_REJECTED.labels(reason="batch_too_large").inc()
        raise HTTPException(413, "Batch exceeds configured event limit")
    try:
        async with ingest_lock:
            result = await pipeline.process_batch(db, agent, batch)
        BATCHES.labels(result="accepted").inc()
        return result
    except StorageUnavailable as exc:
        BATCHES.labels(result="storage_failure").inc()
        raise HTTPException(503, "Event storage unavailable; retry this batch") from exc


@app.get("/api/v1/events")
def events(
    query: str = "",
    size: int = 100,
    _user: User = Depends(require_role(Role.VIEWER)),
):
    try:
        return search_events(query, size)
    except Exception as exc:
        raise HTTPException(503, "Event search unavailable") from exc


@app.get("/api/v1/incidents")
def incidents(
    _user: User = Depends(require_role(Role.VIEWER)),
    db: Session = Depends(get_db),
):
    rows = db.scalars(select(Incident).order_by(Incident.updated_at.desc()).limit(200)).all()
    return [
        {
            "id": row.id,
            "agent_id": row.agent_id,
            "title": row.title,
            "description": row.description,
            "rule_id": row.rule_id,
            "severity": row.severity,
            "status": row.status.value,
            "event_count": row.event_count,
            "first_event_at": row.first_event_at,
            "last_event_at": row.last_event_at,
        }
        for row in rows
    ]


@app.patch("/api/v1/incidents/{incident_id}")
def update_incident(
    incident_id: UUID,
    payload: IncidentUpdate,
    user: User = Depends(require_role(Role.ANALYST)),
    db: Session = Depends(get_db),
):
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, "Incident not found")
    incident.status = IncidentStatus(payload.status)
    db.add(
        AuditLog(
            actor=user.email,
            action="incident.updated",
            target=str(incident.id),
            detail={"status": payload.status},
        )
    )
    db.commit()
    return {"id": incident.id, "status": incident.status.value}


@app.post("/api/v1/incidents/{incident_id}/responses")
def simulate_response(
    incident_id: UUID,
    payload: ResponseRequest,
    user: User = Depends(require_role(Role.ANALYST)),
    db: Session = Depends(get_db),
):
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, "Incident not found")
    action = create_simulated_action(db, incident, user, payload)
    return {
        "id": action.id,
        "action_type": action.action_type,
        "mode": action.mode,
        "output": action.output,
    }


@app.websocket("/ws/events")
async def event_socket(websocket: WebSocket):
    if websocket.headers.get("origin") not in (None, settings.public_url.rstrip("/")):
        await websocket.close(code=4403)
        return
    user = websocket_user(websocket)
    if user is None:
        await websocket.close(code=4401, reason="Authentication required")
        return
    await manager.connect(websocket, user.email)
    try:
        while True:
            await asyncio.wait_for(websocket.receive_text(), timeout=30)
            if websocket_user(websocket) is None:
                await websocket.close(code=4401)
                return
    except asyncio.TimeoutError:
        await websocket.close(code=1000)
    except WebSocketDisconnect:
        pass
    finally:
        await manager.disconnect(websocket)
