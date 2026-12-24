import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.models import Incident, Notification
from backend.app.observability import ALERT_DELIVERY_FAILURES, ALERTS_SENT, NOTIFICATION_BACKLOG

settings = get_settings()
MAX_ATTEMPTS = 3


def notify_incident(db: Session, incident: Incident) -> None:
    """Enqueue in the same transaction as the incident. Never publish before commit."""
    if incident.severity not in ("high", "critical"):
        return
    record = Notification(incident_id=incident.id, channel="webhook")
    db.add(record)
    db.flush()


def drain(db: Session, limit=10):
    """Single delivery worker. Row locks prevent simultaneous claims on PostgreSQL."""
    pending = Notification.status == "pending"
    NOTIFICATION_BACKLOG.set(
        db.scalar(select(func.count()).select_from(Notification).where(pending))
    )
    visited = []
    for _ in range(limit):
        record = db.scalar(
            select(Notification)
            .where(pending, Notification.id.not_in(visited))
            .order_by(Notification.created_at, Notification.id)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        if record is None:
            break
        visited.append(record.id)
        deliver(db, record, db.get(Incident, record.incident_id))
        db.commit()
    return len(visited)


def deliver(db: Session, record: Notification, incident: Incident) -> bool:
    if not settings.notification_webhook_url:
        record.status = "skipped"
        record.last_error = "no webhook configured"
        return False
    record.attempts += 1
    try:
        response = httpx.post(
            settings.notification_webhook_url,
            json={
                "text": f"[ForgeGuard {incident.severity.upper()}] {incident.title} on agent {incident.agent_id}"
            },
            headers={"Idempotency-Key": str(record.id)},
            timeout=5,
        )
        response.raise_for_status()
        record.status = "sent"
        record.last_error = ""
        ALERTS_SENT.labels(channel="webhook").inc()
        return True
    except (httpx.HTTPError, ImportError, ValueError) as exc:
        record.status = "failed" if record.attempts >= MAX_ATTEMPTS else "pending"
        record.last_error = type(exc).__name__
        ALERT_DELIVERY_FAILURES.labels(channel="webhook").inc()
        return False
