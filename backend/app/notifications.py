import httpx
from sqlalchemy.orm import Session
from backend.app.config import get_settings
from backend.app.models import Incident, Notification
from backend.app.observability import ALERT_DELIVERY_FAILURES, ALERTS_SENT
settings = get_settings()
MAX_ATTEMPTS = 3
def notify_incident(db: Session, incident: Incident) -> None:
     """Record a notification and try webhook delivery. Failures are counted and left pending for retry."""
     if incident.severity not in ("high", "critical"):
          return
     record = Notification(incident_id=incident.id, channel="webhook")
     db.add(record)
     db.flush()
     deliver(db, record, incident)
def deliver(db: Session, record: Notification, incident: Incident) -> bool:
     if not settings.notification_webhook_url:
          record.status = "skipped"
          record.last_error = "no webhook configured"
          return False
     record.attempts += 1
     try:
          response = httpx.post(
               settings.notification_webhook_url,
               json={"text": f"[ForgeGuard {incident.severity.upper()}] {incident.title} on agent {incident.agent_id}"},
               timeout=5,
          )
          response.raise_for_status()
          record.status = "sent"
          ALERTS_SENT.labels(channel="webhook").inc()
          return True
     except httpx.HTTPError as exc:
          record.status = "failed" if record.attempts >= MAX_ATTEMPTS else "pending"
          record.last_error = str(exc)[:500]
          ALERT_DELIVERY_FAILURES.labels(channel="webhook").inc()
          return False
