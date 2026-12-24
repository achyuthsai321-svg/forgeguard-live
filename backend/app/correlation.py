"""Time-window correlation: group detections for the same agent and rule into one open incident."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.detection import Detection
from backend.app.models import Incident, IncidentStatus
from backend.app.observability import INCIDENTS_CREATED, INCIDENTS_GROUPED
from backend.app.times import utc

WINDOW = timedelta(minutes=10)
ESCALATION_THRESHOLD = 5  # 5 medium/high hits in the window raise severity one step
ORDER = ["info", "low", "medium", "high", "critical"]


def escalate(severity: str) -> str:
    return ORDER[min(ORDER.index(severity) + 1, len(ORDER) - 1)]


def correlate(
    db: Session, agent_id, detection: Detection, event_time: datetime
) -> tuple[Incident, bool]:
    """Returns (incident, created)."""
    since = event_time - WINDOW
    existing = db.scalar(
        select(Incident)
        .where(
            Incident.agent_id == agent_id,
            Incident.rule_id == detection.rule_id,
            Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]),
            Incident.last_event_at >= since,
            Incident.first_event_at <= event_time + WINDOW,
        )
        .order_by(Incident.last_event_at.desc())
        .limit(1)
    )
    if existing:
        existing.event_count += 1
        existing.first_event_at = min(utc(existing.first_event_at), event_time)
        existing.last_event_at = max(utc(existing.last_event_at), event_time)
        if existing.event_count == ESCALATION_THRESHOLD and existing.severity in ("medium", "high"):
            existing.severity = escalate(existing.severity)
        INCIDENTS_GROUPED.inc()
        return existing, False
    incident = Incident(
        agent_id=agent_id,
        title=detection.name,
        description=detection.description,
        rule_id=detection.rule_id,
        severity=detection.severity,
        first_event_at=event_time,
        last_event_at=event_time,
    )
    db.add(incident)
    db.flush()
    INCIDENTS_CREATED.labels(severity=detection.severity).inc()
    return incident, True


def prune_seen_events(db: Session, older_than: timedelta = timedelta(hours=24)) -> int:
    from backend.app.models import SeenEvent

    cutoff = datetime.now(timezone.utc) - older_than
    stale = db.scalars(select(SeenEvent).where(SeenEvent.seen_at < cutoff)).all()
    for row in stale:
        db.delete(row)
    db.commit()
    return len(stale)
