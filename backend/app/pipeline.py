"""Event processing pipeline. Every stage is traced and timed."""
import time
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from backend.app.anomaly import ALERT_THRESHOLD, AnomalyScorer
from backend.app.correlation import correlate
from backend.app.detection import DetectionEngine
from backend.app.models import Agent, AnomalyScore, SeenEvent
from backend.app.notifications import notify_incident
from backend.app.observability import (
     BATCH_LATENCY,
     DETECTIONS,
     EVENTS_DUPLICATE,
     EVENTS_INGESTED,
     STAGE_LATENCY,
     STORAGE_FAILURES,
     tracer,
)
from backend.app.schemas import EventBatch, SecurityEvent
from backend.app.search import index_event
from backend.app.websocket import manager

ANOMALY_ALERT_THRESHOLD = ALERT_THRESHOLD
class StorageUnavailable(Exception):
     pass
class Pipeline:
     def __init__(self, engine: DetectionEngine, scorer: AnomalyScorer, indexer=index_event):
          self.engine = engine
          self.scorer = scorer
          self.indexer = indexer
     def _timed(self, stage: str):
          return STAGE_LATENCY.labels(stage=stage).time()
     def _dedup(self, db: Session, agent: Agent, event: SecurityEvent) -> bool:
          """Returns True if the event is new. Relies on the primary key for atomicity."""
          from sqlalchemy.exc import IntegrityError
          with self._timed("dedup"):
               try:
                    with db.begin_nested():
                         db.add(SeenEvent(event_id=event.event_id, agent_id=agent.id))
                    return True
               except IntegrityError:
                    EVENTS_DUPLICATE.inc()
                    return False
     async def process_batch(self, db: Session, agent: Agent, batch: EventBatch) -> dict:
          started = time.perf_counter()
          accepted = duplicates = detections_total = 0
          messages = []
          with tracer().start_as_current_span("pipeline.batch") as span:
               span.set_attribute("agent.id", str(agent.id))
               span.set_attribute("batch.size", len(batch.events))
               for event in batch.events:
                    if not self._dedup(db, agent, event):
                         duplicates += 1
                         continue
                    document = event.model_dump(mode="json")
                    document["agent_id"] = str(agent.id)
                    document["timestamp"] = event.timestamp
                    document["detections"] = []
                    with tracer().start_as_current_span("pipeline.detect"), self._timed("detect"):
                         detections = self.engine.evaluate(event.model_dump())
                         document["detections"] = [d.rule_id for d in detections]
                    anomaly = None
                    if event.event_type == "system_metric":
                         with tracer().start_as_current_span("pipeline.anomaly"), self._timed("anomaly"):
                               anomaly = self.scorer.score(str(agent.id), event.fields)
                               if anomaly is not None:
                                    document["anomaly_score"] = anomaly
                                    db.add(AnomalyScore(agent_id=agent.id, score=anomaly, features=event.fields))
                    with tracer().start_as_current_span("pipeline.index"), self._timed("index"):
                         try:
                               self.indexer({**document, "timestamp": event.timestamp.isoformat()})
                         except Exception as exc:
                               STORAGE_FAILURES.labels(backend="opensearch").inc()
                               db.rollback()
                               raise StorageUnavailable("OpenSearch write failed") from exc
                    accepted += 1
                    EVENTS_INGESTED.labels(event_type=event.event_type).inc()
                    for detection in detections:
                         DETECTIONS.labels(severity=detection.severity, rule_id=detection.rule_id).inc()
                         with tracer().start_as_current_span("pipeline.correlate"), self._timed("correlate"):
                               incident, created = correlate(db, agent.id, detection, event.timestamp)
                         detections_total += 1
                         if created:
                               with tracer().start_as_current_span("pipeline.notify"), self._timed("notify"):
                                    notify_incident(db, incident)
                         with self._timed("broadcast"):
                               messages.append({
                                    "kind": "detection", "incident_id": str(incident.id), "created": created,
                                    "agent_id": str(agent.id), "hostname": event.hostname,
                                    "rule_id": detection.rule_id, "title": detection.name,
                                    "severity": incident.severity, "event_count": incident.event_count,
                               })
                    if anomaly is not None and anomaly >= ANOMALY_ALERT_THRESHOLD:
                         messages.append({
                               "kind": "anomaly", "agent_id": str(agent.id), "hostname": event.hostname,
                               "score": anomaly, "severity": "medium",
                               "title": f"Anomalous resource profile (score {anomaly})",
                         })
                    with self._timed("broadcast"):
                         messages.append({
                               "kind": "event", "agent_id": str(agent.id), "hostname": event.hostname,
                               "event_type": event.event_type, "severity": event.severity, "message": event.message,
                               "timestamp": event.timestamp.isoformat(),
                         })
               db.commit()
          for message in messages:
               await manager.broadcast(message)
          BATCH_LATENCY.observe(time.perf_counter() - started)
          return {"accepted": accepted, "duplicates": duplicates, "detections": detections_total,
                    "server_time": datetime.now(timezone.utc).isoformat()}
