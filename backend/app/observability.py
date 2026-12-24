"""Prometheus metrics and OpenTelemetry tracing for the whole pipeline."""
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from prometheus_client import Counter, Gauge, Histogram

from backend.app.config import get_settings

settings = get_settings()
# Ingestion
EVENTS_INGESTED = Counter("forgeguard_events_ingested_total", "Events accepted", ["event_type"])
EVENTS_REJECTED = Counter("forgeguard_events_rejected_total", "Events rejected", ["reason"])
EVENTS_DUPLICATE = Counter("forgeguard_events_duplicate_total", "Events dropped as duplicates")
BATCHES = Counter("forgeguard_batches_total", "Batches received", ["result"])
# Latency per stage
STAGE_LATENCY = Histogram(
     "forgeguard_stage_latency_seconds", "Pipeline stage latency",
     ["stage"], buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
)
BATCH_LATENCY = Histogram("forgeguard_batch_latency_seconds", "End-to-end batch processing latency")
# Failures
STORAGE_FAILURES = Counter("forgeguard_storage_failures_total", "Storage write failures", ["backend"])
ALERT_DELIVERY_FAILURES = Counter("forgeguard_alert_delivery_failures_total", "Notification delivery failures", ["channel"])
ALERTS_SENT = Counter("forgeguard_alerts_sent_total", "Notifications delivered", ["channel"])
# Detections
DETECTIONS = Counter("forgeguard_detections_total", "Detections", ["severity", "rule_id"])
INCIDENTS_CREATED = Counter("forgeguard_incidents_created_total", "New incidents", ["severity"])
INCIDENTS_GROUPED = Counter("forgeguard_incidents_grouped_total", "Detections merged into an existing incident")
# Health and backlog
DB_UP = Gauge("forgeguard_postgres_up", "PostgreSQL reachable (1/0)")
OPENSEARCH_STATUS = Gauge("forgeguard_opensearch_health", "OpenSearch health: 2 green, 1 yellow, 0 red/unreachable")
WS_CONNECTIONS = Gauge("forgeguard_websocket_connections", "Authenticated dashboard WebSocket connections")
AGENTS_BY_STATUS = Gauge("forgeguard_agents", "Agents by status", ["status"])
AGENT_QUEUE_DEPTH = Gauge("forgeguard_agent_queue_depth", "Last reported agent buffer depth", ["agent_id"])
AGENT_DROPPED = Gauge("forgeguard_agent_dropped_events", "Agent-reported dropped events since start", ["agent_id"])
NOTIFICATION_BACKLOG = Gauge("forgeguard_notification_backlog", "Pending notifications")
_configured = False
def configure_tracing(app) -> None:
     global _configured
     if _configured:
          return
     provider = TracerProvider(resource=Resource.create({"service.name": settings.otel_service_name}))
     if settings.otel_exporter_otlp_endpoint:
          provider.add_span_processor(
               BatchSpanProcessor(OTLPSpanExporter(endpoint=f"{settings.otel_exporter_otlp_endpoint}/v1/traces"))
          )
     trace.set_tracer_provider(provider)
     from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
     FastAPIInstrumentor.instrument_app(app, excluded_urls="health.*,metrics")
     _configured = True
def tracer():
     return trace.get_tracer("forgeguard.pipeline")
