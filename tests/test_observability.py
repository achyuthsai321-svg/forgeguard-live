from prometheus_client import generate_latest

from backend.app.observability import (
     AGENT_QUEUE_DEPTH,
     ALERT_DELIVERY_FAILURES,
     EVENTS_INGESTED,
     STAGE_LATENCY,
     WS_CONNECTIONS,
)


def test_required_metrics_are_exported():
     EVENTS_INGESTED.labels(event_type="process").inc()
     STAGE_LATENCY.labels(stage="index").observe(0.01)
     AGENT_QUEUE_DEPTH.labels(agent_id="test").set(4)
     ALERT_DELIVERY_FAILURES.labels(channel="webhook").inc()
     WS_CONNECTIONS.set(2)
     output = generate_latest().decode()
     for name in (
          "forgeguard_events_ingested_total",
          "forgeguard_stage_latency_seconds",
          "forgeguard_agent_queue_depth",
          "forgeguard_alert_delivery_failures_total",
          "forgeguard_websocket_connections",
          "forgeguard_postgres_up",
          "forgeguard_opensearch_health",
          "forgeguard_agents",
     ):
          assert name in output
