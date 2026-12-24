import os
from datetime import datetime, timezone
from urllib.parse import urlparse
from uuid import uuid4

import pytest
from opensearchpy import OpenSearch
from sqlalchemy import create_engine, text

pytestmark = pytest.mark.integration
def test_postgres_migration_is_current():
     engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
     with engine.connect() as connection:
          revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
     assert revision == "0001"
def test_opensearch_tls_and_index_lifecycle():
     client = OpenSearch(
          hosts=[os.environ["OPENSEARCH_URL"]],
          http_auth=(os.environ["OPENSEARCH_USERNAME"], os.environ["OPENSEARCH_PASSWORD"]),
          use_ssl=True, verify_certs=True, ca_certs=os.environ["OPENSEARCH_CA_CERT"],
          ssl_assert_hostname=urlparse(os.environ["OPENSEARCH_URL"]).hostname,
     )
     assert client.cluster.health()["status"] in ("green", "yellow")
     template = client.indices.get_index_template(name="forgeguard-events")
     assert template["index_templates"]
     policy = client.transport.perform_request("GET", "/_plugins/_ism/policies/forgeguard-events")
     assert policy["_id"] == "forgeguard-events"
def test_duplicate_opensearch_document_id_is_idempotent():
     client = OpenSearch(
          hosts=[os.environ["OPENSEARCH_URL"]],
          http_auth=(os.environ["OPENSEARCH_USERNAME"], os.environ["OPENSEARCH_PASSWORD"]),
          use_ssl=True, verify_certs=True, ca_certs=os.environ["OPENSEARCH_CA_CERT"],
          ssl_assert_hostname=urlparse(os.environ["OPENSEARCH_URL"]).hostname,
     )
     event_id = str(uuid4())
     document = {
          "event_id": event_id, "agent_id": str(uuid4()),
          "timestamp": datetime.now(timezone.utc).isoformat(),
          "event_type": "process", "hostname": "integration",
          "severity": "info", "message": "integration test",
          "fields": {"pid": 1}, "detections": [],
     }
     index = f"forgeguard-events-integration-{event_id}"
     client.index(index=index, id=event_id, body=document, refresh=True)
     client.index(index=index, id=event_id, body=document, refresh=True)
     assert client.count(index=index)["count"] == 1
     client.indices.delete(index=index)
