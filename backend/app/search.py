"""OpenSearch client with mandatory certificate verification, index template and ISM lifecycle policy."""
from datetime import datetime
from urllib.parse import urlparse

from opensearchpy import OpenSearch

from backend.app.config import get_settings

settings = get_settings()
EVENT_INDEX_PREFIX = "forgeguard-events"
_client: OpenSearch | None = None
def build_client() -> OpenSearch:
     secure = settings.opensearch_url.startswith("https://")
     if settings.app_env == "production" and not secure:
          raise RuntimeError("OpenSearch must be reached over HTTPS in production")
     return OpenSearch(
          hosts=[settings.opensearch_url],
          http_auth=(settings.opensearch_username, settings.opensearch_password),
          use_ssl=secure,
          verify_certs=secure,                    # never False when TLS is used
          ca_certs=settings.opensearch_ca_cert,   # CA that signed the node certificate
          ssl_assert_hostname=urlparse(settings.opensearch_url).hostname,
          ssl_show_warn=False,
          timeout=10,
          max_retries=2,
          retry_on_timeout=True,
     )
def client() -> OpenSearch:
     global _client
     if _client is None:
          _client = build_client()
     return _client
def event_index(timestamp: datetime | str) -> str:
     if isinstance(timestamp, str):
          timestamp = datetime.fromisoformat(timestamp)
     return f"{EVENT_INDEX_PREFIX}-{timestamp:%Y.%m.%d}"
ISM_POLICY = {
     "policy": {
          "description": "Roll daily event indices to warm after 7 days and delete after 30 days",
          "default_state": "hot",
          "states": [
               {"name": "hot", "actions": [], "transitions": [{"state_name": "warm", "conditions": {"min_index_age": "7d"}}]},
               {"name": "warm", "actions": [{"read_only": {}}, {"force_merge": {"max_num_segments": 1}}],
                "transitions": [{"state_name": "delete", "conditions": {"min_index_age": "30d"}}]},
               {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
          ],
          "ism_template": [{"index_patterns": [f"{EVENT_INDEX_PREFIX}-*"], "priority": 100}],
     }
}
INDEX_TEMPLATE = {
     "index_patterns": [f"{EVENT_INDEX_PREFIX}-*"],
     "template": {
          "settings": {"number_of_shards": 1, "number_of_replicas": 0, "index.mapping.total_fields.limit": 200},
          "mappings": {
                "dynamic": "strict",
                "properties": {
                     "event_id": {"type": "keyword"},
                     "agent_id": {"type": "keyword"},
                     "timestamp": {"type": "date"},
                     "event_type": {"type": "keyword"},
                     "hostname": {"type": "keyword"},
                     "severity": {"type": "keyword"},
                     "message": {"type": "text"},
                     "fields": {"type": "object", "dynamic": True},
                     "detections": {"type": "keyword"},
                     "anomaly_score": {"type": "float"},
                },
          },
     },
}
def ensure_index_lifecycle() -> None:
     os_client = client()
     os_client.indices.put_index_template(name="forgeguard-events", body=INDEX_TEMPLATE)
     os_client.transport.perform_request("PUT", "/_plugins/_ism/policies/forgeguard-events", body=ISM_POLICY,
                                             params={}) if not _policy_exists(os_client) else None
def _policy_exists(os_client: OpenSearch) -> bool:
     try:
          os_client.transport.perform_request("GET", "/_plugins/_ism/policies/forgeguard-events")
          return True
     except Exception:
          return False
def index_event(document: dict) -> None:
     client().index(index=event_index(document["timestamp"]), id=document["event_id"], body=document, refresh=False)
def search_events(query: str, size: int = 100) -> list[dict]:
     body = {
          "size": min(size, 500),
          "sort": [{"timestamp": "desc"}],
          "query": {"simple_query_string": {"query": query, "default_operator": "and"}} if query else {"match_all": {}},
     }
     result = client().search(index=f"{EVENT_INDEX_PREFIX}-*", body=body)
     return [hit["_source"] for hit in result["hits"]["hits"]]
def cluster_health() -> str:
     return client().cluster.health(request_timeout=2)["status"]
