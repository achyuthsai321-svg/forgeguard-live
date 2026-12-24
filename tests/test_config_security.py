import pytest
from pydantic import ValidationError

from backend.app.config import Settings
from backend.app.search import build_client


def test_production_rejects_weak_secrets():
     with pytest.raises(ValidationError):
          Settings(
               app_env="production",
               public_url="http://example.com",
               database_url="postgresql://user:change-me@db/app",
               opensearch_url="http://opensearch:9200",
               opensearch_username="admin",
               opensearch_password="admin",
               session_secret="replace-with-a-development-secret",
          )
def test_production_requires_opensearch_ca():
     with pytest.raises(ValidationError):
          Settings(
               app_env="production", public_url="https://fg.example.com",
               database_url="postgresql://fg:StrongDatabaseValue@db/fg",
               opensearch_url="https://opensearch:9200",
               opensearch_username="forgeguard_writer",
               opensearch_password="long-random-value-482742984",
               session_secret="long-random-session-value-482742984721847218947",
               opensearch_ca_cert=None,
          )
def test_opensearch_client_verifies_certs(monkeypatch):
     captured = {}
     monkeypatch.setattr("backend.app.search.settings.opensearch_ca_cert", "/tmp/test-ca.pem")
     monkeypatch.setattr("backend.app.search.OpenSearch", lambda **kwargs: captured.update(kwargs) or object())
     build_client()
     assert captured["use_ssl"] is True
     assert captured["verify_certs"] is True
     assert captured["ssl_assert_hostname"] == "opensearch.test"
     assert captured["ca_certs"] == "/tmp/test-ca.pem"
