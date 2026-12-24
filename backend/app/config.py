from functools import lru_cache
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

WEAK_MARKERS = ("replace", "change", "password", "secret", "admin", "example", "test")
class Settings(BaseSettings):
     app_env: Literal["production", "development", "test"] = "production"
     public_url: str = "http://localhost:8000"
     database_url: str
     opensearch_url: str
     opensearch_username: str
     opensearch_password: str
     opensearch_ca_cert: str | None = None
     session_secret: str
     cors_origins: str = ""
     agent_token_ttl_hours: int = 168
     enrollment_token_ttl_minutes: int = 60
     heartbeat_stale_seconds: int = 60
     heartbeat_offline_seconds: int = 300
     max_batch_events: int = 500
     max_body_bytes: int = 2 * 1024 * 1024
     rules_path: str = "/app/rules/linux.yml"
     otel_exporter_otlp_endpoint: str | None = None
     otel_service_name: str = "forgeguard-backend"
     notification_webhook_url: str | None = None
     model_config = SettingsConfigDict(env_file=".env", extra="ignore")
     @field_validator("session_secret")
     @classmethod
     def session_secret_length(cls, value: str) -> str:
          if len(value) < 32:
               raise ValueError("SESSION_SECRET must be at least 32 characters")
          return value
     @model_validator(mode="after")
     def production_hardening(self) -> "Settings":
          if self.app_env != "production":
               return self
          problems = []
          for name in ("session_secret", "opensearch_password"):
               value = getattr(self, name).lower()
               if any(marker in value for marker in WEAK_MARKERS):
                    problems.append(f"{name} looks like a placeholder")
          if "REPLACE" in self.database_url or "change" in self.database_url.lower():
               problems.append("database_url contains a placeholder password")
          if not self.opensearch_url.startswith("https://"):
               problems.append("opensearch_url must use https in production")
          if not self.opensearch_ca_cert:
               problems.append("opensearch_ca_cert is required in production")
          if not self.public_url.startswith("https://"):
               problems.append("public_url must use https in production")
          if problems:
               raise ValueError("Refusing to start in production: " + "; ".join(problems))
          return self
@lru_cache
def get_settings() -> Settings:
     return Settings()
