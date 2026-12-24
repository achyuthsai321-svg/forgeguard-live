from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

EventType = Literal["system_metric", "process", "file_integrity", "network", "agent_health"]
Severity = Literal["info", "low", "medium", "high", "critical"]
MAX_FIELD_STRING = 4096
MAX_FIELDS = 40
class StrictModel(BaseModel):
     model_config = ConfigDict(extra="forbid")
class EnrollRequest(StrictModel):
     enrollment_token: str = Field(min_length=20, max_length=128)
     hostname: str = Field(min_length=1, max_length=255)
     os_name: str = Field(min_length=1, max_length=100)
     os_version: str = Field(min_length=1, max_length=100)
     agent_version: str = Field(min_length=1, max_length=50)
class AgentCredentials(BaseModel):
     agent_id: UUID
     token: str
     expires_at: datetime
class Heartbeat(StrictModel):
     timestamp: datetime
     queue_depth: int = Field(ge=0, le=10_000_000)
     queue_bytes: int = Field(ge=0)
     dropped_events: int = Field(ge=0)
     agent_version: str = Field(max_length=50)
     @field_validator("timestamp")
     @classmethod
     def aware(cls, value: datetime) -> datetime:
          if value.tzinfo is None:
               raise ValueError("timestamp must be timezone-aware")
          return value
class SecurityEvent(StrictModel):
     event_id: UUID
     timestamp: datetime
     event_type: EventType
     hostname: str = Field(min_length=1, max_length=255)
     message: str = Field(min_length=1, max_length=2000)
     severity: Severity = "info"
     fields: dict[str, Any] = Field(default_factory=dict)
     @field_validator("timestamp")
     @classmethod
     def aware(cls, value: datetime) -> datetime:
          if value.tzinfo is None:
               raise ValueError("timestamp must be timezone-aware")
          skew = abs((datetime.now(timezone.utc) - value).total_seconds())
          if skew > 7 * 24 * 3600:
               raise ValueError("timestamp is more than 7 days from server time")
          return value
     @field_validator("fields")
     @classmethod
     def bounded_fields(cls, value: dict[str, Any]) -> dict[str, Any]:
          if len(value) > MAX_FIELDS:
               raise ValueError(f"fields may contain at most {MAX_FIELDS} keys")
          for key, item in value.items():
               if not isinstance(key, str) or len(key) > 64:
                    raise ValueError("field keys must be strings of at most 64 characters")
               if isinstance(item, (dict, list)):
                    raise ValueError(f"field '{key}' must be a scalar")
               if isinstance(item, str) and len(item) > MAX_FIELD_STRING:
                    raise ValueError(f"field '{key}' exceeds {MAX_FIELD_STRING} characters")
          return value
class EventBatch(StrictModel):
     events: list[SecurityEvent] = Field(min_length=1, max_length=500)
class LoginRequest(StrictModel):
     email: EmailStr
     password: str = Field(min_length=12, max_length=256)
class IncidentUpdate(StrictModel):
     status: Literal["open", "investigating", "resolved", "false_positive"]
class ResponseRequest(StrictModel):
     action_type: Literal[
          "collect_processes", "collect_network", "collect_file_hashes",
          "kill_process", "isolate_host", "block_ip",
     ]
     parameters: dict[str, str] = Field(default_factory=dict, max_length=5)
class EnrollmentTokenCreate(StrictModel):
     label: str = Field(max_length=255, default="")
