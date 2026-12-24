from pathlib import Path
from urllib.parse import urlparse

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class AgentSettings(BaseSettings):
    backend_url: str
    enrollment_token: str | None = None
    ca_bundle: Path | None = None
    state_dir: Path = Path("/var/lib/forgeguard")
    monitored_paths: str = "/etc/passwd,/etc/group,/etc/sudoers,/etc/ssh/sshd_config"
    heartbeat_interval_seconds: int = 15
    collection_interval_seconds: int = 15
    fim_interval_seconds: int = 30
    batch_size: int = 100
    queue_max_events: int = 50_000
    queue_max_bytes: int = 256 * 1024 * 1024
    process_limit: int = 2_000
    connection_limit: int = 5_000
    token_rotate_before_seconds: int = 3600
    agent_version: str = "0.1.0"
    model_config = SettingsConfigDict(env_file="/etc/forgeguard/agent.conf", extra="ignore")

    @field_validator("backend_url")
    @classmethod
    def https_required(cls, value: str) -> str:
        parsed = urlparse(value)
        if parsed.scheme != "https":
            raise ValueError("BACKEND_URL must use HTTPS")
        if not parsed.netloc:
            raise ValueError("BACKEND_URL is invalid")
        return value.rstrip("/")

    @model_validator(mode="after")
    def bounded_values(self) -> "AgentSettings":
        if not 10 <= self.batch_size <= 500:
            raise ValueError("batch_size must be 10..500")
        if not 1_000 <= self.queue_max_events <= 1_000_000:
            raise ValueError("queue_max_events must be 1,000..1,000,000")
        if (
            min(
                self.heartbeat_interval_seconds,
                self.fim_interval_seconds,
                self.collection_interval_seconds,
                self.queue_max_bytes,
                self.process_limit,
                self.connection_limit,
            )
            < 1
        ):
            raise ValueError("Intervals and capacity limits must be positive")
        if self.queue_max_bytes > 1024 * 1024 * 1024:
            raise ValueError("queue_max_bytes cannot exceed 1 GiB")
        return self

    @property
    def path_list(self) -> list[Path]:
        return [Path(item.strip()) for item in self.monitored_paths.split(",") if item.strip()]
