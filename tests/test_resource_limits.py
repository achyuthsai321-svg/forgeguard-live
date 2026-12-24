from pathlib import Path

from agent.forgeguard_agent.config import AgentSettings


def test_agent_configuration_has_hard_queue_limits(tmp_path):
     settings = AgentSettings(backend_url="https://fg.test", state_dir=tmp_path)
     assert settings.queue_max_events == 50_000
     assert settings.queue_max_bytes == 256 * 1024 * 1024
def test_systemd_unit_has_resource_and_privilege_limits():
     unit = Path("agent/systemd/forgeguard-agent.service").read_text()
     required = [
          "User=forgeguard", "CPUQuota=", "MemoryMax=", "TasksMax=", "LimitNOFILE=",
          "NoNewPrivileges=true", "CapabilityBoundingSet=", "ProtectSystem=strict",
          "ProtectHome=true", "MemoryDenyWriteExecute=true", "ReadWritePaths=/var/lib/forgeguard",
     ]
     for directive in required:
          assert directive in unit
def test_agent_rejects_queue_larger_than_one_gib(tmp_path):
     try:
          AgentSettings(
                 backend_url="https://fg.test", state_dir=tmp_path,
                 queue_max_bytes=2 * 1024 * 1024 * 1024,
          )
          assert False
     except ValueError:
          pass
