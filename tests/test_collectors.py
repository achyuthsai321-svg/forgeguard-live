import os

import pytest

from agent.forgeguard_agent.collectors import (
     collect_network,
     collect_processes,
     collect_system,
     verify_host_context,
)


def test_collectors_return_bounded_real_data():
     system = collect_system()
     processes = collect_processes(10)
     network = collect_network(10)
     assert system["event_type"] == "system_metric"
     assert len(processes) <= 10
     assert len(network) <= 10
     assert all("pid" in item["fields"] for item in processes)
@pytest.mark.host
def test_systemd_agent_sees_actual_host_pid_one():
     context = verify_host_context()
     processes = collect_processes(100_000)
     assert os.path.exists("/proc/1/exe")
     assert any(item["fields"]["pid"] == 1 for item in processes)
     assert context["process_count"] > 1
