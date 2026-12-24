import logging
import platform
import signal
import socket
import time

from agent.forgeguard_agent.buffer import EventBuffer
from agent.forgeguard_agent.collectors import (
     collect_network,
     collect_processes,
     collect_system,
     verify_host_context,
)
from agent.forgeguard_agent.config import AgentSettings
from agent.forgeguard_agent.fim import FileIntegrityMonitor
from agent.forgeguard_agent.transport import Transport

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s forgeguard-agent %(message)s")
log = logging.getLogger("forgeguard-agent")
running = True
def stop(_signum, _frame):
     global running
     running = False
def main() -> None:
     signal.signal(signal.SIGTERM, stop)
     signal.signal(signal.SIGINT, stop)
     settings = AgentSettings()
     settings.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
     buffer = EventBuffer(
          settings.state_dir / "events.sqlite3",
          settings.queue_max_events,
          settings.queue_max_bytes,
     )
     transport = Transport(settings, buffer)
     transport.enroll(socket.gethostname(), platform.system(), platform.version())
     fim = FileIntegrityMonitor(settings.state_dir / "fim-baseline.json", settings.path_list, socket.gethostname())
     log.info("Started with host context: %s", verify_host_context())
     last_heartbeat = last_collection = last_fim = 0.0
     while running:
          now = time.monotonic()
          if now - last_heartbeat >= settings.heartbeat_interval_seconds:
               if not transport.heartbeat():
                    log.warning("Heartbeat failed; queue_depth=%d", buffer.stats()["events"])
               try:
                    transport.rotate_if_due()
               except Exception as exc:
                    log.warning("Token rotation failed: %s", type(exc).__name__)
               last_heartbeat = now
          if now - last_collection >= settings.collection_interval_seconds:
               events = [collect_system()]
               events.extend(collect_processes(settings.process_limit))
               events.extend(collect_network(settings.connection_limit))
               for event in events:
                    buffer.add(event)
               last_collection = now
          if now - last_fim >= settings.fim_interval_seconds:
               for event in fim.scan():
                     buffer.add(event)
               last_fim = now
          sent = transport.flush_once()
          if sent:
               log.info("Delivered %d events; remaining=%d", sent, buffer.stats()["events"])
          time.sleep(1)
if __name__ == "__main__":
     main()
