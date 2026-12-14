"""Host collectors. Installed by systemd, these read the real host /proc and filesystem."""
import os
import platform
import socket
from datetime import datetime, timezone
from uuid import uuid4
import psutil
HOSTNAME = socket.gethostname()
def _event(event_type: str, message: str, fields: dict, severity: str = "info") -> dict:
     return {
          "event_id": str(uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
          "event_type": event_type, "hostname": HOSTNAME, "message": message,
          "severity": severity, "fields": fields,
     }
def collect_system() -> dict:
     memory = psutil.virtual_memory()
     disk = psutil.disk_usage("/")
     return _event("system_metric", "Host resource metrics", {
          "cpu_percent": psutil.cpu_percent(interval=0.1),
          "memory_percent": memory.percent,
          "disk_percent": disk.percent,
          "process_count": len(psutil.pids()),
          "connection_count": len(psutil.net_connections(kind="inet")),
          "boot_time": psutil.boot_time(),
          "kernel": platform.release(),
     })
def collect_processes(limit: int) -> list[dict]:
     events = []
     for process in psutil.process_iter(["pid", "ppid", "name", "username", "exe", "cmdline", "create_time"]):
          if len(events) >= limit:
                 break
          try:
                 info = process.info
                 events.append(_event("process", f"Observed process {info.get('name') or 'unknown'}", {
                       "pid": info["pid"], "ppid": info.get("ppid") or 0,
                       "process_name": (info.get("name") or "")[:255],
                       "username": (info.get("username") or "")[:255],
                       "executable": (info.get("exe") or "")[:4096],
                       "command_line": " ".join(info.get("cmdline") or [])[:4096],
                       "create_time": info.get("create_time") or 0,
                 }))
          except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                 continue
     return events
def collect_network(limit: int) -> list[dict]:
     events = []
     try:
          connections = psutil.net_connections(kind="inet")
     except psutil.AccessDenied:
          return [_event("agent_health", "Network telemetry permission denied",
                             {"collector": "network", "error": "access_denied"}, "medium")]
     for connection in connections[:limit]:
          local = f"{connection.laddr.ip}:{connection.laddr.port}" if connection.laddr else ""
          remote = f"{connection.raddr.ip}:{connection.raddr.port}" if connection.raddr else ""
          events.append(_event("network", f"Observed {connection.status} socket {local}", {
                "pid": connection.pid or 0, "status": connection.status,
                "local_address": local, "remote_address": remote,
                "listening": connection.status == psutil.CONN_LISTEN,
                "family": int(connection.family), "socket_type": int(connection.type),
          }))
     return events
def verify_host_context() -> dict:
     """Evidence that primary deployment observes the host, not a container namespace."""
     return {
          "pid_1_exe": os.readlink("/proc/1/exe"),
          "hostname": HOSTNAME,
          "kernel": platform.release(),
          "process_count": len(psutil.pids()),
     }
