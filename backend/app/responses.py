"""Response actions are simulated in v0.1.0. No code path executes shell commands or signals processes."""
from sqlalchemy.orm import Session

from backend.app.models import AuditLog, Incident, ResponseAction, User
from backend.app.schemas import ResponseRequest

SIMULATION_NOTES = {
     "collect_processes": "Would request a process snapshot from the agent.",
     "collect_network": "Would request a network connection snapshot from the agent.",
     "collect_file_hashes": "Would request current hashes of monitored files.",
     "kill_process": "Would send SIGTERM to the given PID via an allowlisted agent task.",
     "isolate_host": "Would apply an nftables deny-all policy except the ForgeGuard backend.",
     "block_ip": "Would add the given IP to an nftables deny set.",
}
def create_simulated_action(db: Session, incident: Incident, user: User, payload: ResponseRequest) -> ResponseAction:
     action = ResponseAction(
          incident_id=incident.id,
          requested_by=user.id,
          action_type=payload.action_type,
          mode="simulated",
          output=f"SIMULATED (v0.1.0): {SIMULATION_NOTES[payload.action_type]} Parameters: {payload.parameters}",
     )
     db.add(action)
     db.add(AuditLog(actor=user.email, action="response.simulated", target=str(incident.id),
                         detail={"action_type": payload.action_type, "parameters": payload.parameters}))
     db.commit()
     db.refresh(action)
     return action
