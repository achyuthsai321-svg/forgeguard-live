from pathlib import Path

from backend.app.models import Incident, IncidentStatus
from backend.app.responses import create_simulated_action
from backend.app.schemas import ResponseRequest


def test_every_response_is_simulated(db, users, agent_credentials):
     agent, _ = agent_credentials
     incident = Incident(
          agent_id=agent.id, title="Test", description="Test",
          rule_id="FG-TEST", severity="critical", status=IncidentStatus.OPEN,
     )
     db.add(incident)
     db.commit()
     action = create_simulated_action(
          db, incident, users["analyst"],
          ResponseRequest(action_type="kill_process", parameters={"pid": "123"}),
     )
     assert action.mode == "simulated"
     assert action.output.startswith("SIMULATED")
def test_response_module_contains_no_shell_execution():
     source = Path("backend/app/responses.py").read_text()
     forbidden = ("subprocess", "os.system", "Popen(", "shell=True", "exec(", "eval(")
     assert all(item not in source for item in forbidden)
