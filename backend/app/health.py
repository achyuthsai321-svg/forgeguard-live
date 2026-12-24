from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.observability import DB_UP, OPENSEARCH_STATUS
from backend.app.search import cluster_health

HEALTH_VALUE = {"green": 2, "yellow": 1, "red": 0}
def check_postgres(db: Session) -> bool:
     try:
          db.execute(text("SELECT 1"))
          DB_UP.set(1)
          return True
     except Exception:
          DB_UP.set(0)
          return False
def check_opensearch() -> str:
     try:
          status = cluster_health()
     except Exception:
          status = "unreachable"
     OPENSEARCH_STATUS.set(HEALTH_VALUE.get(status, 0))
     return status
