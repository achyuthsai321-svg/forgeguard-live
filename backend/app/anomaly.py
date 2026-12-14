"""IsolationForest anomaly scoring on system_metric events. Trains per agent after 50 clean samples."""
from collections import defaultdict, deque
import numpy as np
from sklearn.ensemble import IsolationForest
FEATURES = ("cpu_percent", "memory_percent", "disk_percent", "process_count", "connection_count")
MIN_SAMPLES = 50
WINDOW = 500
class AnomalyScorer:
     def __init__(self):
          self.history: dict[str, deque] = defaultdict(lambda: deque(maxlen=WINDOW))
          self.models: dict[str, IsolationForest] = {}
     @staticmethod
     def vector(fields: dict) -> list[float] | None:
          try:
                 return [float(fields[name]) for name in FEATURES]
          except (KeyError, TypeError, ValueError):
                 return None
     def score(self, agent_id: str, fields: dict) -> float | None:
          vec = self.vector(fields)
          if vec is None:
                 return None
          history = self.history[agent_id]
          history.append(vec)
          if len(history) < MIN_SAMPLES:
                 return None
          if agent_id not in self.models or len(history) % 25 == 0:
                 model = IsolationForest(n_estimators=100, contamination=0.02, random_state=42)
                 model.fit(np.array(history))
                 self.models[agent_id] = model
          # decision_function: negative values are anomalous. Map to 0..1 where 1 is most anomalous.
          raw = float(self.models[agent_id].decision_function(np.array([vec]))[0])
          return round(min(1.0, max(0.0, 0.5 - raw)), 4)
