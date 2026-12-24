"""Per-host IsolationForest and robust univariate deviation. Scores are not probabilities."""

from collections import defaultdict, deque

import numpy as np
from sklearn.ensemble import IsolationForest

FEATURES = ("cpu_percent", "memory_percent", "disk_percent", "process_count", "connection_count")
MIN_SAMPLES = 50
WINDOW = 500
# Minimum scales in percentage points, process counts and connection counts.
FLOORS = np.array([5.0, 3.0, 1.0, 8.0, 10.0])
ALERT_THRESHOLD = 0.75


def robust_scores(baseline, observations):
    center = np.median(baseline, axis=0)
    scale = np.maximum(1.4826 * np.median(np.abs(baseline - center), axis=0), FLOORS)
    distance = np.max(np.abs(observations - center) / scale, axis=-1)
    return np.minimum(1.0, distance / 6.0)


class AnomalyScorer:
    def __init__(self):
        self.history = defaultdict(lambda: deque(maxlen=WINDOW))
        self.models = {}
        self.samples = defaultdict(int)

    @staticmethod
    def vector(fields):
        try:
            values = [float(fields[name]) for name in FEATURES]
        except (KeyError, TypeError, ValueError, OverflowError):
            return None
        if (
            not np.isfinite(values).all()
            or any(x < 0 for x in values)
            or any(x > 100 for x in values[:3])
        ):
            return None
        return values

    def score(self, agent_id, fields):
        vec = self.vector(fields)
        if vec is None:
            return None
        history = self.history[agent_id]
        if len(history) < MIN_SAMPLES:
            history.append(vec)
            return None
        baseline = np.asarray(history)
        # Fit only on earlier observations, before appending the incoming sample.
        if agent_id not in self.models or self.samples[agent_id] % 25 == 0:
            model = IsolationForest(n_estimators=100, contamination=0.02, random_state=42)
            model.fit(baseline)
            self.models[agent_id] = model
        raw = float(self.models[agent_id].decision_function(np.asarray([vec]))[0])
        score = max(0.5 - raw, float(robust_scores(baseline, np.asarray(vec))))
        self.samples[agent_id] += 1
        history.append(vec)
        return round(min(1.0, score), 4)
