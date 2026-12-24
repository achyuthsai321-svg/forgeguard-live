"""Deterministic resource benchmark. Measures artificial workload shifts, not attacks."""

import json
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from backend.app.anomaly import ALERT_THRESHOLD, FEATURES, AnomalyScorer


def workload(seed, size):
    rng = np.random.default_rng(seed)
    demand = rng.normal(0, 1, (size, 1))
    base = np.array([32, 55, 44, 175, 120])
    data = base + demand * [7, 2, 0.1, 12, 15] + rng.normal(size=(size, 5)) * [6, 4, 1, 10, 20]
    data[:, :3] = data[:, :3].clip(0, 100)
    data[:, 3:] = data[:, 3:].clip(0).round()
    return data


def metrics(truth, scores):
    hits = scores >= ALERT_THRESHOLD
    tp = int((truth & hits).sum())
    fp = int((~truth & hits).sum())
    return dict(
        tp=tp,
        fp=fp,
        fn=int(truth.sum()) - tp,
        tn=int((~truth).sum()) - fp,
        recall=round(float(tp / truth.sum()), 4),
        precision=round(tp / (tp + fp), 4) if tp + fp else None,
        false_positive_rate=round(float(fp / (~truth).sum()), 4),
        roc_auc=round(roc_auc_score(truth, scores), 4),
        average_precision=round(average_precision_score(truth, scores), 4),
    )


def evaluate():
    # Fresh seeds after the exploratory pilot. Include mild changes as well as spikes.
    scorer = AnomalyScorer()
    for row in workload(901, 100):
        scorer.score("host", dict(zip(FEATURES, row)))
    stream = workload(902, 550)
    rng = np.random.default_rng(903)
    chosen = rng.choice(len(stream), 50, replace=False)
    stream[chosen[:25], 0] = rng.uniform(65, 100, 25)
    stream[chosen[25:], 1] = rng.uniform(73, 95, 25)
    stream[chosen[25:], 4] += rng.integers(60, 200, 25)
    truth = np.zeros(len(stream), dtype=bool)
    truth[chosen] = True
    forest = []
    combined = []
    for row in stream:
        combined.append(scorer.score("host", dict(zip(FEATURES, row))))
        # Same fitted model and past history as the combined detector.
        forest.append(np.clip(0.5 - scorer.models["host"].decision_function(row[None, :])[0], 0, 1))
    return dict(
        dataset="synthetic-v2",
        seeds=[901, 902, 903],
        warmup=100,
        normal=500,
        shifted=50,
        threshold=ALERT_THRESHOLD,
        isolation_forest=metrics(truth, np.round(forest, 4)),
        combined=metrics(truth, np.array(combined)),
    )


if __name__ == "__main__":
    result = json.dumps(evaluate(), indent=2)
    print(result)
    Path("docs/evidence/anomaly.json").write_text(result + "\n")
