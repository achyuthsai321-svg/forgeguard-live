import json
from pathlib import Path

import pytest

from backend.app.anomaly import ALERT_THRESHOLD, FEATURES, AnomalyScorer
from scripts.check_soak import check


def test_prior_samples_only_and_host_isolation():
    model = AnomalyScorer()
    row = dict(zip(FEATURES, [25, 40, 35, 120, 15]))
    for _ in range(50):
        assert model.score("a", row) is None
    assert model.score("b", row) is None
    assert model.score("a", dict(row, cpu_percent=99)) >= ALERT_THRESHOLD
    assert model.score("a", row) < ALERT_THRESHOLD
    assert len(model.history["b"]) == 1


@pytest.mark.parametrize("value", [float("nan"), float("inf"), None, -1, 105])
def test_bad_sample_does_not_enter_baseline(value):
    model = AnomalyScorer()
    assert model.score("a", dict(dict.fromkeys(FEATURES, 1), memory_percent=value)) is None
    assert "a" not in model.history


def test_evidence_checks(tmp_path):
    path = Path("docs/evidence")
    assert check(path, 130) >= 130
    with pytest.raises(ValueError, match="Need 86400"):
        check(path)
    trace = (path / "samples.csv").read_text()
    (tmp_path / "samples.csv").write_text(trace)
    original = (path / "live.json").read_text()
    report = json.loads(original)
    report["recovery"]["recovered"] = 0
    (tmp_path / "live.json").write_text(json.dumps(report))
    with pytest.raises(ValueError, match="recovery"):
        check(tmp_path, 130)
    (tmp_path / "live.json").write_text(original)
    (tmp_path / "samples.csv").write_text(trace.splitlines()[0] + "\n")
    with pytest.raises(ValueError, match="Missing"):
        check(tmp_path, 130)
