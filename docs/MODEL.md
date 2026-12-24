# Workload anomaly model

## Why combine two signals?

The exploratory [pilot](evidence/pilot.json) found that the original IsolationForest ranking could separate many unusual examples while its 0.75 alert threshold missed all 50 synthetic changes. Simply selecting a threshold from normal samples was insufficient in that pilot. The revised detector considers both a multivariate score and unusually large movements in individual metrics.

Each endpoint keeps up to 500 valid samples of CPU, memory, disk, process count and network connection count. A new host warms up on 50 earlier samples. Every 25 scored observations the forest refits on the preceding window. The current observation enters history after scoring. A restart clears history.

The robust score takes the largest absolute deviation from a feature median, divides by its scaled median absolute deviation with a feature-specific floor, then divides by six and caps at one. The final score takes the larger of that result and the clipped forest score. A score at least 0.75 generates a WebSocket signal. It is not a probability. This path does not trigger automatic containment or an incident webhook.

## Reproducible comparison

Run `python -m scripts.evaluate_anomaly`. The [result](evidence/anomaly.json) uses fresh seeds 901–903, 100 warm-up points and an online stream of 550 synthetic observations. The script mixes 25 CPU changes and 25 paired memory and connection changes with 500 ordinary observations. Both detectors see the same historical data and threshold.

| Model | True alerts | False alerts | Missed | Recall | Average precision |
|---|---:|---:|---:|---:|---:|
| IsolationForest alone | 0 | 0 | 50 | 0% | 0.7914 |
| Combined | 40 | 1 | 10 | 80% | 0.9884 |

Average precision measures ranking over multiple thresholds. A useful ranking can still produce zero alerts at a particular threshold. The combined method inherits assumptions about the generator and can adapt to persistent drift. The synthetic stream is distinct from both real lab process measurements and rule regression fixtures. It cannot validate field performance.
