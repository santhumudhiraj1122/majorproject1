from sklearn.ensemble import RandomForestClassifier
import numpy as np


class RiskModel:
    """Small deterministic risk classifier with an explainable fallback feature set."""

    severity_values = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

    def __init__(self):
        features = np.array([
            [1], [2], [3], [4],
            [1],
        ])
        labels = np.array([1, 2, 3, 4, 1])
        self.model = RandomForestClassifier(n_estimators=50, random_state=42)
        self.model.fit(features, labels)

    def predict(self, findings):
        scores = []
        for finding in findings:
            severity = self.severity_values.get(
                str(finding.get("severity", "LOW")).upper(), 1
            )
            probability = self.model.predict_proba([[severity]])[0]
            highest = int(np.argmax(probability) + 1)
            scores.append(round((highest / 4) * 100, 1))
        return scores

