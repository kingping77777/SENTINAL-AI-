"""
SentinelAI — Anomaly Detection Agent (6th Agent)
Uses Isolation Forest (Scikit-Learn) to catch statistical outliers
that rule-based agents cannot detect.
"""

import math
import numpy as np
from sklearn.ensemble import IsolationForest
from agents.base_agent import BaseAgent

# Country risk scores for feature extraction
COUNTRY_RISK = {
    "US": 0.1, "GB": 0.1, "DE": 0.1, "IN": 0.2, "BR": 0.3,
    "RU": 0.9, "CN": 0.9, "KP": 1.0, "IR": 0.95, "SY": 0.95,
}


def _extract_features(log: dict) -> list:
    """Convert a log entry into a numerical feature vector."""
    hour = log.get("hour", 12)
    login_count = log.get("login_count", 1)
    failure_rate = log.get("failure_rate", 0.0)
    port_count = log.get("port_count", 1)
    country = log.get("country", "US").upper()
    country_risk = COUNTRY_RISK.get(country, 0.5)
    bytes_sent = log.get("bytes_sent", 0) or 0
    bytes_norm = math.log1p(int(bytes_sent)) / 20  # normalize large values

    return [
        float(hour),
        float(login_count),
        float(failure_rate),
        float(port_count),
        float(country_risk),
        float(bytes_norm),
    ]


class AnomalyAgent(BaseAgent):
    """Isolation Forest unsupervised ML agent — catches what rules miss."""

    def __init__(self):
        super().__init__("Anomaly Detection Agent")

    def analyze(self, logs: list, context: dict) -> dict:
        if not logs:
            return self.result()

        try:
            feature_matrix = [_extract_features(log) for log in logs]
            X = np.array(feature_matrix, dtype=float)

            # Isolation Forest: contamination = expected % of anomalies
            model = IsolationForest(
                n_estimators=100,
                contamination=0.15,
                random_state=42,
            )
            model.fit(X)

            predictions = model.predict(X)          # -1 = anomaly, 1 = normal
            scores = model.decision_function(X)     # more negative = more anomalous

            anomalies_detected = []
            for i, (pred, score) in enumerate(zip(predictions, scores)):
                if pred == -1:  # anomaly
                    log = logs[i]
                    # Normalize isolation score to 0–1 (more anomalous = closer to 1)
                    isolation_score = min(1.0, max(0.0, 1.0 - (score + 0.5)))
                    delta = math.floor(15 * isolation_score)
                    self.score_delta += delta

                    self._flag_anomaly(log, isolation_score, delta, i)
                    anomalies_detected.append(i)

            context["anomaly_indices"] = anomalies_detected
            context["anomaly_count"] = len(anomalies_detected)

        except Exception as e:
            # Graceful degradation — never crash
            self.recommendations.append(
                f"Anomaly Agent could not complete analysis: {str(e)}"
            )

        return self.result()

    def _flag_anomaly(self, log: dict, isolation_score: float, delta: int, idx: int):
        ip = log.get("ip", "unknown")
        confidence = round(isolation_score, 2)

        if confidence > 0.7:
            severity = "HIGH"
        elif confidence > 0.4:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        self.threats.append(
            f"Statistical anomaly detected in log #{idx + 1} from {ip} "
            f"(isolation score: {round(isolation_score, 3)})"
        )
        self._add_alert(
            threat_type="Statistical Anomaly (ML)",
            ip=ip,
            description=(
                f"Isolation Forest flagged log #{idx + 1} as statistically unusual "
                f"(score: {round(isolation_score, 3)})"
            ),
            confidence=confidence,
            severity=severity,
            plain_english=(
                f"Our AI model detected unusual behavior from {ip} that doesn't match "
                "normal network patterns. Even though no specific rule was triggered, "
                "the statistical profile looks suspicious."
            ),
            technical_detail=(
                f"IsolationForest prediction: -1 (anomaly). "
                f"Decision function score: {round(isolation_score, 4)}. "
                f"Feature vector: hour={log.get('hour', '?')}, "
                f"failures={log.get('failure_rate', 0)}, "
                f"country={log.get('country', '?')}, "
                f"ports={log.get('port_count', 1)}. "
                f"Score delta: +{delta}"
            ),
        )
        self.recommendations.append(
            f"Investigate log entry from {ip} — statistically anomalous behavior. "
            "Correlate with other agent findings for full context."
        )
