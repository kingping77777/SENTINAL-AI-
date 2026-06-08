"""
SentinelAI — Scoring Utility (V2)
Final risk score computation with decay + normalization.
Score is ALWAYS capped at 100.
"""

import math


def compute_final_score(agent_results: list) -> int:
    """
    Aggregate all agent score_deltas and apply V2 normalization.

    V2 Formula: min(100, weighted_sum × log1p(n_findings))

    Args:
        agent_results: List of result dicts from all agents.

    Returns:
        Integer risk score between 0 and 100.
    """
    weighted_sum = sum(r.get("score_delta", 0) for r in agent_results)
    n_findings = sum(len(r.get("threats", [])) for r in agent_results)

    if n_findings == 0 or weighted_sum == 0:
        return 0

    # Apply log1p scaling to prevent runaway scores
    raw_score = weighted_sum * math.log1p(n_findings)

    # Normalize to a 0–100 range
    # We use a soft normalizer: assume max realistic weighted_sum before log is ~500
    normalized = raw_score / 8.0  # empirically tuned divisor

    return min(100, max(0, int(normalized)))


def get_risk_label(score: int) -> dict:
    """Return risk label, color, and description for a given score."""
    if score >= 80:
        return {
            "label": "CRITICAL",
            "color": "#FF2D55",
            "bg": "rgba(255,45,85,0.15)",
            "description": "Immediate incident response required. System likely compromised.",
        }
    elif score >= 60:
        return {
            "label": "HIGH",
            "color": "#FF6B35",
            "bg": "rgba(255,107,53,0.15)",
            "description": "Active threat detected. Investigate and contain immediately.",
        }
    elif score >= 40:
        return {
            "label": "MEDIUM",
            "color": "#FFD60A",
            "bg": "rgba(255,214,10,0.15)",
            "description": "Suspicious activity detected. Monitor and investigate.",
        }
    elif score >= 10:
        return {
            "label": "LOW",
            "color": "#30D158",
            "bg": "rgba(48,209,88,0.15)",
            "description": "Minor anomalies detected. Review when convenient.",
        }
    else:
        return {
            "label": "CLEAN",
            "color": "#0A84FF",
            "bg": "rgba(10,132,255,0.15)",
            "description": "No significant threats detected. System appears healthy.",
        }


def compute_priority_score(risk_score: int, confidence: float,
                            threat_type: str) -> float:
    """
    Compute alert priority using the V2 auto-prioritization formula.

    priority = risk_score × confidence_score × impact_weight
    """
    impact_weights = {
        "Data Exfiltration": 2.0,
        "Unauthorized Root Login": 1.8,
        "Brute Force Attack": 1.5,
        "Port Scan": 1.2,
        "Weak Service Exposed": 1.0,
        "Weak Password": 1.0,
        "Sensitive File Access": 1.0,
        "High-Risk Country Login": 0.9,
        "Lateral Movement": 1.8,
        "Repetitive Log Cluster": 0.8,
        "Statistical Anomaly (ML)": 0.8,
        "Multi-Vector Attack Detected": 2.0,
    }
    weight = impact_weights.get(threat_type, 1.0)
    return round(risk_score * confidence * weight, 2)
