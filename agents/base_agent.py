"""
SentinelAI — BaseAgent Abstract Class
All 6 agents must inherit from this class.
No standalone agent functions allowed.
"""

from abc import ABC, abstractmethod


class BaseAgent(ABC):
    """Abstract base class that all SentinelAI agents must implement."""

    def __init__(self, name: str):
        self.name = name
        self.alerts = []
        self.threats = []
        self.recommendations = []
        self.score_delta = 0

    @abstractmethod
    def analyze(self, logs: list, context: dict) -> dict:
        """
        Analyze a list of log entries and update shared context.

        Args:
            logs: List of log entry dictionaries.
            context: Shared mutable context dict passed between all agents.

        Returns:
            The result dict from self.result()
        """
        pass

    def result(self) -> dict:
        """Return the structured output of this agent's analysis."""
        return {
            "agent": self.name,
            "alerts": self.alerts,
            "threats": self.threats,
            "recommendations": self.recommendations,
            "score_delta": self.score_delta,
        }

    def _add_alert(self, threat_type: str, ip: str, description: str,
                   confidence: float, severity: str, plain_english: str,
                   technical_detail: str = ""):
        """
        Helper method to build a standardised alert dict.

        Args:
            threat_type: Name of the threat (e.g., "Brute Force").
            ip: Source IP address.
            description: Short description.
            confidence: Float 0.0–1.0; displayed as percentage in UI.
            severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
            plain_english: Human-friendly explanation for Beginner mode.
            technical_detail: Raw technical detail for Expert mode.
        """
        self.alerts.append({
            "threat_type": threat_type,
            "ip": ip,
            "description": description,
            "confidence": round(confidence, 2),
            "confidence_pct": f"{round(confidence * 100)}%",
            "severity": severity,
            "plain_english": plain_english,
            "technical_detail": technical_detail,
        })
