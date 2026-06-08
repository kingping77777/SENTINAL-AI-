"""
SentinelAI — Formatter Utility
Shared formatting helpers for the UI.
"""

from datetime import datetime


def format_alert_card(alert: dict, persona: str = "beginner") -> dict:
    """
    Prepare an alert dict for Streamlit display.

    Args:
        alert: Raw alert dict from an agent.
        persona: "beginner" or "expert" — controls which description is shown.

    Returns:
        UI-ready dict with display_text, badge_color, icon.
    """
    severity = alert.get("severity", "LOW")

    severity_config = {
        "CRITICAL": {"color": "#FF2D55", "icon": "🔴", "bg": "rgba(255,45,85,0.12)"},
        "HIGH":     {"color": "#FF6B35", "icon": "🟠", "bg": "rgba(255,107,53,0.12)"},
        "MEDIUM":   {"color": "#FFD60A", "icon": "🟡", "bg": "rgba(255,214,10,0.12)"},
        "LOW":      {"color": "#30D158", "icon": "🟢", "bg": "rgba(48,209,88,0.12)"},
    }
    config = severity_config.get(severity, severity_config["LOW"])

    display_text = (
        alert.get("plain_english", alert.get("description", ""))
        if persona == "beginner"
        else alert.get("technical_detail", alert.get("description", ""))
    )

    return {
        **alert,
        "severity_color": config["color"],
        "severity_icon": config["icon"],
        "severity_bg": config["bg"],
        "display_text": display_text,
    }


def format_timestamp(dt: datetime = None) -> str:
    """Return a formatted timestamp string."""
    if dt is None:
        dt = datetime.now()
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def truncate(text: str, max_len: int = 120) -> str:
    """Truncate text to max_len with ellipsis."""
    return text if len(text) <= max_len else text[:max_len - 3] + "..."
