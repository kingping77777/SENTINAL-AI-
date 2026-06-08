"""
SentinelAI — Groq LLM Integration
Generates natural language triage summaries using Groq (free tier).
Falls back gracefully to a rule-based summary if API key is missing.
"""

import os
from dotenv import load_dotenv

load_dotenv()

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "").strip()

# Fallback summary when Groq is unavailable
_FALLBACK_TEMPLATE = """
🛡️ **SentinelAI Automated Triage Report** (Offline Mode)

Your security scan has completed. Here is a plain-English summary:

**Threat Overview:**
{threat_overview}

**What This Means:**
Your system shows signs of {risk_interpretation}. {action_statement}

**Top Priority Actions:**
{top_actions}

---
*Groq LLM is not connected (no API key found). This is a rule-based fallback summary.
To enable AI-powered analysis, add your GROQ_API_KEY to the .env file.*
"""


def _build_fallback_summary(triage_text: str, risk_score: int,
                             n_threats: int) -> str:
    """Generate a rule-based fallback summary when Groq is unavailable."""
    if risk_score >= 80:
        risk_interpretation = "an active, critical-level attack across multiple vectors"
        action_statement = "Immediate isolation and incident response is required."
    elif risk_score >= 60:
        risk_interpretation = "serious, high-confidence threats that need urgent attention"
        action_statement = "Investigate the flagged IPs and contain the threats now."
    elif risk_score >= 40:
        risk_interpretation = "moderate suspicious activity worth investigating"
        action_statement = "Review the alerts and take action within the next few hours."
    elif risk_score >= 10:
        risk_interpretation = "minor anomalies that should be logged and monitored"
        action_statement = "Monitor closely. No immediate action required."
    else:
        risk_interpretation = "normal, healthy network behavior"
        action_statement = "No action required at this time."

    # Extract top 3 lines from triage text as the threat overview
    lines = [l.strip() for l in triage_text.split("\n") if l.strip()
             and not l.startswith("===")]
    overview_lines = lines[:6] if lines else ["No specific threats detected."]
    threat_overview = "\n".join(f"• {l}" for l in overview_lines)

    actions = [
        "Block all flagged IPs at the firewall immediately.",
        "Enable multi-factor authentication on all accounts.",
        "Review and rotate credentials for all affected users.",
        "Run a full vulnerability scan on exposed services.",
        "Notify your security team and preserve all log files.",
    ]
    top_actions = "\n".join(f"{i+1}. {a}" for i, a in enumerate(actions[:3]))

    return _FALLBACK_TEMPLATE.format(
        threat_overview=threat_overview,
        risk_interpretation=risk_interpretation,
        action_statement=action_statement,
        top_actions=top_actions,
    )


def generate_triage_summary(triage_text: str, risk_score: int,
                             n_threats: int, persona: str = "beginner") -> str:
    """
    Generate a natural language triage summary.

    Args:
        triage_text: Structured triage text from the Response Agent.
        risk_score: Final integer risk score (0–100).
        n_threats: Total number of threats detected.
        persona: "beginner" or "expert" (affects prompt style).

    Returns:
        A natural language summary string (Groq or fallback).
    """
    if not GROQ_API_KEY or GROQ_API_KEY == "your_key_here":
        return _build_fallback_summary(triage_text, risk_score, n_threats)

    try:
        from groq import Groq    # Import only when key is available

        client = Groq(api_key=GROQ_API_KEY)

        if persona == "beginner":
            style_instruction = (
                "Use plain English suitable for a non-technical manager. "
                "Avoid jargon. Explain what happened, why it matters, and what to do. "
                "Be concise — maximum 200 words."
            )
        else:
            style_instruction = (
                "Use technical cybersecurity language for a SOC analyst. "
                "Include IOCs, attack vectors, CVEs if applicable, and MITRE ATT&CK tactics. "
                "Be precise and detailed. Maximum 300 words."
            )

        prompt = f"""You are SentinelAI, an expert cybersecurity analyst.
Analyze the following threat detection results and produce a triage summary.

{style_instruction}

SCAN RESULTS:
Risk Score: {risk_score}/100
Total Threats: {n_threats}

{triage_text}

Generate a clear, actionable triage summary:"""

        response = client.chat.completions.create(
            model="llama-3.1-8b-instant",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=400,
            temperature=0.3,
        )
        return response.choices[0].message.content

    except Exception as e:
        # Never crash — return fallback
        fallback = _build_fallback_summary(triage_text, risk_score, n_threats)
        return fallback + f"\n\n*(Groq error: {str(e)})*"
