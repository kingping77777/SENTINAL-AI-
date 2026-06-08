"""
SentinelAI — Response Agent
Aggregates all agent findings from shared context and produces
prioritised remediation recommendations.
Passes output to the triage engine for natural language analysis.
"""

from agents.base_agent import BaseAgent


class ResponseAgent(BaseAgent):
    """Consolidates threats and produces ranked response recommendations."""

    def __init__(self):
        super().__init__("Response Agent")

    def analyze(self, logs: list, context: dict) -> dict:
        all_results = context.get("agent_results", [])
        threat_summary = []

        # Collect all threats and recommendations from every other agent
        for agent_result in all_results:
            agent_name = agent_result.get("agent", "Unknown")
            for threat in agent_result.get("threats", []):
                threat_summary.append(f"[{agent_name}] {threat}")
            for rec in agent_result.get("recommendations", []):
                if rec not in self.recommendations:
                    self.recommendations.append(rec)

        # Build ranked summary for LLM and UI
        critical = [t for t in threat_summary if "EXFILTRATION" in t.upper()
                    or "ROOT" in t.upper() or "CRITICAL" in t.upper()]
        high = [t for t in threat_summary if "BRUTE FORCE" in t.upper()
                or "LATERAL" in t.upper() or "ANOMALY" in t.upper()]
        medium = [t for t in threat_summary if t not in critical and t not in high]

        self.threats = critical + high + medium

        # Build a structured triage summary (used by the triage engine or fallback)
        triage_text = self._build_triage_text(critical, high, medium, context)
        context["triage_summary"] = triage_text

        # Add meta-level recommendation
        total_threats = len(threat_summary)
        if total_threats >= 5:
            self._add_alert(
                threat_type="Multi-Vector Attack Detected",
                ip="Multiple",
                description=f"{total_threats} threats identified across all detection layers",
                confidence=0.95,
                severity="CRITICAL",
                plain_english=(
                    f"Your system is under a coordinated, multi-vector attack. "
                    f"{total_threats} threats were detected across different attack surfaces. "
                    "Immediate incident response is required."
                ),
                technical_detail=(
                    f"Aggregate threat count: {total_threats}. "
                    f"Critical: {len(critical)}, High: {len(high)}, Medium: {len(medium)}. "
                    "Correlation across 6 agents suggests coordinated attack campaign."
                ),
            )

        return self.result()

    def _build_triage_text(self, critical: list, high: list,
                           medium: list, context: dict) -> str:
        lines = ["=== SentinelAI Triage Summary ==="]
        lines.append(
            f"Total Threats: {len(critical) + len(high) + len(medium)} | "
            f"Critical: {len(critical)} | High: {len(high)} | Medium: {len(medium)}"
        )
        lines.append(f"Anomalies (ML): {context.get('anomaly_count', 0)}")
        lines.append(f"Suspicious IPs: {', '.join(context.get('suspicious_ips', []))}")
        lines.append("")

        if critical:
            lines.append("🔴 CRITICAL THREATS:")
            for t in critical:
                lines.append(f"  • {t}")
        if high:
            lines.append("🟠 HIGH THREATS:")
            for t in high:
                lines.append(f"  • {t}")
        if medium:
            lines.append("🟡 MEDIUM THREATS:")
            for t in medium:
                lines.append(f"  • {t}")

        lines.append("")
        lines.append("TOP RECOMMENDATIONS:")
        for i, rec in enumerate(self.recommendations[:5], 1):
            lines.append(f"  {i}. {rec}")

        return "\n".join(lines)
