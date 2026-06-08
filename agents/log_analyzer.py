"""
SentinelAI — Log Analyzer Agent
Groups repetitive log patterns into clusters and applies cluster density scoring.
"""

import math
from collections import defaultdict
from agents.base_agent import BaseAgent

# Minimum occurrences to form a cluster
CLUSTER_THRESHOLD = 3


class LogAnalyzer(BaseAgent):
    """Analyzes log patterns, clusters repetitive entries, and scores density."""

    def __init__(self):
        super().__init__("Log Analyzer")

    def analyze(self, logs: list, context: dict) -> dict:
        event_clusters = defaultdict(list)

        for log in logs:
            # Cluster key: event type + protocol + status
            event_type = log.get("event", log.get("action", "unknown"))
            protocol = log.get("protocol", "unknown")
            status = log.get("status", "unknown")
            key = f"{event_type}|{protocol}|{status}"
            event_clusters[key].append(log)

        for cluster_key, cluster_logs in event_clusters.items():
            if len(cluster_logs) >= CLUSTER_THRESHOLD:
                self._analyze_cluster(cluster_key, cluster_logs)

        context["log_clusters"] = len(self.alerts)
        return self.result()

    def _analyze_cluster(self, cluster_key: str, cluster_logs: list):
        count = len(cluster_logs)
        # V2: cluster density factor = log of count
        cluster_density_factor = math.log(max(count, 1))
        delta = math.floor(10 * cluster_density_factor)
        self.score_delta += delta

        # Collect unique IPs involved
        ips = list({log.get("ip", "unknown") for log in cluster_logs})
        sample_log = cluster_logs[0]
        event_type = sample_log.get("event", sample_log.get("action", "unknown"))
        protocol = sample_log.get("protocol", "unknown")
        status = sample_log.get("status", "unknown")

        if count > 20:
            confidence = 0.92
            severity = "HIGH"
        elif count > 10:
            confidence = 0.80
            severity = "MEDIUM"
        else:
            confidence = 0.65
            severity = "LOW"

        self.threats.append(
            f"Log cluster: {count}x '{event_type}' via {protocol} (status: {status})"
        )
        self._add_alert(
            threat_type="Repetitive Log Cluster",
            ip=ips[0] if len(ips) == 1 else f"{ips[0]} (+{len(ips)-1} others)",
            description=(
                f"{count} repetitive log entries: {event_type} via {protocol} — {status}"
            ),
            confidence=confidence,
            severity=severity,
            plain_english=(
                f"Your system logged the same event '{event_type}' {count} times in a row. "
                "This repetitive pattern often indicates automated attack tools or misconfigured software."
            ),
            technical_detail=(
                f"Cluster: '{cluster_key}' — {count} occurrences. "
                f"Involved IPs: {ips}. Density factor: {round(cluster_density_factor, 2)}. "
                f"Score delta: +{delta}. Confidence: {round(confidence*100)}%"
            ),
        )
        self.recommendations.append(
            f"Investigate the repeated '{event_type}' pattern. "
            "Check if this is automated scanning or a misconfigured service."
        )
