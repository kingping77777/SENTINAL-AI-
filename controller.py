"""
SentinelAI — Controller (V2)
Runs all 6 agents in PARALLEL using ThreadPoolExecutor (reliable on Windows Python 3.13+).
Maintains shared context dictionary enriched as each agent runs.
"""

import json
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from agents.vulnerability_scanner import VulnerabilityScanner
from agents.threat_detection import ThreatDetection
from agents.log_analyzer import LogAnalyzer
from agents.intrusion_detection import IntrusionDetection
from agents.anomaly_agent import AnomalyAgent
from agents.response_agent import ResponseAgent
from utils.scoring import compute_final_score
from utils.ip_reputation import enrich_logs_with_reputation

SCAN_HISTORY_PATH = os.path.join(os.path.dirname(__file__), "data", "scan_history.json")


def _load_scan_history() -> list:
    """Load scan history from JSON file. Auto-creates file if missing."""
    if not os.path.exists(SCAN_HISTORY_PATH):
        os.makedirs(os.path.dirname(SCAN_HISTORY_PATH), exist_ok=True)
        with open(SCAN_HISTORY_PATH, "w") as f:
            json.dump([], f)
        return []
    try:
        with open(SCAN_HISTORY_PATH, "r") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except (json.JSONDecodeError, IOError):
        return []


def _save_scan_history(entry: dict):
    """Append a scan result to scan_history.json. Keeps last 50 scans."""
    history = _load_scan_history()
    history.append(entry)
    if len(history) > 50:
        history = history[-50:]
    try:
        with open(SCAN_HISTORY_PATH, "w") as f:
            json.dump(history, f, indent=2, default=str)
    except IOError:
        pass


def _run_agent(agent, logs: list, context: dict) -> dict:
    """Run a single agent's analyze() synchronously (called from thread pool)."""
    return agent.analyze(logs, context)


def run_scan(logs: list) -> dict:
    """
    Public entry point for Streamlit.
    Runs all 6 agents in parallel via ThreadPoolExecutor, then saves results.

    Args:
        logs: List of log entry dicts.

    Returns:
        Full scan result dict with risk_score, agent_results, context, etc.
    """
    context = {}

    # Enrich every log with IP reputation before analysis
    logs = enrich_logs_with_reputation(logs)

    # The first 5 agents run in parallel — they all read logs + write to context
    primary_agents = [
        VulnerabilityScanner(),
        ThreatDetection(),
        LogAnalyzer(),
        IntrusionDetection(),
        AnomalyAgent(),
    ]

    results_map = {}

    # True parallel execution via ThreadPoolExecutor (Windows-safe)
    with ThreadPoolExecutor(max_workers=5) as executor:
        future_to_agent = {
            executor.submit(_run_agent, agent, logs, context): agent
            for agent in primary_agents
        }
        for future in as_completed(future_to_agent):
            agent = future_to_agent[future]
            try:
                results_map[agent.name] = future.result()
            except Exception as e:
                # Graceful degradation — never crash the whole scan
                results_map[agent.name] = {
                    "agent": agent.name,
                    "alerts": [],
                    "threats": [],
                    "recommendations": [f"Agent error: {str(e)}"],
                    "score_delta": 0,
                }

    # Preserve a consistent order for the UI
    ordered_results = [
        results_map.get(a.name, {}) for a in primary_agents
    ]

    # Store results in context so Response Agent can aggregate them
    context["agent_results"] = ordered_results

    # Response Agent always runs last (needs full context)
    response_agent = ResponseAgent()
    response_result = response_agent.analyze(logs, context)

    all_results = ordered_results + [response_result]

    # Compute final score — NEVER exceeds 100
    risk_score = compute_final_score(all_results)

    # Persist scan result to scan_history.json
    history_entry = {
        "timestamp": datetime.now().isoformat(),
        "risk_score": risk_score,
        "log_count": len(logs),
        "threat_count": sum(len(r.get("threats", [])) for r in all_results),
        "anomaly_count": context.get("anomaly_count", 0),
        "suspicious_ips": context.get("suspicious_ips", []),
    }
    _save_scan_history(history_entry)

    return {
        "risk_score": risk_score,
        "agent_results": all_results,
        "context": context,
        "log_count": len(logs),
        "timestamp": history_entry["timestamp"],
        "scan_history": _load_scan_history(),
    }

