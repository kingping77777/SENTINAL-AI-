"""
SentinelAI — IP Reputation Mock Layer
Provides a free, offline IP reputation check using a hardcoded mock database.
No external API required.
"""

# Mock IP reputation database
# Categories: "malicious", "suspicious", "tor_exit", "vpn", "clean"
_IP_REPUTATION_DB = {
    # Known malicious
    "192.168.1.10": {"reputation": "malicious", "tags": ["brute_force", "botnet"], "risk": 0.95},
    "10.10.10.10": {"reputation": "malicious", "tags": ["exfiltration", "c2"], "risk": 1.0},
    "198.51.100.7": {"reputation": "malicious", "tags": ["scanner", "credential_theft"], "risk": 0.90},
    "203.0.113.42": {"reputation": "malicious", "tags": ["ransomware_dropper"], "risk": 0.98},
    "185.220.101.1": {"reputation": "tor_exit", "tags": ["anonymizer"], "risk": 0.7},
    "194.165.16.100": {"reputation": "suspicious", "tags": ["port_scanner"], "risk": 0.65},
    "45.33.32.156": {"reputation": "suspicious", "tags": ["shodan_host", "scanner"], "risk": 0.6},

    # VPN / anonymiser nodes
    "104.238.149.1": {"reputation": "vpn", "tags": ["vpn_endpoint"], "risk": 0.4},
    "198.11.195.1": {"reputation": "vpn", "tags": ["vpn_endpoint"], "risk": 0.4},

    # Clean IPs
    "172.16.0.200": {"reputation": "clean", "tags": [], "risk": 0.05},
    "10.0.0.1": {"reputation": "clean", "tags": ["internal"], "risk": 0.02},
    "10.0.0.55": {"reputation": "clean", "tags": ["internal"], "risk": 0.02},
    "192.168.1.99": {"reputation": "suspicious", "tags": ["port_scanner"], "risk": 0.55},
}

_DEFAULT_REPUTATION = {"reputation": "unknown", "tags": [], "risk": 0.3}


def check_ip_reputation(ip: str) -> dict:
    """
    Look up IP reputation from the mock database.

    Args:
        ip: IP address string.

    Returns:
        Dict with keys: reputation, tags, risk (0.0–1.0), is_malicious, is_suspicious
    """
    result = _IP_REPUTATION_DB.get(ip, _DEFAULT_REPUTATION).copy()
    result["ip"] = ip
    result["is_malicious"] = result["reputation"] == "malicious"
    result["is_suspicious"] = result["reputation"] in ("malicious", "suspicious", "tor_exit")
    return result


def enrich_logs_with_reputation(logs: list) -> list:
    """
    Add reputation data to each log entry in-place.

    Args:
        logs: List of log dicts.

    Returns:
        Same list with 'ip_reputation' key added to each log.
    """
    for log in logs:
        ip = log.get("ip", "")
        if ip:
            log["ip_reputation"] = check_ip_reputation(ip)
    return logs


def get_reputation_badge(reputation: str) -> str:
    """Return a colored badge string for UI display."""
    badges = {
        "malicious": "🔴 MALICIOUS",
        "suspicious": "🟠 SUSPICIOUS",
        "tor_exit": "🟣 TOR EXIT",
        "vpn": "🔵 VPN",
        "clean": "🟢 CLEAN",
        "unknown": "⚪ UNKNOWN",
    }
    return badges.get(reputation, "⚪ UNKNOWN")
