"""
SentinelAI — Threat Detection Agent
Detects brute force, port scans, and high-risk country logins.
Enriches shared context with suspicious_ips for downstream agents.
"""

import math
from collections import defaultdict
from agents.base_agent import BaseAgent

# Countries considered high-risk for this demo
HIGH_RISK_COUNTRIES = {"CN", "KP", "RU", "IR", "SY"}


class ThreatDetection(BaseAgent):
    """Detects active threat patterns using rule-based + contextual logic."""

    def __init__(self):
        super().__init__("Threat Detection")

    def analyze(self, logs: list, context: dict) -> dict:
        failed_attempts = defaultdict(int)
        port_scan_tracker = defaultdict(set)
        suspicious_ips = []

        for log in logs:
            ip = log.get("ip", "unknown")
            status = log.get("status", "")
            protocol = log.get("protocol", "").upper()
            port = log.get("port")
            country = log.get("country", "")

            # Brute force: count failed auth attempts per IP
            if status in ("failed", "FAILED", "unauthorized", "401"):
                failed_attempts[ip] += 1

            # Port scan: track unique ports per IP in SSH/TCP connections
            if protocol in ("SSH", "TCP", "SCAN") and port:
                port_scan_tracker[ip].add(int(port))

            # High-risk country
            if country.upper() in HIGH_RISK_COUNTRIES:
                confidence = 0.7
                if failed_attempts.get(ip, 0) > 0:
                    confidence = 0.9
                self._detect_high_risk_country(ip, country, confidence, log)
                if ip not in suspicious_ips:
                    suspicious_ips.append(ip)

        # Evaluate brute force per IP
        for ip, count in failed_attempts.items():
            if count >= 3:
                self._detect_brute_force(ip, count)
                if ip not in suspicious_ips:
                    suspicious_ips.append(ip)

        # Evaluate port scans per IP
        for ip, ports in port_scan_tracker.items():
            if len(ports) >= 5:
                self._detect_port_scan(ip, ports)
                if ip not in suspicious_ips:
                    suspicious_ips.append(ip)

        # Enrich shared context
        context["suspicious_ips"] = suspicious_ips
        context["brute_force_ips"] = [
            ip for ip, count in failed_attempts.items() if count >= 3
        ]
        return self.result()

    def _detect_brute_force(self, ip: str, attempt_count: int):
        # V2: Logarithmic scaling — score scales with intensity
        base = 25
        delta = math.floor(base * math.log(max(attempt_count, 1)))
        self.score_delta += delta

        if attempt_count > 10:
            confidence = 0.95
            level = "HIGH"
        elif attempt_count >= 5:
            confidence = 0.80
            level = "MEDIUM"
        else:
            confidence = 0.60
            level = "MEDIUM"

        self.threats.append(f"Brute force from {ip}: {attempt_count} failed attempts")
        self._add_alert(
            threat_type="Brute Force Attack",
            ip=ip,
            description=f"{attempt_count} consecutive failed login attempts detected",
            confidence=confidence,
            severity=level,
            plain_english=(
                f"Someone is trying to guess the password for a system using the IP {ip}. "
                f"They have failed {attempt_count} times — this is an automated attack."
            ),
            technical_detail=(
                f"Brute force detected: {attempt_count} failed auth attempts from {ip}. "
                f"Score: +{delta} (log-scaled). Confidence: {round(confidence*100)}%"
            ),
        )
        self.recommendations.append(
            f"Block IP {ip} immediately. Enable account lockout after 5 failed attempts. "
            "Implement CAPTCHA and 2FA."
        )

    def _detect_port_scan(self, ip: str, ports: set):
        port_count = len(ports)
        base = 20
        delta = math.floor(base * math.log(max(port_count, 1)))
        self.score_delta += delta

        if port_count > 8:
            confidence = 0.92
            severity = "HIGH"
        else:
            confidence = 0.75
            severity = "MEDIUM"

        self.threats.append(f"Port scan from {ip}: {port_count} ports probed")
        self._add_alert(
            threat_type="Port Scan",
            ip=ip,
            description=f"Scanning detected across {port_count} ports: {sorted(ports)}",
            confidence=confidence,
            severity=severity,
            plain_english=(
                f"An external IP ({ip}) is systematically scanning your network's open doors "
                f"(ports). They checked {port_count} ports — this is reconnaissance behavior "
                "before an attack."
            ),
            technical_detail=(
                f"Port scan from {ip}: {port_count} unique ports probed — {sorted(ports)}. "
                f"Score delta: +{delta}. Confidence: {round(confidence*100)}%"
            ),
        )
        self.recommendations.append(
            f"Block {ip} at firewall. Enable port scan detection (e.g., fail2ban). "
            "Close unused ports."
        )

    def _detect_high_risk_country(self, ip: str, country: str, confidence: float, log: dict):
        delta = 10
        self.score_delta += delta
        username = log.get("username", "unknown")
        self.threats.append(f"High-risk country login: {country} from {ip}")
        self._add_alert(
            threat_type="High-Risk Country Login",
            ip=ip,
            description=f"Login attempt from high-risk country: {country}",
            confidence=confidence,
            severity="MEDIUM",
            plain_english=(
                f"A login attempt was made from {country}, a country flagged as high-risk. "
                f"User: '{username}'. This may indicate a compromised account."
            ),
            technical_detail=(
                f"Auth attempt from {ip} (country: {country}) for user '{username}'. "
                f"Country in HIGH_RISK_COUNTRIES list. Score: +{delta}. "
                f"Confidence: {round(confidence*100)}%"
            ),
        )
        self.recommendations.append(
            f"Verify if user has legitimate reason to log in from {country}. "
            "Enable geo-blocking or require MFA for high-risk countries."
        )
