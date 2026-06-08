"""
SentinelAI — Intrusion Detection Agent
Detects data exfiltration and unauthorized access.
Reads suspicious_ips from shared context to prioritize scoring.
"""

from agents.base_agent import BaseAgent

# Data volume thresholds (in bytes)
EXFIL_THRESHOLD_BYTES = 10_000_000  # 10 MB
LATERAL_KEYWORDS = ["/etc/", "/proc/", "/var/log/", "/home/", "shadow", "passwd"]


class IntrusionDetection(BaseAgent):
    """Detects exfiltration, lateral movement, and unauthorized root logins."""

    def __init__(self):
        super().__init__("Intrusion Detection")

    def analyze(self, logs: list, context: dict) -> dict:
        suspicious_ips = context.get("suspicious_ips", [])

        for log in logs:
            ip = log.get("ip", "unknown")
            bytes_sent = log.get("bytes_sent", 0) or 0
            username = log.get("username", "")
            path = log.get("path", "")
            action = log.get("action", log.get("event", ""))

            # Priority boost if IP already flagged by ThreatDetection
            context_boost = 15 if ip in suspicious_ips else 0

            # Check data exfiltration — very high confidence
            if int(bytes_sent) > EXFIL_THRESHOLD_BYTES:
                self._detect_exfiltration(ip, bytes_sent, context_boost)

            # Check lateral movement via sensitive path access
            if any(kw in path.lower() for kw in LATERAL_KEYWORDS):
                self._detect_lateral_movement(ip, path, context_boost)

            # Check unauthorized root login
            if username.lower() == "root" and action.lower() in (
                "login", "ssh_login", "auth", "access"
            ):
                self._detect_root_login(ip, username, context_boost)

        return self.result()

    def _detect_exfiltration(self, ip: str, bytes_sent: int, context_boost: int):
        # V2: +35 x confidence_score (HIGH = 1.0 always for exfiltration)
        confidence = 1.0
        delta = int(35 * confidence) + context_boost
        self.score_delta += delta
        mb = round(bytes_sent / 1_000_000, 2)
        self.threats.append(f"DATA EXFILTRATION from {ip}: {mb} MB outbound")
        self._add_alert(
            threat_type="Data Exfiltration",
            ip=ip,
            description=f"Massive outbound data transfer: {mb} MB from {ip}",
            confidence=confidence,
            severity="CRITICAL",
            plain_english=(
                f"A massive amount of data ({mb} MB) was sent out from your network to {ip}. "
                "This is almost certainly data theft — an attacker stealing your files."
            ),
            technical_detail=(
                f"Outbound bytes: {bytes_sent:,} ({mb} MB) from {ip}. "
                f"Confidence: 100%. Context boost: +{context_boost}. "
                f"Total score delta: +{delta}"
            ),
        )
        self.recommendations.append(
            f"IMMEDIATELY block {ip} and isolate affected systems. "
            "Conduct forensic analysis. Notify CISO and incident response team."
        )

    def _detect_lateral_movement(self, ip: str, path: str, context_boost: int):
        confidence = 0.85
        delta = int(35 * confidence) + context_boost
        self.score_delta += delta
        self.threats.append(f"Lateral movement: {ip} accessed {path}")
        self._add_alert(
            threat_type="Lateral Movement",
            ip=ip,
            description=f"Access to sensitive system path: {path}",
            confidence=confidence,
            severity="HIGH",
            plain_english=(
                f"An IP ({ip}) accessed a sensitive internal system folder ({path}). "
                "This behavior suggests an attacker moving through your network after gaining initial access."
            ),
            technical_detail=(
                f"Path traversal / lateral movement detected: {path} accessed from {ip}. "
                f"Confidence: {round(confidence*100)}%. Score delta: +{delta}"
            ),
        )
        self.recommendations.append(
            f"Investigate {ip} for lateral movement. Enforce principle of least privilege. "
            "Segment the network with VLANs."
        )

    def _detect_root_login(self, ip: str, username: str, context_boost: int):
        confidence = 0.90
        delta = int(25 * confidence) + context_boost
        self.score_delta += delta
        self.threats.append(f"Root login from {ip}")
        self._add_alert(
            threat_type="Unauthorized Root Login",
            ip=ip,
            description=f"Root/admin account login detected from external IP: {ip}",
            confidence=confidence,
            severity="CRITICAL",
            plain_english=(
                f"The most powerful account (root) on your system was accessed from {ip}. "
                "If this was not you, your system may be fully compromised."
            ),
            technical_detail=(
                f"root login from external {ip}. Username: '{username}'. "
                f"Confidence: {round(confidence*100)}%. Score delta: +{delta}"
            ),
        )
        self.recommendations.append(
            "Disable direct root login via SSH (PermitRootLogin no). "
            "Force key-based authentication only. Rotate all credentials immediately."
        )
