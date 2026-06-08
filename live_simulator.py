"""
SentinelAI — Live Attack Simulator
Streams pre-scripted attack log entries at 1-second intervals.
Used for the Live Simulation Mode in the dashboard.
"""

import time
from datetime import datetime

# Pre-scripted attack sequence matching the V2 blueprint timeline
SIMULATION_SEQUENCE = [
    {
        "second": 0,
        "ip": "172.16.0.200", "country": "US",
        "event": "https_login", "action": "login", "protocol": "HTTPS",
        "status": "success", "username": "alice", "password": "AliceSecure@2024!",
        "port": 443, "path": "/dashboard", "bytes_sent": 1024,
        "hour": 9, "login_count": 1, "failure_rate": 0.0, "port_count": 1,
        "narrative": "✅ Normal HTTPS login from 172.16.0.200 (US) — No threat detected",
        "alert": None, "severity": "CLEAN",
    },
    {
        "second": 1,
        "ip": "192.168.1.10", "country": "US",
        "event": "ssh_login", "action": "login", "protocol": "SSH",
        "status": "failed", "username": "admin", "password": "admin",
        "port": 22, "path": "", "bytes_sent": 0,
        "hour": 2, "login_count": 1, "failure_rate": 1.0, "port_count": 1,
        "narrative": "⚠️ Failed SSH login #1 from 192.168.1.10 — Accumulating...",
        "alert": None, "severity": "LOW",
    },
    {
        "second": 2,
        "ip": "192.168.1.10", "country": "US",
        "event": "ssh_login", "action": "login", "protocol": "SSH",
        "status": "failed", "username": "admin", "password": "123456",
        "port": 22, "path": "", "bytes_sent": 0,
        "hour": 2, "login_count": 2, "failure_rate": 1.0, "port_count": 1,
        "narrative": "⚠️ Failed SSH login #2 from 192.168.1.10 — Accumulating...",
        "alert": None, "severity": "LOW",
    },
    {
        "second": 3,
        "ip": "192.168.1.10", "country": "US",
        "event": "ssh_login", "action": "login", "protocol": "SSH",
        "status": "failed", "username": "root", "password": "password",
        "port": 22, "path": "", "bytes_sent": 0,
        "hour": 2, "login_count": 3, "failure_rate": 1.0, "port_count": 1,
        "narrative": "⚠️ Failed SSH login #3 from 192.168.1.10 — Accumulating...",
        "alert": None, "severity": "LOW",
    },
    {
        "second": 4,
        "ip": "192.168.1.10", "country": "US",
        "event": "ssh_login", "action": "login", "protocol": "SSH",
        "status": "failed", "username": "root", "password": "letmein",
        "port": 22, "path": "", "bytes_sent": 0,
        "hour": 2, "login_count": 4, "failure_rate": 1.0, "port_count": 1,
        "narrative": "⚠️ Failed SSH login #4 from 192.168.1.10 — Accumulating...",
        "alert": None, "severity": "MEDIUM",
    },
    {
        "second": 5,
        "ip": "192.168.1.10", "country": "US",
        "event": "ssh_login", "action": "login", "protocol": "SSH",
        "status": "failed", "username": "root", "password": "root",
        "port": 22, "path": "", "bytes_sent": 0,
        "hour": 2, "login_count": 5, "failure_rate": 1.0, "port_count": 1,
        "narrative": "🔴 BRUTE FORCE DETECTED — 5 failed SSH attempts from 192.168.1.10",
        "alert": "BRUTE FORCE DETECTED", "severity": "HIGH",
    },
    {
        "second": 6,
        "ip": "192.168.1.99", "country": "US",
        "event": "port_scan", "action": "scan", "protocol": "SCAN",
        "status": "probing", "username": "", "password": "",
        "port": 21, "path": "", "bytes_sent": 0,
        "hour": 3, "login_count": 0, "failure_rate": 0.0, "port_count": 10,
        "narrative": "🔴 PORT SCAN DETECTED — 192.168.1.99 scanning 10 ports",
        "alert": "PORT SCAN DETECTED", "severity": "HIGH",
    },
    {
        "second": 7,
        "ip": "198.51.100.7", "country": "US",
        "event": "file_access", "action": "access", "protocol": "HTTP",
        "status": "success", "username": "www-data", "password": "",
        "port": 80, "path": "/etc/passwd", "bytes_sent": 4096,
        "hour": 4, "login_count": 1, "failure_rate": 0.0, "port_count": 1,
        "narrative": "🔴 SENSITIVE FILE ACCESS — /etc/passwd accessed from 198.51.100.7",
        "alert": "SENSITIVE FILE ACCESS", "severity": "HIGH",
    },
    {
        "second": 8,
        "ip": "10.0.0.55", "country": "CN",
        "event": "ssh_login", "action": "login", "protocol": "SSH",
        "status": "success", "username": "root", "password": "toor",
        "port": 22, "path": "", "bytes_sent": 512,
        "hour": 1, "login_count": 1, "failure_rate": 0.0, "port_count": 1,
        "narrative": "🔴 HIGH-RISK COUNTRY — Root login from China (CN) at 10.0.0.55",
        "alert": "HIGH-RISK COUNTRY + ROOT LOGIN", "severity": "CRITICAL",
    },
    {
        "second": 9,
        "ip": "10.10.10.10", "country": "RU",
        "event": "data_upload", "action": "transfer", "protocol": "FTP",
        "status": "success", "username": "ftpuser", "password": "default",
        "port": 21, "path": "/backup", "bytes_sent": 52428800,
        "hour": 0, "login_count": 1, "failure_rate": 0.0, "port_count": 1,
        "narrative": "⛔ DATA EXFILTRATION — CRITICAL — 50MB transferred to Russia (10.10.10.10)",
        "alert": "DATA EXFILTRATION — CRITICAL", "severity": "CRITICAL",
    },
]


def get_simulation_logs() -> list:
    """Return just the log dicts for scanning (strips simulator metadata)."""
    return [
        {k: v for k, v in entry.items()
         if k not in ("second", "narrative", "alert", "severity")}
        for entry in SIMULATION_SEQUENCE
    ]


def stream_simulation(callback, delay: float = 1.0):
    """
    Stream simulation entries one by one with a delay.
    Calls callback(entry, index, total) for each entry.

    Args:
        callback: Function called with (entry_dict, index, total).
        delay: Seconds between entries (default 1.0).
    """
    total = len(SIMULATION_SEQUENCE)
    for i, entry in enumerate(SIMULATION_SEQUENCE):
        entry_with_time = {**entry, "stream_time": datetime.now().isoformat()}
        callback(entry_with_time, i, total)
        if i < total - 1:
            time.sleep(delay)
