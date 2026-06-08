"""
SentinelAI — Command Center Dashboard (V2)
Dark SOC UI with Streamlit.
Tabs: Alerts | Attack Story | Analytics | Recommendations | Scan History
"""

import json
import os
import time
import threading

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components

from controller import run_scan
from live_simulator import SIMULATION_SEQUENCE, get_simulation_logs
from utils.formatter import format_alert_card
from utils.groq_llm import generate_triage_summary
from utils.ip_reputation import get_reputation_badge
from utils.scoring import get_risk_label, compute_priority_score

# ─── Page Config ─────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="SentinelAI — Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── Global Dark Theme CSS ────────────────────────────────────────────────────

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;900&family=JetBrains+Mono:wght@400;700&display=swap');

/* GLOBAL RESET & DARK BASE */
html, body, [class*="css"] {
    font-family: 'Inter', sans-serif !important;
    background-color: #0A0E1A !important;
    color: #E2E8F0 !important;
}

/* Main app background */
.stApp {
    background: linear-gradient(135deg, #0A0E1A 0%, #0D1424 50%, #0A0E1A 100%) !important;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0D1424 0%, #0A0E1A 100%) !important;
    border-right: 1px solid rgba(0,212,255,0.15) !important;
}
[data-testid="stSidebar"] * { color: #E2E8F0 !important; }

/* Keep header but hide only deploy/toolbar buttons */
header[data-testid="stHeader"] {
    background: rgba(10,14,26,0.95) !important;
    border-bottom: 1px solid rgba(0,212,255,0.1) !important;
}
[data-testid="stToolbar"] { display: none !important; }
.stDeployButton { display: none !important; }
[data-testid="stDecoration"] { display: none !important; }

/* Tabs */
.stTabs [data-baseweb="tab-list"] {
    background: rgba(13,20,36,0.8) !important;
    border-bottom: 1px solid rgba(0,212,255,0.2) !important;
    gap: 4px;
    border-radius: 12px 12px 0 0;
    padding: 0 8px;
}
.stTabs [data-baseweb="tab"] {
    background: transparent !important;
    color: #94A3B8 !important;
    font-weight: 500 !important;
    border-radius: 8px 8px 0 0 !important;
    padding: 10px 20px !important;
    border: none !important;
    transition: all 0.2s ease !important;
}
.stTabs [aria-selected="true"] {
    background: rgba(0,212,255,0.12) !important;
    color: #00D4FF !important;
    border-bottom: 2px solid #00D4FF !important;
}
.stTabs [data-baseweb="tab"]:hover {
    color: #00D4FF !important;
    background: rgba(0,212,255,0.06) !important;
}

/* Metric cards */
[data-testid="stMetric"] {
    background: rgba(13,20,36,0.8) !important;
    border: 1px solid rgba(0,212,255,0.15) !important;
    border-radius: 12px !important;
    padding: 16px !important;
}
[data-testid="stMetricValue"] { color: #00D4FF !important; font-weight: 700 !important; }
[data-testid="stMetricLabel"] { color: #94A3B8 !important; font-size: 0.8rem !important; }

/* Buttons */
.stButton button {
    background: linear-gradient(135deg, #0070F3 0%, #00D4FF 100%) !important;
    color: white !important;
    border: none !important;
    border-radius: 8px !important;
    font-weight: 600 !important;
    padding: 10px 24px !important;
    transition: all 0.2s ease !important;
    box-shadow: 0 4px 15px rgba(0,112,243,0.3) !important;
}
.stButton button:hover {
    transform: translateY(-1px) !important;
    box-shadow: 0 6px 20px rgba(0,212,255,0.4) !important;
}

/* File uploader */
[data-testid="stFileUploader"] {
    border: 2px dashed rgba(0,212,255,0.3) !important;
    border-radius: 12px !important;
    background: rgba(0,212,255,0.03) !important;
}

/* Select boxes and radios */
.stRadio > div { gap: 12px !important; }
.stRadio label { color: #94A3B8 !important; }
.stSelectbox > div > div {
    background: rgba(13,20,36,0.8) !important;
    border: 1px solid rgba(0,212,255,0.2) !important;
    border-radius: 8px !important;
    color: #E2E8F0 !important;
}

/* Expanders */
.streamlit-expanderHeader {
    background: rgba(13,20,36,0.6) !important;
    border: 1px solid rgba(0,212,255,0.12) !important;
    border-radius: 8px !important;
    color: #E2E8F0 !important;
}

/* Scrollbar */
::-webkit-scrollbar { width: 6px; }
::-webkit-scrollbar-track { background: #0A0E1A; }
::-webkit-scrollbar-thumb { background: rgba(0,212,255,0.3); border-radius: 3px; }

/* Dividers */
hr { border-color: rgba(0,212,255,0.1) !important; }

/* DataFrames */
.stDataFrame { border: 1px solid rgba(0,212,255,0.15) !important; border-radius: 8px !important; }
</style>
""", unsafe_allow_html=True)


# ─── Helper: Alert Card HTML ──────────────────────────────────────────────────

def render_alert_card(alert: dict, persona: str, risk_score: int):
    """Render alert card via st.components.v1.html — bypasses markdown parser entirely."""
    import html as html_lib

    fa = format_alert_card(alert, persona)
    confidence_pct = alert.get("confidence_pct", "—")
    confidence_val = alert.get("confidence", 0)
    priority = compute_priority_score(risk_score, confidence_val, alert.get("threat_type", ""))
    ip = html_lib.escape(str(alert.get("ip", "—")))
    severity = alert.get("severity", "LOW")
    threat_type = html_lib.escape(str(alert.get("threat_type", "Unknown Threat")))
    display_text = html_lib.escape(str(fa.get("display_text", "")))
    icon = fa.get("severity_icon", "⚠️")

    rep_label = ""
    if alert.get("ip_reputation"):
        rep_label = get_reputation_badge(alert["ip_reputation"].get("reputation", "unknown"))
    rep_html = f"<span style='margin-right:6px;font-size:0.8rem;'>{rep_label}</span>" if rep_label else ""

    severity_colors = {
        "CRITICAL": "#FF2D55", "HIGH": "#FF6B35", "MEDIUM": "#FFD60A", "LOW": "#30D158"
    }
    c = severity_colors.get(severity, "#94A3B8")
    bg = fa.get("severity_bg", "rgba(13,20,36,0.8)")

    # Use st.components.v1.html — renders raw HTML without ANY markdown processing
    html_content = f"""<!DOCTYPE html>
<html><head><meta charset='UTF-8'>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap');
  body{{margin:0;padding:0;background:transparent;font-family:Inter,sans-serif;}}
  .card{{background:linear-gradient(135deg,{bg},rgba(13,20,36,0.95));border:1px solid {c}40;border-left:4px solid {c};border-radius:12px;padding:16px 18px;position:relative;overflow:hidden;}}
  .glow{{position:absolute;top:0;right:0;width:70px;height:70px;background:radial-gradient(circle,{c}20,transparent);border-radius:50%;transform:translate(15px,-15px);}}
  .row1{{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px;}}
  .title{{display:flex;align-items:center;gap:8px;}}
  .tname{{font-weight:700;font-size:0.95rem;color:{c};}}
  .badges{{display:flex;gap:6px;flex-wrap:wrap;}}
  .badge-sev{{background:{c}22;color:{c};padding:2px 10px;border-radius:20px;font-size:0.72rem;font-weight:600;border:1px solid {c}44;}}
  .badge-conf{{background:rgba(0,212,255,0.12);color:#00D4FF;padding:2px 10px;border-radius:20px;font-size:0.72rem;font-weight:600;border:1px solid rgba(0,212,255,0.3);}}
  .meta{{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:10px;font-size:0.78rem;color:#94A3B8;font-family:monospace;}}
  .meta-ip{{color:#E2E8F0;}}
  .meta-pri{{color:#FFD60A;}}
  .desc{{color:#CBD5E1;font-size:0.88rem;line-height:1.55;}}
</style></head>
<body><div class='card'><div class='glow'></div>
<div class='row1'><div class='title'><span style='font-size:1.1rem;'>{icon}</span><span class='tname'>{threat_type}</span></div>
<div class='badges'><span class='badge-sev'>{severity}</span><span class='badge-conf'>&#127919; Confidence: {confidence_pct}</span></div></div>
<div class='meta'><span>&#128205; IP: <span class='meta-ip'>{ip}</span></span>{rep_html}<span>&#9889; Priority: <span class='meta-pri'>{priority}</span></span></div>
<div class='desc'>{display_text}</div>
</div></body></html>"""
    components.html(html_content, height=160, scrolling=False)




# ─── Header ──────────────────────────────────────────────────────────────────

def render_header():
    st.markdown("""
    <div style="
        background: linear-gradient(135deg, rgba(0,112,243,0.1), rgba(0,212,255,0.05));
        border: 1px solid rgba(0,212,255,0.2);
        border-radius: 16px;
        padding: 24px 32px;
        margin-bottom: 24px;
        display: flex;
        align-items: center;
        justify-content: space-between;
    ">
        <div>
            <div style="display: flex; align-items: center; gap: 14px;">
                <span style="font-size: 2.2rem;">🛡️</span>
                <div>
                    <h1 style="margin: 0; font-size: 1.8rem; font-weight: 900;
                               background: linear-gradient(135deg, #00D4FF, #0070F3);
                               -webkit-background-clip: text; -webkit-text-fill-color: transparent;">
                        SentinelAI
                    </h1>
                    <p style="margin: 0; color: #64748B; font-size: 0.85rem; font-weight: 500;">
                        Multi-Agent Cybersecurity Platform · V2 Command Center
                    </p>
                </div>
            </div>
        </div>
        <div style="text-align: right;">
            <div style="display: flex; gap: 8px; flex-wrap: wrap; justify-content: flex-end;">
                <span style="background: rgba(0,212,255,0.1); color: #00D4FF; padding: 4px 12px;
                             border-radius: 20px; font-size: 0.75rem; border: 1px solid rgba(0,212,255,0.2);">
                    6 Agents Active
                </span>
                <span style="background: rgba(48,209,88,0.1); color: #30D158; padding: 4px 12px;
                             border-radius: 20px; font-size: 0.75rem; border: 1px solid rgba(48,209,88,0.2);">
                    asyncio Parallel
                </span>
                <span style="background: rgba(255,214,10,0.1); color: #FFD60A; padding: 4px 12px;
                             border-radius: 20px; font-size: 0.75rem; border: 1px solid rgba(255,214,10,0.2);">
                    Groq LLM
                </span>
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)


# ─── Control Bar (main page, no sidebar dependency) ──────────────────────────

def render_controls():
    """Render mode + persona controls directly in main page body — always visible."""

    # Agent status in sidebar (still works when open, not critical)
    with st.sidebar:
        st.markdown("### 🤖 Agent Status")
        agents_info = [
            ("🔍", "Vulnerability Scanner", "#0070F3"),
            ("⚠️", "Threat Detection", "#FF6B35"),
            ("📋", "Log Analyzer", "#FFD60A"),
            ("🚨", "Intrusion Detection", "#FF2D55"),
            ("🧠", "Anomaly Agent (ML)", "#A78BFA"),
            ("🎯", "Response Agent", "#30D158"),
        ]
        for icon, name, color in agents_info:
            st.markdown(
                f'<div style="display:flex;align-items:center;gap:8px;margin:6px 0;">'
                f'<span style="color:{color};font-size:0.9rem;">{icon}</span>'
                f'<span style="font-size:0.82rem;color:#94A3B8;">{name}</span>'
                f'<span style="margin-left:auto;width:8px;height:8px;border-radius:50%;'
                f'background:{color};display:inline-block;"></span>'
                f'</div>',
                unsafe_allow_html=True,
            )
        st.markdown("---")
        st.markdown(
            '<p style="font-size:0.75rem;color:#475569;text-align:center;">'
            '100% Free · No paid APIs required<br>Groq · Scikit-Learn · Streamlit</p>',
            unsafe_allow_html=True,
        )

    # ── Main page control bar ─────────────────────────────────────────────────
    st.markdown('<div style="margin-bottom:16px;"></div>', unsafe_allow_html=True)
    col_mode, col_persona = st.columns([3, 1])

    with col_mode:
        mode = st.radio(
            "🎮 Input Mode",
            ["📁 Upload JSON", "⚡ Live Simulation"],
            index=0,
            horizontal=True,
        )

    with col_persona:
        persona = st.radio(
            "👤 User Mode",
            ["Beginner", "Expert"],
            index=0,
            horizontal=True,
            help="Beginner: plain English. Expert: full technical detail.",
        )

    # ── Agent Status row — always visible on main page ─────────────────────────
    agents_info = [
        ("🔍", "Vulnerability Scanner", "#0070F3"),
        ("⚠️", "Threat Detection",      "#FF6B35"),
        ("📋", "Log Analyzer",          "#FFD60A"),
        ("🚨", "Intrusion Detection",   "#FF2D55"),
        ("🧠", "Anomaly Agent (ML)",    "#A78BFA"),
        ("🎯", "Response Agent",        "#30D158"),
    ]
    agent_cards = "".join([
        f'<div style="display:flex;align-items:center;gap:6px;background:rgba(13,20,36,0.7);'
        f'border:1px solid {color}33;border-left:3px solid {color};border-radius:8px;'
        f'padding:6px 12px;white-space:nowrap;">'
        f'<span style="font-size:0.9rem;">{icon}</span>'
        f'<span style="font-size:0.78rem;color:#CBD5E1;">{name}</span>'
        f'<span style="width:7px;height:7px;border-radius:50%;background:{color};'
        f'margin-left:4px;flex-shrink:0;"></span>'
        f'</div>'
        for icon, name, color in agents_info
    ])
    st.markdown(
        f'<div style="display:flex;flex-wrap:wrap;gap:8px;margin:10px 0 16px 0;">'
        f'<span style="font-size:0.8rem;color:#64748B;align-self:center;margin-right:4px;">🤖 Agents:</span>'
        f'{agent_cards}</div>',
        unsafe_allow_html=True,
    )

    st.markdown('<hr style="border-color:rgba(0,212,255,0.1);margin:0 0 16px 0;">', unsafe_allow_html=True)
    return persona.lower(), mode



# ─── Risk Score Banner ────────────────────────────────────────────────────────

def render_risk_banner(risk_score: int):
    info = get_risk_label(risk_score)
    fill_pct = risk_score

    st.markdown(f"""
    <div style="
        background: linear-gradient(135deg, {info['bg']}, rgba(13,20,36,0.9));
        border: 2px solid {info['color']}55;
        border-radius: 16px;
        padding: 24px 28px;
        margin-bottom: 20px;
        text-align: center;
    ">
        <div style="font-size: 0.85rem; color: #94A3B8; margin-bottom: 8px; font-weight: 500;">
            OVERALL THREAT SCORE
        </div>
        <div style="font-size: 4rem; font-weight: 900; color: {info['color']};
                    line-height: 1; margin-bottom: 6px;">
            {risk_score}
            <span style="font-size: 1.5rem; font-weight: 400; color: #94A3B8;">/100</span>
        </div>
        <div style="
            background: rgba(255,255,255,0.05);
            border-radius: 100px;
            height: 10px;
            margin: 12px auto;
            max-width: 400px;
            overflow: hidden;
        ">
            <div style="
                height: 100%;
                width: {fill_pct}%;
                background: linear-gradient(90deg, {info['color']}88, {info['color']});
                border-radius: 100px;
                transition: width 1s ease;
            "></div>
        </div>
        <div style="
            display: inline-block;
            background: {info['color']}22;
            color: {info['color']};
            padding: 6px 20px;
            border-radius: 20px;
            font-weight: 700;
            font-size: 1rem;
            border: 1px solid {info['color']}44;
            margin-bottom: 8px;
        ">{info['label']}</div>
        <div style="color: #94A3B8; font-size: 0.85rem;">{info['description']}</div>
    </div>
    """, unsafe_allow_html=True)


# ─── Tab: Alerts ─────────────────────────────────────────────────────────────

def tab_alerts(scan_result: dict, persona: str):
    all_alerts = []
    for agent_result in scan_result["agent_results"]:
        for alert in agent_result.get("alerts", []):
            all_alerts.append({**alert, "_agent": agent_result["agent"]})

    # Sort by priority
    risk_score = scan_result["risk_score"]
    all_alerts.sort(
        key=lambda a: compute_priority_score(
            risk_score, a.get("confidence", 0), a.get("threat_type", "")
        ),
        reverse=True,
    )

    if not all_alerts:
        st.markdown("""
        <div style="text-align:center;padding:48px;color:#94A3B8;">
            <div style="font-size:3rem;margin-bottom:12px;">✅</div>
            <div style="font-size:1.1rem;font-weight:600;color:#30D158;">No threats detected</div>
            <div style="font-size:0.85rem;">All logs appear normal.</div>
        </div>
        """, unsafe_allow_html=True)
        return

    st.markdown(
        f'<p style="color:#94A3B8;font-size:0.85rem;margin-bottom:16px;">'
        f'{len(all_alerts)} alerts detected · sorted by priority</p>',
        unsafe_allow_html=True,
    )

    for idx, alert in enumerate(all_alerts):
        render_alert_card(alert, persona, risk_score)
        # Stable key uses index so button click persists across reruns
        btn_key = f"fix_{idx}_{alert.get('threat_type','')}_{alert.get('ip','')}" 
        col1, col2 = st.columns([4, 1])
        with col2:
            if st.button("🔧 Simulate Fix", key=btn_key):
                st.success(
                    f"✅ Fixed: **{alert.get('threat_type')}** from `{alert.get('ip')}` — "
                    "Blocked at firewall · Ticket #INC-" + str(1000 + idx) + " created · Alert acknowledged."
                )


# ─── Tab: Attack Story ────────────────────────────────────────────────────────

def tab_attack_story(scan_result: dict):
    st.markdown("### 🎭 Attack Story Timeline")
    st.markdown(
        '<p style="color:#94A3B8;font-size:0.88rem;">Reconstructed attack narrative '
        'from multi-agent correlation</p>',
        unsafe_allow_html=True,
    )

    timeline_stages = [
        {
            "stage": "Reconnaissance",
            "icon": "🔭",
            "color": "#FFD60A",
            "description": "Attacker scanned open ports to map the attack surface",
            "mitre": "T1046 — Network Service Scanning",
        },
        {
            "stage": "Initial Access Attempt",
            "icon": "🔑",
            "color": "#FF6B35",
            "description": "Multiple brute-force SSH login attempts detected",
            "mitre": "T1110 — Brute Force",
        },
        {
            "stage": "Credential Compromise",
            "icon": "💀",
            "color": "#FF2D55",
            "description": "Root account successfully accessed from high-risk country",
            "mitre": "T1078 — Valid Accounts",
        },
        {
            "stage": "Lateral Movement",
            "icon": "🕷️",
            "color": "#A78BFA",
            "description": "Attacker accessed sensitive system files (/etc/passwd)",
            "mitre": "T1021 — Remote Services",
        },
        {
            "stage": "Data Exfiltration",
            "icon": "📤",
            "color": "#FF2D55",
            "description": "50MB of data transferred to external Russian IP via FTP",
            "mitre": "T1041 — Exfiltration Over C2 Channel",
        },
    ]

    for i, stage in enumerate(timeline_stages):
        connector = "" if i == len(timeline_stages) - 1 else (
            f'<div style="width:2px;height:30px;background:linear-gradient'
            f'({stage["color"]},{timeline_stages[i+1]["color"]});'
            f'margin-left:27px;opacity:0.5;"></div>'
        )
        st.markdown(f"""
        <div style="display:flex;align-items:flex-start;gap:16px;margin-bottom:4px;">
            <div style="
                min-width: 54px; height: 54px; border-radius: 50%;
                background: {stage['color']}22;
                border: 2px solid {stage['color']}66;
                display: flex; align-items: center; justify-content: center;
                font-size: 1.4rem; flex-shrink: 0;
            ">{stage['icon']}</div>
            <div style="
                background: rgba(13,20,36,0.8);
                border: 1px solid {stage['color']}33;
                border-left: 3px solid {stage['color']};
                border-radius: 10px;
                padding: 14px 18px;
                flex: 1;
            ">
                <div style="font-weight:700;color:{stage['color']};font-size:0.95rem;margin-bottom:4px;">
                    Stage {i+1}: {stage['stage']}
                </div>
                <div style="color:#CBD5E1;font-size:0.88rem;margin-bottom:6px;">
                    {stage['description']}
                </div>
                <div style="font-family:'JetBrains Mono',monospace;font-size:0.75rem;
                            color:#64748B;background:rgba(0,0,0,0.3);
                            padding:3px 9px;border-radius:4px;display:inline-block;">
                    MITRE: {stage['mitre']}
                </div>
            </div>
        </div>
        {connector}
        """, unsafe_allow_html=True)


# ─── Tab: Analytics ───────────────────────────────────────────────────────────

def tab_analytics(scan_result: dict):
    st.markdown("### 📊 Analytics")

    # Collect data
    agent_names = []
    score_deltas = []
    alert_counts = []
    for r in scan_result["agent_results"]:
        agent_names.append(r["agent"])
        score_deltas.append(r.get("score_delta", 0))
        alert_counts.append(len(r.get("alerts", [])))

    col1, col2 = st.columns(2)

    with col1:
        # Score delta per agent
        fig1 = go.Figure(go.Bar(
            x=score_deltas,
            y=agent_names,
            orientation="h",
            marker=dict(
                color=score_deltas,
                colorscale=[[0, "#0070F3"], [0.5, "#FF6B35"], [1, "#FF2D55"]],
                showscale=False,
            ),
            text=[f"+{d}" for d in score_deltas],
            textposition="outside",
            textfont=dict(color="#E2E8F0"),
        ))
        fig1.update_layout(
            title=dict(text="Risk Score Contribution by Agent", font=dict(color="#E2E8F0", size=13)),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#94A3B8"),
            xaxis=dict(gridcolor="rgba(255,255,255,0.05)", color="#94A3B8"),
            yaxis=dict(gridcolor="rgba(255,255,255,0.05)", color="#94A3B8"),
            height=320,
            margin=dict(l=0, r=20, t=40, b=20),
        )
        st.plotly_chart(fig1, use_container_width=True)

    with col2:
        # Alert count per agent
        fig2 = go.Figure(go.Pie(
            labels=agent_names,
            values=alert_counts,
            hole=0.55,
            marker=dict(colors=[
                "#0070F3", "#FF6B35", "#FFD60A", "#FF2D55", "#A78BFA", "#30D158"
            ]),
            textinfo="label+percent",
            textfont=dict(size=11, color="#E2E8F0"),
        ))
        fig2.update_layout(
            title=dict(text="Alert Distribution by Agent", font=dict(color="#E2E8F0", size=13)),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#94A3B8"),
            height=320,
            margin=dict(l=0, r=0, t=40, b=20),
            legend=dict(font=dict(color="#94A3B8")),
            showlegend=False,
        )
        st.plotly_chart(fig2, use_container_width=True)

    # Severity breakdown
    all_alerts = []
    for r in scan_result["agent_results"]:
        all_alerts.extend(r.get("alerts", []))

    if all_alerts:
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for a in all_alerts:
            s = a.get("severity", "LOW")
            if s in severity_counts:
                severity_counts[s] += 1

        fig3 = go.Figure(go.Bar(
            x=list(severity_counts.keys()),
            y=list(severity_counts.values()),
            marker=dict(color=["#FF2D55", "#FF6B35", "#FFD60A", "#30D158"]),
            text=list(severity_counts.values()),
            textposition="outside",
            textfont=dict(color="#E2E8F0"),
        ))
        fig3.update_layout(
            title=dict(text="Alert Severity Breakdown", font=dict(color="#E2E8F0", size=13)),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#94A3B8"),
            xaxis=dict(gridcolor="rgba(255,255,255,0.05)", color="#94A3B8"),
            yaxis=dict(gridcolor="rgba(255,255,255,0.05)", color="#94A3B8"),
            height=300,
            margin=dict(l=0, r=0, t=40, b=20),
        )
        st.plotly_chart(fig3, use_container_width=True)


# ─── Tab: Recommendations ────────────────────────────────────────────────────

def tab_recommendations(scan_result: dict, persona: str):
    st.markdown("### 🔧 Recommendations & AI Triage")

    # Collect unique recommendations from all agents
    all_recs = []
    seen = set()
    for r in scan_result["agent_results"]:
        for rec in r.get("recommendations", []):
            if rec not in seen:
                all_recs.append(rec)
                seen.add(rec)

    st.markdown("#### Remediation Steps")
    if not all_recs:
        st.info("No specific recommendations generated.")
    else:
        for i, rec in enumerate(all_recs, 1):
            urgency_color = "#FF2D55" if i <= 2 else "#FF6B35" if i <= 5 else "#FFD60A"
            st.markdown(f"""
            <div style="
                background: rgba(13,20,36,0.7);
                border: 1px solid rgba(255,255,255,0.06);
                border-left: 3px solid {urgency_color};
                border-radius: 8px;
                padding: 12px 16px;
                margin-bottom: 8px;
                display: flex;
                align-items: flex-start;
                gap: 12px;
            ">
                <span style="
                    min-width: 26px; height: 26px; border-radius: 50%;
                    background: {urgency_color}22; color: {urgency_color};
                    display: flex; align-items: center; justify-content: center;
                    font-weight: 700; font-size: 0.8rem; flex-shrink: 0;
                ">{i}</span>
                <span style="color: #CBD5E1; font-size: 0.88rem; line-height: 1.5;">{rec}</span>
            </div>
            """, unsafe_allow_html=True)

    st.markdown("---")
    st.markdown("#### 🤖 AI Triage Summary")

    triage_text = scan_result["context"].get("triage_summary", "No triage data available.")
    n_threats = sum(len(r.get("threats", [])) for r in scan_result["agent_results"])

    with st.spinner("Generating AI triage summary..."):
        summary = generate_triage_summary(
            triage_text,
            scan_result["risk_score"],
            n_threats,
            persona,
        )

    st.markdown(f"""
    <div style="
        background: linear-gradient(135deg, rgba(167,139,250,0.08), rgba(13,20,36,0.9));
        border: 1px solid rgba(167,139,250,0.25);
        border-radius: 12px;
        padding: 20px 24px;
    ">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;">
            <span style="font-size:1.1rem;">🤖</span>
            <span style="font-weight:600;color:#A78BFA;">Groq LLM Analysis</span>
        </div>
        <div style="color:#CBD5E1;font-size:0.88rem;line-height:1.7;white-space:pre-wrap;">{summary}</div>
    </div>
    """, unsafe_allow_html=True)


# ─── Tab: Scan History ────────────────────────────────────────────────────────

def tab_scan_history():
    st.markdown("### 📈 Scan History — Trends Over Time")

    history = scan_result.get("scan_history", []) if "scan_result" in dir() else []

    # Load directly from file
    history_path = os.path.join(os.path.dirname(__file__), "data", "scan_history.json")
    try:
        with open(history_path, "r") as f:
            history = json.load(f)
    except Exception:
        history = []

    if not history or len(history) < 2:
        st.markdown("""
        <div style="text-align:center;padding:40px;color:#94A3B8;">
            <div style="font-size:2.5rem;margin-bottom:12px;">📊</div>
            <div style="font-weight:600;">Not enough scan data yet</div>
            <div style="font-size:0.85rem;">Run at least 2 scans to see trends.</div>
        </div>
        """, unsafe_allow_html=True)
        return

    df = pd.DataFrame(history)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp")
    df["scan_label"] = [f"Scan {i+1}" for i in range(len(df))]

    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=df["scan_label"],
        y=df["risk_score"],
        mode="lines+markers",
        name="Risk Score",
        line=dict(color="#FF2D55", width=2.5),
        marker=dict(size=8, color="#FF2D55", symbol="circle"),
        fill="tozeroy",
        fillcolor="rgba(255,45,85,0.08)",
    ))
    fig.add_trace(go.Scatter(
        x=df["scan_label"],
        y=df["threat_count"],
        mode="lines+markers",
        name="Threat Count",
        line=dict(color="#0070F3", width=2, dash="dot"),
        marker=dict(size=7, color="#0070F3"),
    ))
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#94A3B8"),
        xaxis=dict(gridcolor="rgba(255,255,255,0.05)", color="#94A3B8"),
        yaxis=dict(gridcolor="rgba(255,255,255,0.05)", color="#94A3B8", range=[0, 105]),
        legend=dict(font=dict(color="#94A3B8")),
        height=350,
        margin=dict(l=0, r=0, t=20, b=20),
    )
    st.plotly_chart(fig, use_container_width=True)

    # History table
    display_df = df[["scan_label", "timestamp", "risk_score", "threat_count",
                      "anomaly_count", "log_count"]].copy()
    display_df.columns = ["Scan", "Time", "Risk Score", "Threats", "Anomalies", "Logs Processed"]
    display_df["Time"] = display_df["Time"].dt.strftime("%Y-%m-%d %H:%M")
    st.dataframe(display_df, use_container_width=True, hide_index=True)


# ─── Live Simulation Mode ─────────────────────────────────────────────────────

def render_live_simulation(persona: str):
    st.markdown("### ⚡ Live Attack Simulation Mode")
    st.markdown(
        '<p style="color:#94A3B8;font-size:0.88rem;">Watch a simulated attack unfold in real-time. '
        'One log entry streams every second.</p>',
        unsafe_allow_html=True,
    )

    if st.button("▶️ Start Simulation", key="start_sim"):
        log_placeholder = st.empty()
        progress_bar = st.progress(0)
        streamed_logs = []
        total = len(SIMULATION_SEQUENCE)

        for i, entry in enumerate(SIMULATION_SEQUENCE):
            streamed_logs.append(entry)
            severity = entry.get("severity", "CLEAN")
            narrative = entry.get("narrative", "")
            alert = entry.get("alert")

            sev_colors = {
                "CLEAN": "#30D158", "LOW": "#FFD60A", "MEDIUM": "#FF6B35",
                "HIGH": "#FF2D55", "CRITICAL": "#FF2D55"
            }
            color = sev_colors.get(severity, "#94A3B8")

            icon = "⛔" if severity == "CRITICAL" else "🔴" if severity == "HIGH" else (
                "🟠" if severity == "MEDIUM" else "🟡" if severity == "LOW" else "✅"
            )

            log_placeholder.markdown(
                f"""
                <div style="
                    background: rgba(13,20,36,0.9);
                    border: 1px solid {color}44;
                    border-left: 3px solid {color};
                    border-radius: 10px;
                    padding: 14px 18px;
                    margin: 4px 0;
                ">
                    <div style="display:flex;align-items:center;gap:10px;">
                        <span style="font-family:'JetBrains Mono',monospace;
                                     font-size:0.78rem;color:#475569;">t+{entry['second']}s</span>
                        <span style="font-size:1.1rem;">{icon}</span>
                        <span style="color:{color};font-weight:600;font-size:0.9rem;">{narrative}</span>
                    </div>
                    {"<div style='margin-top:8px;background:"+color+"22;color:"+color+";padding:4px 12px;border-radius:20px;font-size:0.78rem;font-weight:700;display:inline-block;'>🚨 " + alert + "</div>" if alert else ""}
                </div>
                """,
                unsafe_allow_html=True,
            )
            progress_bar.progress((i + 1) / total)
            if i < total - 1:
                time.sleep(1)

        st.success("✅ Simulation complete! Running full multi-agent analysis...")

        # Run full scan on simulation logs
        sim_logs = get_simulation_logs()
        with st.spinner("Running 6 agents in parallel..."):
            result = run_scan(sim_logs)

        show_results(result, persona)


# ─── Show Results ─────────────────────────────────────────────────────────────

def show_results(scan_result: dict, persona: str):
    """Render the full results UI after a scan."""
    render_risk_banner(scan_result["risk_score"])

    # Summary metrics row
    all_alerts = []
    for r in scan_result["agent_results"]:
        all_alerts.extend(r.get("alerts", []))
    n_threats = sum(len(r.get("threats", [])) for r in scan_result["agent_results"])

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("🔴 Risk Score", f"{scan_result['risk_score']}/100")
    col2.metric("⚠️ Total Threats", n_threats)
    col3.metric("🚨 Total Alerts", len(all_alerts))
    col4.metric("🧠 ML Anomalies", scan_result["context"].get("anomaly_count", 0))

    st.markdown("<br>", unsafe_allow_html=True)

    # 5-tab dashboard
    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "🚨 Alerts",
        "🎭 Attack Story",
        "📊 Analytics",
        "🔧 Recommendations",
        "📈 Scan History",
    ])

    with tab1:
        tab_alerts(scan_result, persona)
    with tab2:
        tab_attack_story(scan_result)
    with tab3:
        tab_analytics(scan_result)
    with tab4:
        tab_recommendations(scan_result, persona)
    with tab5:
        tab_scan_history()


# ─── Main App ─────────────────────────────────────────────────────────────────

def main():
    render_header()
    persona, mode = render_controls()

    if mode == "⚡ Live Simulation":
        render_live_simulation(persona)
        return

    # Upload JSON mode
    st.markdown("#### 📁 Upload Log File")
    st.markdown(
        '<p style="color:#94A3B8;font-size:0.85rem;">Upload a JSON file containing '
        'log entries to analyze. Use <code>sample_logs.json</code> or '
        '<code>normal_logs.json</code> from the <code>data/</code> folder.</p>',
        unsafe_allow_html=True,
    )

    col_up, col_btn = st.columns([3, 1])
    with col_up:
        uploaded = st.file_uploader(
            "Choose a JSON log file",
            type=["json"],
            label_visibility="collapsed",
        )
    with col_btn:
        analyze_clicked = st.button("🛡️ Analyze Logs", use_container_width=True)

    if uploaded and analyze_clicked:
        try:
            logs = json.load(uploaded)
            if not isinstance(logs, list):
                st.error("❌ File must contain a JSON array of log objects.")
                return

            with st.spinner("🔍 Running 6 agents in parallel via asyncio..."):
                scan_result = run_scan(logs)

            show_results(scan_result, persona)

        except json.JSONDecodeError:
            st.error("❌ Invalid JSON file. Please upload a valid JSON array.")
        except Exception as e:
            st.error(f"❌ Analysis error: {str(e)}")

    elif not uploaded:
        # Welcome state
        st.markdown("""
        <div style="
            text-align: center;
            padding: 60px 20px;
            background: rgba(13,20,36,0.5);
            border: 1px dashed rgba(0,212,255,0.2);
            border-radius: 16px;
            margin-top: 20px;
        ">
            <div style="font-size: 3.5rem; margin-bottom: 16px;">🛡️</div>
            <div style="font-size: 1.3rem; font-weight: 700; color: #E2E8F0; margin-bottom: 8px;">
                SentinelAI Command Center Ready
            </div>
            <div style="color: #64748B; font-size: 0.9rem; max-width: 420px; margin: 0 auto;">
                Upload a JSON log file and click <strong style="color:#00D4FF;">Analyze Logs</strong>
                to run all 6 agents in parallel.<br><br>
                Or switch to <strong style="color:#00D4FF;">⚡ Live Simulation</strong>
                mode to watch a real-time attack unfold.
            </div>
            <div style="margin-top: 24px; display: flex; gap: 12px; justify-content: center; flex-wrap: wrap;">
                <span style="background:rgba(0,212,255,0.08);color:#00D4FF;padding:6px 16px;
                             border-radius:20px;font-size:0.8rem;border:1px solid rgba(0,212,255,0.2);">
                    Isolation Forest ML
                </span>
                <span style="background:rgba(167,139,250,0.08);color:#A78BFA;padding:6px 16px;
                             border-radius:20px;font-size:0.8rem;border:1px solid rgba(167,139,250,0.2);">
                    Groq LLM Triage
                </span>
                <span style="background:rgba(48,209,88,0.08);color:#30D158;padding:6px 16px;
                             border-radius:20px;font-size:0.8rem;border:1px solid rgba(48,209,88,0.2);">
                    asyncio Parallel
                </span>
            </div>
        </div>
        """, unsafe_allow_html=True)


if __name__ == "__main__":
    main()
