<p align="center">
  <img src="https://img.shields.io/badge/Status-Active-brightgreen?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Built%20With-Python%20%2B%20Streamlit-FF4B4B?style=for-the-badge&logo=streamlit" />
  <img src="https://img.shields.io/badge/AI-Groq%20LLM-00D4FF?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Agents-6%20Parallel-blueviolet?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Vibe%20Coded-Yes%20🎵-ff69b4?style=for-the-badge" />
</p>

# 🛡️ SentinelAI — Command Center

> **AI-powered cybersecurity command center with multi-agent threat intelligence.**

SentinelAI is a dark-themed SOC (Security Operations Center) dashboard built with Streamlit that orchestrates **6 parallel security agents** to scan, detect, analyze, and respond to cyber threats in real time. It features Groq LLM-powered triage summaries, interactive Plotly visualizations, and a live attack simulation engine.

<!-- 🌐 **[Live Demo →](YOUR_DEPLOYED_URL_HERE)** -->

---

## ✨ Features

### 🔍 Multi-Agent Architecture
SentinelAI deploys **6 specialized security agents** that execute in parallel using `ThreadPoolExecutor`:

| Agent | Purpose |
|-------|---------|
| 🔎 **Vulnerability Scanner** | Identifies known vulnerabilities and CVEs |
| 🚨 **Threat Detection** | Real-time threat identification and classification |
| 📋 **Log Analyzer** | Parses and analyzes security logs for anomalies |
| 🛡️ **Intrusion Detection** | Monitors for unauthorized access patterns |
| 📊 **Anomaly Agent** | ML-based anomaly detection using scikit-learn |
| ⚡ **Response Agent** | Generates automated incident response recommendations |

### 📊 Dashboard Tabs
- **Alerts** — Real-time alert cards with severity badges, IP reputation, confidence scores, and priority rankings
- **Attack Story** — Narrative reconstruction of attack sequences
- **Analytics** — Interactive Plotly charts and threat distribution visualizations
- **Recommendations** — AI-generated remediation steps
- **Scan History** — Historical scan results (persists last 50 scans)

### 🧠 AI-Powered Intelligence
- **Groq LLM Integration** — Generates NLP-based triage summaries for each alert
- **Rule-Based Fallback** — Gracefully degrades to rule-based summaries when API is unavailable
- **IP Reputation Scoring** — Enriches alerts with reputation badges and context

### 🎬 Live Simulation Engine
- Built-in attack simulation sequences for demonstration and testing
- Real-time log generation with configurable threat scenarios

---

## 🏗️ Tech Stack

| Layer | Technology |
|-------|-----------|
| **Dashboard** | Streamlit |
| **AI/LLM** | Groq API |
| **ML Engine** | scikit-learn |
| **Data** | Pandas, NumPy |
| **Visualization** | Plotly |
| **Concurrency** | ThreadPoolExecutor |
| **Environment** | python-dotenv |

---

## 📁 Project Structure

```
SENTINAL-AI/
├── agents/
│   ├── vulnerability_scanner.py   # CVE and vulnerability detection
│   ├── threat_detection.py        # Real-time threat classification
│   ├── log_analyzer.py            # Security log parsing and analysis
│   ├── intrusion_detection.py     # Unauthorized access monitoring
│   ├── anomaly_agent.py           # ML-based anomaly detection
│   └── response_agent.py          # Automated response generation
├── utils/
│   ├── formatter.py               # Alert card HTML formatting
│   ├── groq_llm.py                # Groq LLM integration
│   ├── ip_reputation.py           # IP reputation lookups
│   └── scoring.py                 # Risk scoring and priority engine
├── data/
│   └── scan_history.json          # Persisted scan history (auto-created)
├── app.py                         # Main Streamlit dashboard (V2)
├── controller.py                  # Multi-agent orchestration controller
├── live_simulator.py              # Attack simulation engine
├── .env.example                   # Environment variable template
├── .gitignore
└── requirements.txt
```

---

## 🚀 Getting Started

### Prerequisites

- **Python 3.10+**
- A **Groq API Key** (optional — falls back to rule-based summaries)

### Installation

```bash
# Clone the repository
git clone https://github.com/kingping77777/SENTINAL-AI-.git
cd SENTINAL-AI-

# Create and activate virtual environment
python -m venv venv
source venv/bin/activate        # macOS/Linux
venv\Scripts\activate           # Windows

# Install dependencies
pip install -r requirements.txt

# Set up environment variables
cp .env.example .env
# Edit .env and add your Groq API key (optional)

# Launch the dashboard
streamlit run app.py
```

The dashboard will open at `http://localhost:8501`.

---

## 🔐 Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `GROQ_API_KEY` | Groq API key for LLM-powered triage summaries | ❌ Optional |

> ⚠️ **The app works without an API key** — it gracefully falls back to rule-based summaries. The Groq API integration enhances the triage output with natural language analysis.

> 🔒 **Never commit real API keys.** Use the `.env.example` template and keep your `.env` file private.

---

## 🎨 Design

SentinelAI features a custom **dark SOC-themed UI** with:

- Deep navy backgrounds (`#0A0E1A`) with gradient overlays
- Cyan accent system (`#00D4FF`) for alerts and interactive elements
- Severity-coded alert cards (🔴 Critical → 🟢 Low)
- Custom scrollbars, glassmorphic metric cards, and gradient CTA buttons
- JetBrains Mono + Inter typography

---

## 🎯 Transparency Note

**This project was vibe-coded with significant AI assistance.** Here's the honest breakdown:

- ✅ The multi-agent architecture is a genuinely interesting approach to security tooling
- ✅ The 6-agent parallel execution pipeline is well-structured
- ✅ The dark SOC UI is polished and visually compelling
- ✅ Groq LLM integration with graceful fallback is a solid design decision
- ⚠️ AI tools were used extensively during development — both for code generation and design
- ⚠️ The agents use simulated/synthetic data rather than production security feeds
- ⚠️ This is a demonstration/portfolio piece, not production SOC software

The project demonstrates strong system design thinking — the idea of orchestrating specialized agents in parallel, with shared context and a unified dashboard, is architecturally sound and reflects modern approaches to security automation.

---

## 🤝 Contributing

Contributions are welcome! Areas of interest:

- Integrating real threat intelligence feeds
- Adding more agent specializations
- Improving the ML anomaly detection models
- Building a proper authentication layer

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/improvement`)
3. Commit your changes (`git commit -m 'Add improvement'`)
4. Push to the branch (`git push origin feature/improvement`)
5. Open a Pull Request

---

## 📜 License

This project is open source. See the repository for license details.

---

<p align="center">
  <b>Built with 🛡️ and relentless curiosity by <a href="https://github.com/kingping77777">@kingping77777</a></b>
</p>
