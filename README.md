# 🛡️ CyberSentinel — AI-Assisted Security Operations Center

> Ingest multi-source security logs, correlate scattered alerts into attack-chain incidents mapped to MITRE ATT&CK, rank them by real business risk, explain them in plain language grounded in log evidence, and recommend response actions that run only after human approval.

![CyberSentinel](docs/architecture.png)

## ✨ Hero Demo

**5,000 raw alerts → 12 actionable incidents**

A simulated multi-stage attack (phishing → credential theft → suspicious login → lateral movement → data exfiltration) builds live on screen as an attack-chain graph, and the alert queue collapses from thousands of raw alerts into a handful of prioritized incidents.

## 🏗️ Architecture

```
┌─────────────────┐     ┌──────────────┐     ┌───────────────┐
│   Simulator     │────▶│   FastAPI     │────▶│   React +     │
│  (5,000 events) │     │   Backend     │     │   Vite + TS   │
└─────────────────┘     └──────┬───────┘     └───────────────┘
                               │
                    ┌──────────┼──────────┐
                    │          │          │
              ┌─────▼─────┐  ┌▼────────┐ ┌▼──────────┐
              │  Detection │  │Correlat-│ │  Explainer│
              │  Engine    │  │ion Eng. │ │  (Mock/   │
              │  (Rules +  │  │(Network │ │   LLM)    │
              │   ML)      │  │  X)     │ │           │
              └────────────┘  └─────────┘ └───────────┘
                                  │
                           ┌──────▼──────┐
                           │   SQLite    │
                           │   Database  │
                           └─────────────┘
```

**Key components:**
- **Simulator** — generates ~5,000 realistic security events with 3 attack scenarios and false-positive traps
- **Detection Engine** — 15 Sigma-style rules + IsolationForest anomaly detector
- **Correlation Engine** — NetworkX graph-based grouping by host/user/IP within time windows
- **Explainer** — Template-based mock (default) or real LLM (Anthropic/OpenAI via env key)
- **Threat Intel** — Local IOC database (12 indicators, no network required)
- **Frontend** — React + TypeScript + Tailwind + Cytoscape.js + Recharts

## 🚀 Quick Start

### Option 1: Docker Compose (recommended)

```bash
docker compose up --build
```

Then open **http://localhost:3000** and click "Launch Live Demo".

### Option 2: Run without Docker

**Backend:**
```bash
cd backend
pip install -r requirements.txt
cd ..
python seed.py                          # Generate data
python -m uvicorn backend.main:app --reload --port 8000
```

**Frontend:**
```bash
cd frontend
npm install
npm run dev                              # Starts on http://localhost:5173
```

Open **http://localhost:5173** and click "Launch Live Demo".

### One-command reset

```bash
# Via API:
curl -X POST http://localhost:8000/api/reset

# Or re-run:
python seed.py
```

## 📊 Data & Scenarios

All data is **SIMULATED** and clearly labeled. Never presented as live.

| Scenario | Events | Description |
|----------|--------|-------------|
| Phishing → Exfiltration | ~16 | Email → credential dump → lateral movement → payroll exfil |
| Brute Force → Takeover | ~58 | 50 failed logins → success → password change → privilege escalation |
| Ransomware | ~13 | Malicious email → execution → mass encryption → ransom note |
| False Positive: Admin Night Login | 5 | Legitimate maintenance at 2 AM |
| False Positive: Vuln Scanner | 12 | Authorized Nessus scan |
| False Positive: Backup Job | 8 | Scheduled backup with large transfers |
| False Positive: Travel VPN | 3 | Known travel to APAC |
| Benign Background | ~4,600 | Normal logins, DNS, browsing, file access |

## 🔑 Features

1. ✅ **Ingest & Normalize** — 4 sources into unified schema
2. ✅ **Detection** — 15 rules + IsolationForest anomaly detection
3. ✅ **Correlation** — Graph-based incident clustering with ATT&CK mapping
4. ✅ **Risk Scoring** — 5-factor breakdown (severity, confidence, asset criticality, chain depth, threat intel)
5. ✅ **Grounded Explanations** — Every sentence cites evidence [evt-XXXXX]
6. ✅ **Response Playbooks** — Approve/reject with full audit trail (SIMULATED)
7. ✅ **"Why Not Flagged?"** — Shows benign events and scoring rationale
8. ✅ **Threat Intel Enrichment** — Local IOC list (11 indicators)
9. ✅ **Natural-Language Hunt** — 8 query patterns with preview
10. ✅ **Phishing Analyzer** — SPF/DKIM, urgency, lookalike domain, suspicious link detection
11. ✅ **Incident Report Export** — One-click printable HTML
12. ✅ **Prompt-Injection Guard** — Detects and neutralizes injections in log content

## 🎨 Pages

- **Landing** — Hero, counter strip, how-it-works, features, honest-limits
- **SOC Dashboard** — KPI strip, incident queue, severity chart, top assets
- **Incident Detail** — Attack graph (Cytoscape.js), kill-chain timeline, AI explanation with clickable citations, evidence table, response panel, audit trail
- **Attack Replay** — WebSocket-based live event streaming with speed control
- **Threat Hunt** — Natural-language search with translated query preview
- **Phishing Analyzer** — Email header/body analysis with verdict
- **Assets** — Criticality, exposure, open incidents
- **Transparency** — Precision, recall, F1, FPR, confusion matrix, model comparison, prompt-injection demo, "Why not flagged?"
- **Settings** — LLM provider, thresholds, theme toggle

## ⚙️ Configuration

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `LLM_PROVIDER` | `mock` | `mock`, `anthropic`, or `openai` |
| `ANTHROPIC_API_KEY` | (empty) | Enables Anthropic Claude explainer |
| `OPENAI_API_KEY` | (empty) | Enables OpenAI GPT explainer |
| `DETECTION_THRESHOLD` | `0.5` | Minimum confidence for alerts |
| `ANOMALY_CONTAMINATION` | `0.03` | IsolationForest contamination factor |
| `CORRELATION_TIME_WINDOW` | `3600` | Seconds for correlation grouping |

## ⚠️ Honesty & Safety

- All data sources labeled as **SIMULATED** / **LIVE** / **PUBLIC-BENCHMARK**
- Shows confidence levels, not certainties
- AI assists analysts — does not replace them
- No real exploit code, malware, or targeting of real systems
- All response actions are simulated and clearly labeled

## 📁 Project Structure

```
├── backend/
│   ├── main.py           # FastAPI app + all routes
│   ├── models.py          # SQLAlchemy ORM models
│   ├── database.py        # DB setup
│   ├── config.py          # Environment configuration
│   ├── detection.py       # 15 rules + IsolationForest
│   ├── correlation.py     # NetworkX incident correlation
│   ├── explainer.py       # Mock/LLM explainer + injection guard
│   ├── mitre_attack.py    # 30 ATT&CK techniques
│   ├── threat_intel.py    # Local IOC database
│   └── requirements.txt
├── simulator/
│   └── generator.py       # Synthetic event generator
├── frontend/
│   ├── src/
│   │   ├── pages/         # 9 page components
│   │   ├── App.tsx        # Router + sidebar layout
│   │   ├── api.ts         # Backend API client
│   │   ├── types.ts       # TypeScript interfaces
│   │   └── index.css      # Tailwind + custom styles
│   ├── package.json
│   └── vite.config.ts
├── docs/
│   ├── DEMO_SCRIPT.md
│   └── LIMITATIONS.md
├── docker-compose.yml
├── Dockerfile.backend
├── Dockerfile.frontend
├── seed.py
└── README.md
```

## 📄 License

This project is for educational and research purposes only. Not intended for production use.
