# CyberSentinel 🛡️

```
 ██████╗██╗   ██╗██████╗ ███████╗██████╗
██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗
██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝
██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗
╚██████╗   ██║   ██████╔╝███████╗██║  ██║
 ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝

███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
```

> **AI-Powered Cybersecurity Threat Detection Dashboard**
> Real-time log analysis · ML anomaly detection · Live WebSocket alerts

![Python](https://img.shields.io/badge/Python-3.11-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.111-009688?style=flat-square&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18.3-61DAFB?style=flat-square&logo=react&logoColor=black)
![Vite](https://img.shields.io/badge/Vite-5.3-646CFF?style=flat-square&logo=vite&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.4-F7931E?style=flat-square&logo=scikit-learn&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-aiosqlite-003B57?style=flat-square&logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white)

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🤖 **ML Anomaly Detection** | Isolation Forest trained on 500+ synthetic log events |
| 🔴 **CRITICAL/HIGH/MEDIUM/LOW Scoring** | CVSS-style severity mapping with pattern heuristics |
| ⚡ **Live WebSocket Alerts** | Real-time toast notifications streamed from backend |
| 📊 **Recharts Visualization** | Area + Bar charts with hourly threat timeline |
| 🎯 **Top Attacker Leaderboard** | Top 5 IPs ranked by threat count with country flags |
| 📋 **Attack Timeline** | Chronological incident list with remediation tips |
| 🌍 **IP Geolocation** | Country + city lookup via ip-api.com |
| 🐳 **Docker Support** | One-command spin-up with hot reload |

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Browser (React + Vite)                   │
│  ┌──────────┐ ┌──────────┐ ┌───────────┐ ┌──────────────────┐   │
│  │StatsCards│ │ThreatFeed│ │SevChart   │ │TopAttackers      │   │
│  └──────────┘ └──────────┘ └───────────┘ └──────────────────┘   │
│  ┌────────────────────────────────────────────────────────────┐ │
│  │              useWebSocket → AlertToast                     │ │
│  └────────────────────────────────────────────────────────────┘ │
└────────────────────────┬────────────────────────────────────────┘
                         │ HTTP REST + WebSocket
┌────────────────────────▼────────────────────────────────────────┐
│                    FastAPI Backend (port 8000)                  │
│                                                                 │
│  log_generator → log_parser → feature_extractor → ml_engine     │
│                                     ↓                           │
│                            threat_scorer → geo_lookup           │
│                                     ↓                           │
│                               database (SQLite)                 │
│                                     ↓                           │
│                         websocket_manager (broadcast)           │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick Start (without Docker)

### Backend

```bash
cd backend

# Create virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux/macOS

# Install dependencies
pip install -r requirements.txt

# Start the API server (auto-generates logs + trains ML on first run)
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

### Frontend

```bash
cd frontend

# Install dependencies
npm install

# Start dev server
npm run dev
```

Open **http://localhost:5173** in your browser.

---

## 🐳 Docker (one command)

```bash
docker-compose up --build
```

- Backend → http://localhost:8000
- Frontend → http://localhost:5173
- API Docs → http://localhost:8000/docs

---

## 📡 API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/events?limit=100` | Recent log events |
| `GET` | `/api/threats?severity=HIGH` | Filtered threat list |
| `GET` | `/api/stats` | Aggregate statistics |
| `GET` | `/api/top-attackers` | Top 5 IPs by threat count |
| `POST` | `/api/analyze` | Run ML on new log batch |
| `GET` | `/api/health` | Health check |
| `WS` | `/ws/alerts` | Live CRITICAL/HIGH alert stream |

### Stats Response Example

```json
{
  "total_events": 847,
  "threat_count": 89,
  "critical_count": 12,
  "high_count": 31,
  "medium_count": 28,
  "low_count": 18,
  "ips_monitored": 18,
  "top_ips": [...]
}
```

### POST /api/analyze

```json
{
  "log_lines": [
    "Jun 03 14:22:01 server sshd[1234]: Failed password for root from 45.33.32.156 port 52341 ssh2"
  ],
  "log_type": "auth"
}
```

---

## 🔧 Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `CONTAMINATION` | `0.1` | IsolationForest anomaly fraction |
| `BUCKET_SECONDS` | `300` | Feature extraction time window |
| `WS broadcast interval` | `3s` | Live alert broadcast frequency |
| `Poll interval (frontend)` | `5s` | Threat feed auto-refresh |

---

## 🧰 Tech Stack

| Layer | Technology |
|-------|-----------|
| **Backend framework** | FastAPI + Uvicorn |
| **ML** | scikit-learn IsolationForest |
| **Async DB** | SQLite + aiosqlite |
| **Geolocation** | ip-api.com |
| **Frontend** | React 18 + Vite |
| **Charts** | Recharts |
| **Real-time** | WebSockets (native) |
| **Containerization** | Docker Compose |

---

## 📸 Screenshots

> _Start the app and visit http://localhost:5173 to see the live dashboard._

---

## 📝 License

MIT — Free to use, modify, and distribute.
