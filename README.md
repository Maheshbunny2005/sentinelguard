# 🛡️ SentinelGuard – AI-Powered Intrusion Detection System

A real-time cybersecurity platform that monitors server logs, detects intrusion attempts using machine learning, and automatically blocks attackers.

---

## 📁 Project Structure

```
sentinelguard/
├── frontend/                  # React + Tailwind dashboard
│   └── src/
│       ├── App.jsx            # Root component
│       ├── components/
│       │   ├── Dashboard.jsx  # Main layout
│       │   ├── LogFeed.jsx    # Live log stream
│       │   ├── BlockedIPs.jsx # Firewall panel
│       │   ├── AlertBanner.jsx
│       │   ├── StatsCards.jsx
│       │   └── Charts.jsx     # Chart.js visuals
│       └── hooks/
│           └── useSocket.js   # WebSocket hook
│
├── backend/                   # Node.js + Express + Socket.io
│   ├── server.js              # Main server
│   ├── routes/
│   │   ├── logs.js
│   │   └── blockedIPs.js
│   └── utils/
│       ├── logGenerator.js    # Simulates server logs
│       └── anomalyDetector.js # JS-side ML scoring engine
│
└── ml-model/                  # Python ML pipeline
    ├── train.py               # Train Isolation Forest + Random Forest
    ├── api.py                 # Flask prediction API
    └── requirements.txt
```

---

## 🚀 Quick Start

### 1. Backend Setup

```bash
cd backend
npm install
npm run dev
# Server starts on http://localhost:4000
# WebSocket available on ws://localhost:4000
```

### 2. ML Model Setup (Optional)

```bash
cd ml-model
pip install -r requirements.txt

# Train the model (generates models/ directory)
python train.py

# Start ML prediction API
python api.py
# ML API runs on http://localhost:5001
```

### 3. Frontend Setup

```bash
cd frontend
npm install
npm run dev
# Dashboard at http://localhost:3000
```

---

## 🔌 API Endpoints

### Backend (port 4000)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/logs` | Fetch logs (supports ?ip, ?status, ?riskLevel filters) |
| GET | `/api/logs/stats` | Traffic statistics & breakdown |
| GET | `/api/blocked` | List all blocked IPs |
| POST | `/api/blocked` | Manually block an IP `{ ip, reason }` |
| DELETE | `/api/blocked/:ip` | Unblock an IP |
| GET | `/api/health` | Server health check |

### ML API (port 5001)

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/predict` | Single log risk prediction |
| POST | `/predict/batch` | Batch predictions (max 100) |
| GET | `/model/info` | Model metadata & thresholds |
| GET | `/health` | ML server health |

### WebSocket Events

| Event | Direction | Payload |
|-------|-----------|---------|
| `new_log` | Server → Client | Full log entry with risk score |
| `ip_blocked` | Server → Client | Blocked IP details |
| `ip_unblocked` | Server → Client | `{ ip }` |
| `alert` | Server → Client | Alert notification |
| `stats` | Server → Client | Running statistics |

---

## 🤖 ML Model Architecture

### Features Used
- `requests_per_minute` — Rate-based anomaly
- `failed_logins_1min` — Authentication failures
- `status_401_ratio` — Unauthorized response ratio
- `status_403_ratio` — Forbidden response ratio
- `status_429_ratio` — Rate-limit hit ratio
- `unique_endpoints` — Endpoint diversity
- `is_sensitive_endpoint` — Accessing /.env, /admin, etc.
- `has_sql_pattern` — SQL injection signature detection
- `has_scanner_ua` — Known scanner User-Agent
- `response_time_avg` — Timing anomalies
- `method_entropy` — HTTP method diversity

### Ensemble
- **60% Random Forest** (supervised, labeled attack data)
- **40% Isolation Forest** (unsupervised anomaly detection)

### Risk Levels
| Score | Level |
|-------|-------|
| < 0.20 | ✅ Safe |
| 0.20–0.40 | 🔵 Low |
| 0.40–0.65 | 🟡 Medium |
| 0.65–0.85 | 🟠 High |
| ≥ 0.85 | 🔴 Critical → Auto-Block |

---

## 🎯 Detected Attack Types

- **Brute Force** — Repeated failed logins from same IP
- **SQL Injection** — Pattern matching in request URLs
- **Port/Dir Scan** — High endpoint diversity with scanner UA
- **DDoS Flood** — Extreme request rate, 429 status storm
- **Path Traversal** — `../`, `/etc/passwd` in requests
- **XSS Attempts** — `<script>`, `onerror=` in URLs
- **Recon Probes** — Sensitive endpoint access (`.env`, `wp-admin`)

---

## 🔒 Auto-Block Logic

An IP is automatically blocked when:
- Risk score ≥ 0.85 (configurable threshold)
- Maintained in in-memory blocklist (MongoDB-backed in production)
- All subsequent requests from blocked IPs flagged

---

## 🗄️ Database Schema (MongoDB)

```javascript
// Log Entry
{
  timestamp: Date,
  ip: String,
  method: String,
  endpoint: String,
  status: Number,
  userAgent: String,
  responseTime: Number,
  bytes: Number,
  country: String,
  riskScore: Number,      // 0.0 - 1.0
  riskLevel: String,      // safe|low|medium|high|critical
  threatType: String,     // Brute Force | SQL Injection | ...
  factors: [String],      // Array of risk factors
  requestCount: Number    // Per-IP requests in window
}

// Blocked IP
{
  ip: String,
  reason: String,
  blockedAt: Date,
  requestCount: Number,
  riskScore: Number
}
```

---

## 🛠️ Tech Stack

| Layer | Technology |
|-------|-----------|
| Frontend | React 18, Tailwind CSS, Chart.js |
| Backend | Node.js 20, Express 4, Socket.io 4 |
| ML | Python 3.11, scikit-learn, Flask |
| Database | MongoDB (in-memory fallback included) |
| Streaming | WebSocket via Socket.io |

---

## ⚙️ Environment Variables

```env
# backend/.env
PORT=4000
MONGO_URI=mongodb://localhost:27017/sentinelguard
ML_API_URL=http://localhost:5001

# frontend/.env
VITE_BACKEND_URL=http://localhost:4000
VITE_WS_URL=ws://localhost:4000
```
