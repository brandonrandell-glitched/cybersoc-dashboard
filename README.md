# 🛡️ CyberSOC Dashboard

**Real-time cybersecurity threat intelligence dashboard** with CVE tracking, EPSS scoring, CISA KEV alerts, MITRE ATT&CK mapping, and Canada-specific exposure analysis.

> Built for security analysts, IT leaders, and anyone who wants to stay ahead of emerging cyber threats.

![Python](https://img.shields.io/badge/Python-3.9+-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Docker](https://img.shields.io/badge/Docker-Ready-blue?logo=docker&logoColor=white)

---

## ✨ Features

### 📊 Main Dashboard
- **Threat Level Gauge** — Composite 0-100 score based on critical CVEs, KEV entries, and EPSS scores
- **KPI Stats Row** — Animated counters for total CVEs, critical, KEV, stack matches, high EPSS, and Canada sectors
- **Interactive CVE Table** — Sort, filter, search, bookmark, and drill-down into any vulnerability
- **Severity Donut Chart** — Visual breakdown of Critical/High/Medium/Low distribution
- **EPSS Histogram** — Exploit probability spread across all tracked CVEs
- **CVE Timeline** — Publication trend over the lookback period
- **ATT&CK Tactic Heatmap** — Which MITRE ATT&CK tactics are most represented
- **Canada Sector Exposure** — Risk levels for 6 critical infrastructure sectors
- **Ransomware Tracker** — Recent victims with Canadian organizations highlighted
- **Threat Feed** — Aggregated security news from BleepingComputer, The Hacker News, and CCCS

### 📋 Threat Briefing
- Auto-generated plain-English threat intelligence report
- Severity breakdown with CVE summaries, EPSS scores, and remediation steps
- Canada-specific exposure analysis
- One-click export to PDF

### 🎓 Education Center
- Deep-dive explainer for any CVE
- Plain English explanations alongside technical descriptions
- Impact type analysis (RCE, Privilege Escalation, DoS, etc.)
- Defensive playbook (Immediate → Short-term → Long-term)
- MITRE ATT&CK technique mapping with links

### 📄 Content Generator
- **Executive Threat Brief** — For leadership
- **Canada Sector Impact Report** — Critical infrastructure focus
- **Ransomware Intelligence Summary** — Active groups and Canadian exposure
- **Defensive Playbook** — Actionable patch/fix guidance
- **Weekly Threat Digest** — Newsletter-style summary
- **CVE Deep Dive** — Technical analysis of a specific CVE

### ⚙️ Settings
- Customize your tech stack (auto-flags "MY STACK" CVEs)
- Select sectors of interest
- Configure API keys
- Import/export configuration
- Adjustable auto-refresh interval

---

## 🏗️ Architecture

```mermaid
graph TB
    subgraph "Data Sources"
        NVD["🔍 NIST NVD<br/>CVE Database"]
        KEV["🎯 CISA KEV<br/>Known Exploited"]
        EPSS["📊 FIRST EPSS<br/>Exploit Probability"]
        CCCS["🇨🇦 CCCS<br/>Canada Alerts"]
        RSS["📰 RSS Feeds<br/>Security News"]
        RANSOM["🔒 Ransomware.live<br/>Victim Data"]
    end

    subgraph "Backend (Python)"
        DC["data_collector.py<br/>Collection Pipeline"]
        SM["sector_mapper.py<br/>Canada Sector Mapping"]
        AM["attack_mapper.py<br/>MITRE ATT&CK Mapping"]
        SRV["server.py<br/>HTTP Server + API"]
        DATA["data/threat_data.json"]
    end

    subgraph "Frontend (Vanilla JS)"
        HTML["index.html"]
        CSS["style.css"]
        JS["dashboard.js"]
        CHART["Chart.js"]
    end

    NVD & KEV & EPSS & CCCS & RSS & RANSOM --> DC
    DC --> SM & AM
    SM & AM --> DC
    DC --> DATA
    DATA --> SRV
    SRV --> HTML & CSS & JS
    JS --> CHART
```

---

## 🚀 Quick Start

### Option 1: Direct Run
```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/cybersoc-dashboard.git
cd cybersoc-dashboard

# Install dependencies
pip3 install -r requirements.txt

# Collect threat data (takes ~30 seconds)
python3 data_collector.py

# Start the dashboard
python3 server.py

# Open http://localhost:8080
```

### Option 2: One-Command Start
```bash
./run.sh
# Automatically installs deps, collects data if stale, and starts the server
```

### Option 3: Docker
```bash
docker compose up --build
# Dashboard available at http://localhost:8080
```

---

## 📡 Data Sources

| Source | What It Provides | Update Frequency |
|--------|-----------------|------------------|
| [NIST NVD](https://nvd.nist.gov/) | CVE details, CVSS scores, affected products (CPE) | Real-time |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Confirmed actively exploited vulnerabilities | Daily |
| [FIRST EPSS](https://www.first.org/epss/) | Exploit probability scores (0-100%) | Daily |
| [CCCS](https://www.cyber.gc.ca/) | Canadian cybersecurity alerts and advisories | As published |
| [BleepingComputer](https://www.bleepingcomputer.com/) | Security news RSS | Continuous |
| [The Hacker News](https://thehackernews.com/) | Security news RSS | Continuous |
| [Ransomware.live](https://www.ransomware.live/) | Ransomware victim data | Near real-time |

---

## ⚙️ Configuration

### Tech Stack (config.json)
The dashboard flags CVEs that affect products in your tech stack. Edit via the Settings page or directly in `config.json`:

```json
{
  "tech_stack": ["apple", "chrome", "docker", "python", "aws", "..."],
  "sectors_of_interest": ["energy", "healthcare", "finance"],
  "ransomware_api_key": null
}
```

### Environment Variables
```bash
PORT=8080                    # Server port
LOOKBACK_DAYS=7              # Data collection lookback period
RANSOMWARE_API_KEY=          # Optional Ransomware.live API key
```

---

## 🔌 API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/threats` | GET | Full threat data (CVEs, news, ransomware) |
| `/api/health` | GET | Server health check |
| `/api/canada` | GET | Canada sector risk + CCCS alerts |
| `/api/cve/{CVE-ID}` | GET | Single CVE detail |
| `/api/config` | GET/POST | Dashboard configuration |
| `/api/glossary` | GET | Security term definitions |
| `/api/briefing` | GET | Generated threat briefing |
| `/api/education/{CVE-ID}` | GET | CVE education deep-dive |
| `/api/bookmark` | POST | Add/remove CVE bookmarks |
| `/api/refresh` | POST | Trigger background data refresh |

---

## ⌨️ Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `?` | Show keyboard shortcuts |
| `1`–`5` | Switch between views |
| `/` | Focus search bar |
| `R` | Refresh data |
| `E` | Export CSV |
| `Esc` | Close modal / deselect |

---

## 📁 Project Structure

```
cybersoc-dashboard/
├── index.html           # Main dashboard page
├── style.css            # Complete stylesheet
├── dashboard.js         # Frontend logic + charts
├── server.py            # Python HTTP server + API
├── data_collector.py    # 7-source data collection pipeline
├── sector_mapper.py     # Canada critical infrastructure mapping
├── attack_mapper.py     # MITRE ATT&CK technique mapping
├── config.json          # User configuration
├── data/
│   └── threat_data.json # Collected threat intelligence (gitignored)
├── favicon.svg          # Shield favicon
├── manifest.json        # PWA manifest
├── run.sh               # One-command startup script
├── Dockerfile           # Docker container definition
├── docker-compose.yml   # Docker Compose configuration
├── requirements.txt     # Python dependencies
├── .env.example         # Environment variable template
└── LICENSE              # MIT License
```

---

## 🤝 Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Commit your changes
4. Push and open a Pull Request

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">
  <strong>Built with 🛡️ by the CyberSOC team</strong><br>
  <sub>Powered by open threat intelligence data from NIST, CISA, FIRST, and CCCS</sub>
</div>
