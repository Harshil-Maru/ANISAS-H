# ANISAS — Autonomous Network Intelligence & Security Assessment System

[![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)](https://github.com/anisas)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Scikit-Learn](https://img.shields.io/badge/scikit--learn-ML%20Engine-F7931E.svg)](https://scikit-learn.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**ANISAS (Autonomous Network Intelligence & Security Assessment System)** is an enterprise-grade cybersecurity intelligence platform designed to automate end-to-end network reconnaissance, surveillance/IoT device fingerprinting, wireless posture analysis, and AI/ML-driven threat risk scoring.

Given a **single public IP address or network target**, ANISAS autonomously executes a 7-stage scanning and machine learning pipeline without requiring human intervention, synthesizing raw network signals into actionable security insights, interactive topology graphs, and natural language executive summaries.

---

## 🛡️ Executive Summary

Modern enterprise attack surfaces are increasingly fragmented across legacy infrastructure, cloud subnets, IoT devices, and CCTV surveillance networks. Manual network auditing is slow, inconsistent, and often misses rogue devices or misconfigured perimeters. 

ANISAS solves this by providing a **single-pane-of-glass cybersecurity intelligence platform** that combines:
1. **BGP & ASN Geolocation Intelligence**: Resolving upstream ISPs, peering relationships, and prefix announcements.
2. **Multi-Protocol Reconnaissance**: Bounded active host discovery, TCP banner grabbing, and perimeter evasion detection.
3. **Surveillance & IoT Fingerprinting**: Deep probing for RTSP video streams (port 554), ONVIF standards, TLS SAN certificates, and hardware OUI vendor matching.
4. **Wireless Network Auditing**: Wi-Fi AP analysis, rogue AP identification, signal coverage evaluation, and WPA2/WPA3 posture checks.
5. **AI/ML Threat Analytics Engine**: Machine learning classification (Random Forest), unsupervised anomaly detection (Isolation Forest), graph topology inference (NetworkX), dynamic CVSS composite risk scoring, and LLM executive summaries.
6. **Unified Single-Pane GUI Dashboard**: High-performance interactive UI featuring real-time Vis.js topology graphs, live scan stage progress, and PDF/JSON executive report exporting.

---

## 🏗️ System Architecture Pipeline

```
                              [ Target Public IP / CIDR ]
                                           │
                                           ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│ Module 01: ASN & ISP Intelligence Engine                                             │
│ • Resolves ASN, BGP Prefixes (v4/v6), ISP NOC Contacts, RPKI Validation & Risk Tier   │
└──────────────────────────────────────────┬───────────────────────────────────────────┘
                                           │ ASN & Subnet Telemetry
                                           ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│ Module 02: Network Reconnaissance Engine                                             │
│ • Active Host Discovery, Bounded Subnet Probing, TCP Port Scanning & Banner Grabbing │
└──────────────────────────────────────────┬───────────────────────────────────────────┘
                                           │ Reachable Hosts & Port Banners
                                           ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│ Module 03: Security Perimeter Detection & Evasion Analysis                           │
│ • Passive TCP/IP Stack Fingerprinting (TTL Drop, TCP Window Size, DF Bit)            │
└──────────────────────────────────────────┬───────────────────────────────────────────┘
                                           │ Stack Signals
                     ┌─────────────────────┴─────────────────────┐
                     ▼                                           ▼
┌──────────────────────────────────────────┐   ┌───────────────────────────────────────┐
│ Module 04: Surveillance & IoT Engine     │   │ Module 05: Wireless Intelligence      │
│ • RTSP (554), ONVIF, TLS SAN, Vendor OUI │   │ • Wi-Fi APs, BSSID, Rogue APs, WPA2/3 │
└────────────────────┬─────────────────────┘   └───────────────────┬───────────────────┘
                     │                                             │
                     └─────────────────────┬───────────────────────┘
                                           │ Raw Multi-Device Telemetry
                                           ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│ Module 06: AI/ML Classification & Anomaly Engine (Intelligence Core)                │
│ • Task 6.1: Hybrid Random Forest Device Type Classifier                              │
│ • Task 6.2: TCP/IP Stack OS Fingerprinting Engine                                    │
│ • Task 6.3: Isolation Forest Unsupervised Anomaly Detector                          │
│ • Task 6.4: NetworkX Graph Topology Inference Engine                                 │
│ • Task 6.5: Dynamic Composite CVSS Risk Scoring Engine                              │
│ • Task 6.6: Natural Language Executive Summarizer (Groq Llama 3.3 / Fallback)        │
└──────────────────────────────────────────┬───────────────────────────────────────────┘
                                           │ Unified AI Intelligence JSON
                                           ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│ Module 07: Unified Single-Pane GUI Dashboard                                         │
│ • Interactive Vis.js Topology Graph, Live Scan Stepper, PDF & JSON Report Exporters  │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 🧩 Detailed Module Breakdown

### Module 01 — ASN & ISP Intelligence Engine
- **Files**: [`app/modules/asn/`](file:///d:/projects/ANISAS-H/ANISAS-H/backend/app/modules/asn), [`app/api/v1/asn.py`](file:///d:/projects/ANISAS-H/ANISAS-H/backend/app/api/v1/asn.py)
- **Capability**: Queries external BGP and WHOIS telemetry (IPInfo, PeeringDB, BGPView) to map public target IPs to Autonomous System Numbers (ASNs), IPv4/IPv6 prefix announcements, peering facilities, NOC contacts, and RPKI route validation.

### Module 02 — Network Reconnaissance Engine
- **Files**: [`app/modules/recon/`](file:///d:/projects/ANISAS-H/ANISAS-H/backend/app/modules/recon)
- **Capability**: High-concurrency async network discovery supporting adaptive scanning profiles (`quick`, `standard`, `comprehensive`). Identifies active subnets, open TCP ports, service banners, and responsiveness metrics.

### Module 03 — Security Perimeter Detection & Evasion Analysis
- **Files**: [`app/modules/recon/fingerprint.py`](file:///d:/projects/ANISAS-H/ANISAS-H/backend/app/modules/recon/fingerprint.py)
- **Capability**: Analyzes raw network packet header attributes—such as measured Time-To-Live (TTL), initial TTL hop-decay, TCP Window Size, and Don't Fragment (DF) bits—to detect firewalls, NAT devices, and perimeter filter rules.

### Module 04 — Surveillance & IoT Device Fingerprinting
- **Files**: [`app/modules/iot/`](file:///d:/projects/ANISAS-H/ANISAS-H/backend/app/modules/iot), [`app/api/v1/iot.py`](file:///d:/projects/ANISAS-H/ANISAS-H/backend/app/api/v1/iot.py)
- **Capability**: Purpose-built probes for IoT assets, CCTV cameras, NVR/DVR units, smart sensors, and IP printers. Probes RTSP streams (port 554), ONVIF XML discovery, HTTP Server headers, HTML page titles, TLS Subject/SAN keywords, IEEE MAC vendor OUI prefixes, and queries NVD for active CVE vulnerabilities (e.g., `CVE-2021-36260`).

### Module 05 — Wireless Network Intelligence & MAC Analysis
- **Files**: [`app/modules/wireless/`](file:///d:/projects/ANISAS-H/ANISAS-H/backend/app/modules/wireless), [`app/api/v1/wireless.py`](file:///d:/projects/ANISAS-H/ANISAS-H/backend/app/api/v1/wireless.py)
- **Capability**: Audits wireless infrastructure by processing Wi-Fi Access Points, BSSIDs, passive client probe requests, channel overlaps, security encryption standards (WEP, WPA2-Personal/Enterprise, WPA3), and identifying potential rogue access points.

### Module 06 — AI/ML Classification & Anomaly Engine
- **Files**: [`app/modules/ai/`](file:///d:/projects/ANISAS-H/ANISAS-H/backend/app/modules/ai), [`app/api/v1/ai.py`](file:///d:/projects/ANISAS-H/ANISAS-H/backend/app/api/v1/ai.py)
- **Capability**: The core intelligence hub of ANISAS featuring 6 specialized machine learning and analytical engines:
  1. **Device Type Classifier (`device_classifier.py`)**: Trained Random Forest model (`scikit-learn`) coupled with signature fallback rules predicting 6 device categories: *Surveillance (CCTV/NVR)*, *Linux/Unix Server*, *Windows Workstation/Server*, *Router/Switch*, *Printer*, and *IoT Sensor*.
  2. **OS Fingerprinting Engine (`os_fingerprinter.py`)**: Calculates hop-decay distance ($\text{Initial TTL} - \text{Measured TTL}$) to differentiate Linux ($\text{TTL} \approx 64$), Windows ($\text{TTL} \approx 128$), and Cisco ($\text{TTL} \approx 255$) operating systems.
  3. **Isolation Forest Anomaly Detector (`anomaly_detector.py`)**: Unsupervised anomaly detection algorithm (`scikit-learn`) that isolates rogue assets or abnormal port/protocol profiles relative to subnet baselines.
  4. **Graph Topology Inference Engine (`topology_infer.py`)**: Uses `NetworkX` graph algorithms to reconstruct network hierarchy, gateway nodes, subnet edges, and peer node clusters.
  5. **Dynamic Composite Risk Scoring Engine (`risk_engine.py`)**: Computes a continuous $0.0 \text{ to } 10.0$ CVSS-weighted risk score per asset using the formula:
     $$\text{Risk Score} = w_{\text{CVE}} \cdot S_{\text{CVE}} + w_{\text{Ports}} \cdot S_{\text{Ports}} + w_{\text{EOL}} \cdot S_{\text{EOL}} + w_{\text{Anomaly}} \cdot S_{\text{Anomaly}} + w_{\text{Exposure}} \cdot S_{\text{Exposure}}$$
  6. **Natural Language Executive Summarizer (`report_generator.py`)**: Synthesizes complex graph analysis into human-readable executive summaries via Groq (`llama-3.3-70b-versatile`), OpenAI, or deterministic fallback generators.

### Module 07 — Unified GUI Dashboard & Report Exporter
- **Files**: [`frontend/index.html`](file:///d:/projects/ANISAS-H/ANISAS-H/frontend/index.html), [`frontend/app.js`](file:///d:/projects/ANISAS-H/ANISAS-H/frontend/app.js), [`frontend/styles.css`](file:///d:/projects/ANISAS-H/ANISAS-H/frontend/styles.css)
- **Capability**: Responsive single-page application built with modern dark glassmorphism styling, live scan progress indicators, dynamic Vis.js interactive network topology graphs, threat metric cards, device detail modal dialogs, and one-click PDF / JSON report generation.

---

## 🛠️ Technology Stack

| Layer | Technology / Library | Description |
| :--- | :--- | :--- |
| **Backend Framework** | [FastAPI](https://fastapi.tiangolo.com/) (Python 3.10+) | High-performance async REST API framework |
| **Data Validation** | [Pydantic v2](https://docs.pydantic.dev/) | Strongly-typed schemas & validation models |
| **Machine Learning** | [scikit-learn](https://scikit-learn.org/) | Random Forest Classifier & Isolation Forest Anomaly Detection |
| **Graph Theory** | [NetworkX](https://networkx.org/) | Subnet hierarchy & topology graph modeling |
| **HTTP Client** | [HTTPX](https://www.python-httpx.org/) | Async HTTP client for external API integrations |
| **LLM Integration** | Groq (`llama-3.3-70b-versatile`) / OpenAI | Natural Language Executive Security Summary Generation |
| **Frontend UI** | HTML5, Vanilla JavaScript (ES6+), Vanilla CSS3 | Sleek dark-mode glassmorphism design system |
| **Graph Visualization**| [Vis.js Network](https://visjs.github.io/vis-network/docs/network/) | Interactive node-link topology rendering |
| **Report Export** | Browser Print Engine / PDF & JSON | Executive report generation |

---

## 📂 Repository Structure

```
ANISAS-H/
├── backend/                         # FastAPI Backend Application
│   ├── app/
│   │   ├── api/                     # REST API Endpoint Routers
│   │   │   └── v1/
│   │   │       ├── ai.py            # Module 06 AI/ML Endpoints
│   │   │       ├── asn.py           # Module 01 ASN & ISP Endpoints
│   │   │       ├── iot.py           # Module 04 IoT & CCTV Endpoints
│   │   │       ├── scan.py          # Module 02 Recon & Pipeline Endpoints
│   │   │       └── wireless.py      # Module 05 Wireless Endpoints
│   │   ├── core/                    # App Configuration, Logging & Caching
│   │   │   ├── config.py            # Central Settings & Environment Variables
│   │   │   ├── logger.py            # Structured Logging Engine
│   │   │   └── cache.py             # TTL In-Memory Caching Engine
│   │   ├── database/                # Database Schemas & Persistence Layers
│   │   └── modules/                 # Modular Business Logic Core
│   │       ├── ai/                  # Module 06 AI/ML Classifier Engines
│   │       │   ├── classifiers/     # RF Classifier, Isolation Forest, Risk Engine
│   │       │   ├── inference/       # Topology Graph Inference
│   │       │   └── llm/             # Executive Report Generator
│   │       ├── asn/                 # Module 01 ASN Intelligence Logic
│   │       ├── iot/                 # Module 04 IoT & CCTV Fingerprinting
│   │       ├── recon/               # Module 02 & 03 Reconnaissance & Stack Fingerprinting
│   │       ├── scan/                # Pipeline Orchestration Engine
│   │       └── wireless/            # Module 05 Wireless Auditing Logic
│   ├── main.py                      # FastAPI Application Entry Point
│   ├── requirements.txt             # Python Dependencies
│   ├── test_pipeline.py             # End-to-End Verification CLI Script
│   └── tests/                       # Automated Test Suite
├── docs/                            # Project Documentation & Architecture Guides
│   ├── API_REFERENCE.md             # Complete REST API Documentation
│   ├── MODULE_06_DOCUMENTATION.md   # AI/ML Core Deep Dive Specification
│   └── implementation_plan.md       # Implementation Plan & Roadmap
├── frontend/                        # Module 07 GUI Dashboard
│   ├── index.html                   # Single-Pane-of-Glass Dashboard Layout
│   ├── app.js                       # State Management & Vis.js Graph Rendering
│   └── styles.css                   # Custom CSS Tokens & Glassmorphism Design
├── module6_detailed_report.md       # Technical Report on AI/ML Engine
└── README.md                        # Project Readme
```

---

## ⚡ Quick Start & Installation

### Prerequisites
- **Python 3.10+** installed on your system.
- Git (optional, for repository management).

### 1. Clone & Set Up Workspace
```bash
git clone https://github.com/anisas/ANISAS-H.git
cd ANISAS-H/backend
```

### 2. Create & Activate Virtual Environment
```bash
# On Linux / macOS:
python3 -m venv venv
source venv/bin/activate

# On Windows (PowerShell):
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables
Create a `.env` file inside the `backend/` directory (or edit the default template):
```env
# Application Settings
DEBUG=true
REQUEST_TIMEOUT=15

# API Keys (Optional but recommended for full functionality)
GROQ_API_KEY=your_groq_api_key_here
IPINFO_TOKEN=your_ipinfo_token_here
PEERINGDB_TOKEN=your_peeringdb_token_here
NVD_API_KEY=your_nvd_api_key_here

# LLM Configuration
LLM_BASE_URL=https://api.groq.com/openai/v1/chat/completions
LLM_MODEL=llama-3.3-70b-versatile
```

---

## 🚀 Running the Application

### Option A: Launch the Full Server (Backend + Dashboard)
Run Uvicorn from the `backend/` directory:
```bash
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Once running, access the interfaces:
- 🌐 **Interactive GUI Dashboard**: [http://127.0.0.1:8000/dashboard/](http://127.0.0.1:8000/dashboard/)
- 📖 **Interactive Swagger API Docs**: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- 📑 **ReDoc Documentation**: [http://127.0.0.1:8000/redoc](http://127.0.0.1:8000/redoc)

### Option B: Execute End-to-End Pipeline Verification Script
You can test the autonomous scanning pipeline directly via CLI:
```bash
python test_pipeline.py 103.21.59.169
```

---

## 🌐 API Reference Overview

The API endpoints are mounted under `/api/v1`. Detailed request/response payloads are available in [`docs/API_REFERENCE.md`](file:///d:/projects/ANISAS-H/ANISAS-H/docs/API_REFERENCE.md).

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `GET /` | `GET` | System health check & version info |
| `POST /api/v1/asn/lookup` | `POST` | Perform ASN, BGP prefix, ISP, and RPKI intelligence lookup |
| `POST /api/v1/scan/run` | `POST` | Trigger full end-to-end autonomous scan pipeline |
| `POST /api/v1/ai/analyze` | `POST` | Run Module 06 multi-device AI classification, anomaly, risk & LLM analysis |
| `POST /api/v1/ai/classify-device` | `POST` | Single-device quick AI classification helper |
| `POST /api/v1/iot/scan` | `POST` | Scan target for RTSP, ONVIF, and IoT/CCTV signatures |
| `POST /api/v1/wireless/scan` | `POST` | Audit wireless access points, clients, and security postures |

---

## 🖥️ Unified GUI Dashboard Features

The dashboard provides a **Single-Pane-of-Glass** experience:
- **Autonomous Target Scanner**: Input target IP/CIDR, select scan profile (`quick`, `standard`, `comprehensive`), and toggle LLM summary generation.
- **Live Execution Tracker**: Visual progress bar tracking stages 01 through 06 with real-time timer.
- **Threat Metric Cards**: High-level counters for total hosts, surveillance devices, anomaly counts, and risk distribution.
- **Interactive Vis.js Network Topology**: Dynamic network map displaying host nodes, color-coded risk indicators, subnet groupings, and gateway designations.
- **Executive AI Intelligence Section**: Renders natural language executive threat assessments and actionable remediation recommendations.
- **Export System**: One-click export to PDF report format or raw JSON intelligence output.

---

## 🧪 Verification & Testing

To run backend unit tests:
```bash
pytest backend/tests/
```

To run end-to-end pipeline tests with debug logging:
```bash
python backend/test_pipeline.py 8.8.8.8
```

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

<p align="center">
  <b>ANISAS</b> — Autonomous Network Intelligence & Security Assessment System
</p>
