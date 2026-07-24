# ANISAS System Overview & Module 06 (AI/ML Engine) Deep Dive Plan

## 1. Executive Summary & Problem Understanding

**ANISAS (Autonomous Network Intelligence & Security Assessment System)** is designed to automate enterprise network reconnaissance and vulnerability evaluation. Given a **single public IP address**, ANISAS autonomously executes an end-to-end scan pipeline without any subsequent human intervention.

### System Architecture Pipeline
```
[ Public IP ]
     │
     ▼
┌─────────────────────────────────────────────────────────────┐
│ Module 01: ASN & ISP Intelligence Engine (Completed)       │
└──────────────────────────────┬──────────────────────────────┘
                               │ ASN, BGP Prefixes, ISP Profile
                               ▼
┌─────────────────────────────────────────────────────────────┐
│ Module 02: Network Reconnaissance Engine                     │
└──────────────────────────────┬──────────────────────────────┘
                               │ Subnets, Active Hosts, TTL, TCP Stack Banners
                               ▼
┌──────────────────────────────┴──────────────────────────────┐
│ Module 03: Security Perimeter Detection & Evasion Analysis  │
│ Module 04: Surveillance & IoT Device Fingerprinting         │
│ Module 05: Wireless Network Intelligence & MAC Analysis     │
└──────────────────────────────┬──────────────────────────────┘
                               │ Raw Scan Signals, Open Ports, RTSP, BSSID, Banners
                               ▼
┌─────────────────────────────────────────────────────────────┐
│ Module 06: AI/ML Classification & Anomaly Engine (OUR FOCUS)│
└──────────────────────────────┬──────────────────────────────┘
                               │ Device Types, OS Class, Anomaly Flags, Risk Scores, NL Summary
                               ▼
┌─────────────────────────────────────────────────────────────┐
│ Module 07: Unified GUI Dashboard (Interactive D3 Graph & PDF)│
└─────────────────────────────────────────────────────────────┘
```

---

## 2. Existing Workspace Architecture Pattern (Module 01 Benchmark)

Based on the existing codebase in `backend/app/`:
- **Router**: Registered in `backend/app/api/v1/asn.py` and included in `backend/app/main.py`.
- **Module Directory**: `backend/app/modules/asn/`
  - `models.py`: Strongly typed Pydantic models for inputs, outputs, data provenance, and response wrappers.
  - `service.py`: Main business logic orchestrator.
  - `clients/`: API & external service integrations.
  - `parsers/`: Data translation and feature extraction utilities.
- **Core Helpers**: `app.core.config`, `app.core.logger`, `app.core.cache`.

We will strictly follow this clean modular structure for **Module 06**.

---

## 3. Deep Dive into Module 06: AI/ML Classification & Anomaly Detection Engine

Module 06 serves as the **Intelligence Core** of ANISAS. It ingests structured scan telemetry from Modules 01–05 and processes it through 6 AI/ML models and analytics pipelines.

### Module 06 Architecture Overview

```
                          [ Aggregated Raw Scan Telemetry ]
                                         │
                                         ▼
                 ┌───────────────────────────────────────────────┐
                 │ Feature Extraction & Data Preprocessing Layer │
                 └───────────────────────┬───────────────────────┘
                                         │
       ┌───────────────────┬─────────────┼─────────────┬──────────────────┐
       ▼                   ▼             ▼             ▼                  ▼
┌───────────────┐  ┌──────────────┐ ┌─────────┐ ┌─────────────┐  ┌──────────────────┐
│  Task 6.1:    │  │  Task 6.2:   │ │Task 6.3:│ │  Task 6.4:  │  │   Task 6.5:      │
│  Device Type  │  │    OS Stack  │ │Topology │ │  Anomaly    │  │ Composite Risk   │
│ Classifier    │  │ Fingerprint  │ │Inference│ │  Detector   │  │ Scoring Engine   │
└───────┬───────┘  └──────┬───────┘ └────┬────┘ └──────┬──────┘  └────────┬─────────┘
        │                 │              │             │                  │
        └─────────────────┴──────────────┼─────────────┴──────────────────┘
                                         │
                                         ▼
                         ┌───────────────────────────────┐
                         │   Task 6.6: Natural Language  │
                         │   LLM Report Generator        │
                         └───────────────┬───────────────┘
                                         │
                                         ▼
                         [ Unified AI Intelligence Data ]
```

---

## 4. Module 06 Technical Breakdown & Component Design

### Component 6.1: Device Type Classifier
- **Goal**: Predict device role (e.g., Surveillance Camera/NVR, Linux Server, Windows Workstation, Router/Switch, Printer, IoT Sensor) from open ports, service banners, and protocol signals.
- **Features Used**: Multi-hot open port vector (554, 80, 8080, 445, 22, 161, etc.), TLS Certificate SAN/Subject keywords, HTTP `Server` headers, RTSP/ONVIF presence.
- **ML Approach**: Lightweight Random Forest / Decision Tree Classifier paired with a deterministic rules-engine fallback for high confidence on standard signatures.

### Component 6.2: OS Fingerprinting Engine
- **Goal**: Classify operating system family (Linux, Windows Server/Desktop, Cisco IOS, macOS/iOS, Embedded OS) using passive TCP/IP stack signals.
- **Features Used**:
  - `Initial TTL`: (Linux ~64, Windows ~128, Cisco/Network ~255)
  - `TCP Window Size`: (65535, 8192, 14600, etc.)
  - `DF Bit`: (Don't Fragment flag 0 or 1)
  - `TCP Options Order`: (MSS, NOP, WS, SOK, TS)
- **ML Approach**: Multi-class Logistic Regression / XGBoost trained on passive stack signatures.

### Component 6.3: Graph Topology Inference Engine
- **Goal**: Infer network hierarchy, gateway nodes, subnet boundaries, and routing hops when direct traceroute/VLAN data is incomplete.
- **Features Used**: IP adjacency matrix, TTL drop per hop, shared gateway MAC addresses, subnet mask overlaps.
- **Graph Approach**: NetworkX graph modeling using Louvain community detection and minimum spanning tree (MST) link prediction to structure nodes into hierarchical subnets.

### Component 6.4: Unsupervised Anomaly Detection Engine
- **Goal**: Identify rogue devices, unexpected active hosts in restricted subnets (e.g., an unauthorized camera on a corporate server VLAN), or anomalous protocol behaviors.
- **Features Used**: Subnet-relative device features (Port variance, unusual MAC vendor in VLAN, unexpected high TTL, atypical open services).
- **ML Approach**: `IsolationForest` or `DBSCAN` clustering to flag outliers with an `anomaly_score` (0.0 = Normal, 1.0 = Highly Anomalous) and reason string.

### Component 6.5: Dynamic Risk Scoring Engine
- **Goal**: Compute a quantitative composite Risk Score ($0.0 \text{ to } 10.0$) for every discovered asset.
- **Formulation**:
  $$\text{Risk Score} = w_1 \cdot S_{\text{CVE}} + w_2 \cdot S_{\text{Ports}} + w_3 \cdot S_{\text{EOL/Age}} + w_4 \cdot S_{\text{Anomaly}} + w_5 \cdot S_{\text{Exposure}}$$
  - $S_{\text{CVE}}$: Max/weighted CVSS v3 score of matched vulnerabilities.
  - $S_{\text{Ports}}$: Penalty for high-risk ports (e.g., Telnet 23, SMB 445, RDP 3389, unauthenticated RTSP 554).
  - $S_{\text{EOL/Age}}$: Outdated OS/firmware penalty.
  - $S_{\text{Anomaly}}$: Output score from Isolation Forest.
  - $S_{\text{Exposure}}$: Public vs private accessibility multiplier.

### Component 6.6: Natural Language (NL) Executive Summarizer
- **Goal**: Convert complex JSON intelligence graphs into clear, human-readable executive summaries, threat profiles, and recommended remediation actions.
- **LLM Integration**: Provider client supporting OpenAI (GPT-4o/mini) or Anthropic (Claude 3.5), with a reliable template-based fallback if offline/unconfigured.

---

## 5. Folder & File Structure for Module 06

We will follow the exact pattern used in Module 01 (`backend/app/modules/asn`):

```
backend/app/
├── api/
│   └── v1/
│       ├── asn.py
│       └── ai.py                    <-- [NEW] Module 06 Router
└── modules/
    └── ai/                          <-- [NEW] Module 06 AI Engine Package
        ├── __init__.py
        ├── models.py                <-- Pydantic schemas (DeviceClass, AnomalyReport, RiskScore, AnalysisResult)
        ├── service.py               <-- Main orchestration service (get_ai_analysis)
        ├── classifiers/
        │   ├── __init__.py
        │   ├── device_classifier.py <-- Device classification ML + rules engine
        │   ├── os_fingerprinter.py  <-- TCP/IP stack OS fingerprinting
        │   ├── anomaly_detector.py  <-- Isolation Forest / DBSCAN anomaly engine
        │   └── risk_engine.py       <-- CVSS & exposure risk score calculator
        ├── inference/
        │   ├── __init__.py
        │   └── topology_infer.py    <-- Graph-based subnet & topology inference
        └── llm/
            ├── __init__.py
            └── report_generator.py  <-- Natural Language summary generator (LLM + fallback)
```

---

## 6. Proposed Pydantic Data Contract (`backend/app/modules/ai/models.py`)

Key models to be created:
- `DeviceTelemetry`: Input model representing raw host data from Modules 2–5.
- `AIClassificationResult`: Output containing predicted device type, OS, confidence scores, risk score, anomaly metrics, and LLM summary.
- `AIAnalysisRequest` & `AIAnalysisResponse`: API wrappers matching standard response patterns in Module 1.

---

## 7. Verification Plan

### Automated Testing
- Unit tests for feature extraction and rule fallback in `device_classifier.py` and `os_fingerprinter.py`.
- Integration tests for `service.py` to ensure processing pipeline handles missing/partial input fields gracefully.
- FastAPI endpoint test for `POST /api/v1/ai/analyze`.

### Manual Verification
- Test with sample telemetry data (e.g., RTSP surveillance camera on port 554/8080, Linux SSH server, Windows SMB server).
- Verify risk score bounds ($0.0 \le \text{Score} \le 10.0$).
- Confirm LLM / fallback output generates valid executive reports.
