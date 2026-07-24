# ANISAS Module 06 — AI/ML Classification & Anomaly Engine Documentation

## 1. Overview
Module 06 is the **Intelligence Core** of the **ANISAS (Autonomous Network Intelligence & Security Assessment System)** framework. It processes raw network scan telemetry emitted by Modules 01–05 and applies machine learning classifiers, graph topology inference, unsupervised anomaly detection, composite risk scoring, and LLM-powered natural language summarization.

---

## 2. Directory & File Structure
```
backend/app/
├── api/
│   └── v1/
│       └── ai.py                    # FastAPI router endpoints (/api/v1/ai/analyze & /api/v1/ai/classify-device)
└── modules/
    └── ai/
        ├── __init__.py              # Package initializer
        ├── models.py                # Pydantic request/response & internal data models
        ├── service.py               # Main pipeline orchestration service
        ├── classifiers/
        │   ├── __init__.py
        │   ├── device_classifier.py  # Random Forest + Rule engine for device type classification
        │   ├── os_fingerprinter.py   # Passive TCP/IP stack OS fingerprinting
        │   ├── anomaly_detector.py   # Isolation Forest unsupervised anomaly detector
        │   └── risk_engine.py        # 0.0-10.0 CVSS weighted risk scoring engine
        ├── inference/
        │   ├── __init__.py
        │   └── topology_infer.py     # NetworkX graph topology & gateway inference
        └── llm/
            ├── __init__.py
            └── report_generator.py   # Groq API / OpenAI LLM natural language executive summarizer
```

---

## 3. Core Sub-Components & Architecture

### 3.1 Device Type Classifier (`device_classifier.py`)
- **Algorithm**: Hybrid Rule Matching + `sklearn.ensemble.RandomForestClassifier`.
- **Feature Input**: Multi-hot binary vector over 24 signature ports (`554`, `80`, `8080`, `22`, `445`, `3389`, `161`, `9100`, etc.).
- **Detection Logic**:
  - **Surveillance CCTV/NVR**: Port `554` (RTSP) or RTSP/ONVIF banners or Hikvision/Dahua/Axis OUI → Assigned `Surveillance Device (CCTV/NVR/DVR)` (Confidence $>0.90$).
  - **Printers**: Ports `9100`, `515`, `631` or JetDirect banners → Assigned `Printer / Imaging Device`.
  - **Servers & Gateways**: Random Forest classification soft-max probability boosted by vendor OUI text (e.g. Cisco, MikroTik).

### 3.2 OS Fingerprinting Engine (`os_fingerprinter.py`)
- **Algorithm**: Passive TCP/IP Stack Behavioral Heuristic.
- **Header Analysis**:
  - **Measured TTL $\le 64$**: Initial TTL inferred as `64` $\rightarrow$ `Linux / Unix` (Confidence `0.85-0.95`).
  - **Measured TTL $\le 128$**: Initial TTL inferred as `128` $\rightarrow$ `Windows (Server/Desktop)` (Confidence `0.88-0.96`).
  - **Measured TTL $\le 255$**: Initial TTL inferred as `255` $\rightarrow$ `Cisco IOS / Network Embedded OS` (Confidence `0.90`).

### 3.3 Unsupervised Anomaly Detector (`anomaly_detector.py`)
- **Algorithm**: `sklearn.ensemble.IsolationForest`.
- **Logic**: Constructs feature vector $[\text{ports\_count}, \text{has\_telnet}, \text{has\_smb}, \text{has\_rtsp}, \text{ttl}, \text{is\_surv}, \text{cvss\_max}]$ and partitions feature space to flag outliers deviating from subnet baseline behavior.
- **Rule Overlays**: Automatically flags Telnet (port 23) exposure or unexpected RTSP video streams.

### 3.4 Composite Risk Scoring Engine (`risk_engine.py`)
- **Scale**: $0.0 \text{ to } 10.0$ Score.
- **Weighted Formula**:
  $$\text{Risk Score} = \min\left(10.0, \, S_{\text{CVE}} + S_{\text{Ports}} + S_{\text{Anomaly}} + S_{\text{EOL}}\right)$$
  - **CVSS Vulnerability Exposure ($S_{\text{CVE}}$)**: Up to 4.0 points.
  - **High Risk Open Ports ($S_{\text{Ports}}$)**: Telnet (+1.2), SMB 445 (+0.8), RDP 3389 (+0.6), RTSP 554 (+0.5).
  - **Anomaly Contribution ($S_{\text{Anomaly}}$)**: Up to 1.5 points.
  - **EOL Firmware & Target Penalty ($S_{\text{EOL}}$)**: Up to 1.5 points.
- **Tiers**: `LOW` ($0.0-3.9$), `MEDIUM` ($4.0-6.9$), `HIGH` ($7.0-8.9$), `CRITICAL` ($9.0-10.0$).

### 3.5 Graph Topology Inference Engine (`topology_infer.py`)
- **Algorithm**: Graph Modeling via `networkx.Graph`.
- **Output**: Generates node and edge JSON structures formatted for D3.js / vis.js frontend rendering, identifying subnet depth and gateway candidates (`.1` / `.254` / TTL 255).

### 3.6 Natural Language LLM Report Generator (`report_generator.py`)
- **Engine**: Groq API (`llama-3.3-70b-versatile`) OpenAI-compatible completions endpoint.
- **Fallback**: Built-in template generator if offline or no API key provided.

---

## 4. API Endpoints Reference

### 4.1 Full Network Telemetry AI Analysis
- **Route**: `POST /api/v1/ai/analyze`
- **Request Body**:
```json
{
  "target_ip": "192.168.1.100",
  "use_llm": true,
  "devices": [
    {
      "ip": "192.168.1.100",
      "vendor_oui": "Hikvision",
      "ttl": 64,
      "open_ports": [554, 80, 8080],
      "cve_max_cvss": 8.5
    }
  ]
}
```
- **Response**: `AIAnalysisResponse` containing device classifications, risk scores, topology graph nodes/edges, and LLM executive summary.

### 4.2 Single Device Classification Helper
- **Route**: `POST /api/v1/ai/classify-device`
- **Request Body**: `DeviceTelemetry` JSON object for a single host.
- **Response**: `SingleDeviceAIAnalysis` JSON object.

---

## 5. Setup & Execution

### 5.1 Environment Configuration (`backend/.env`)
```env
GROQ_API_KEY="gsk_your_groq_api_key_here"
```

### 5.2 Launch Server
```bash
cd backend
python -m uvicorn app.main:app --reload --port 8000
```
- **Interactive Swagger Docs**: `http://127.0.0.1:8000/docs`
