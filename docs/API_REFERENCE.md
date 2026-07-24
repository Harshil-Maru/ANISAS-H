# ANISAS API Reference Manual

Welcome to the **ANISAS (Autonomous Network Intelligence & Security Assessment System)** API Documentation.

Base URL: `http://127.0.0.1:8000/api/v1`
Interactive Swagger Docs: `http://127.0.0.1:8000/docs`

---

## Module 1 — ASN & ISP Intelligence Engine

### 1. Perform ASN & ISP Intelligence Lookup
Resolves a public IP address to its Autonomous System Number (ASN), BGP prefix announcements, ISP NOC/abuse contacts, peering relationships, RPKI validation status, multi-ASN relationships, and AI risk level.

- **HTTP Method**: `POST`
- **Path**: `/api/v1/asn/lookup`
- **Request Headers**: `Content-Type: application/json`

#### Request Body Schema (`ASNLookupRequest`):
```json
{
  "ip": "1.1.1.1"
}
```

#### Successful Response (`200 OK`):
```json
{
  "success": true,
  "message": "ASN intelligence lookup completed for 1.1.1.1",
  "data": {
    "ip": "1.1.1.1",
    "asn": "AS13335",
    "isp_name": "Cloudflare, Inc.",
    "country": "AU",
    "announced_prefixes": {
      "total_ipv4": 2367,
      "total_ipv6": 2920,
      "total": 5287,
      "sample_ipv4": ["1.0.0.0/24", "1.1.1.0/24"]
    },
    "ai_risk_level": "LOW",
    "ai_nlp_summary": "Factual risk profile summary..."
  }
}
```

---

## Module 6 — AI/ML Classification & Anomaly Engine

### 2. Full Network Telemetry AI Analysis
Processes multi-device telemetry from network scans to perform device classification, TCP/IP stack OS fingerprinting, Isolation Forest anomaly detection, dynamic CVSS composite risk scoring, graph topology inference, and LLM executive report generation.

- **HTTP Method**: `POST`
- **Path**: `/api/v1/ai/analyze`
- **Request Headers**: `Content-Type: application/json`

#### Request Body Schema (`AIAnalysisRequest`):
```json
{
  "target_ip": "192.168.1.100",
  "use_llm": true,
  "devices": [
    {
      "ip": "192.168.1.100",
      "mac": "00:11:22:33:44:55",
      "vendor_oui": "Hikvision Digital Technology",
      "ttl": 64,
      "window_size": 5840,
      "df_bit": true,
      "open_ports": [554, 80, 8080],
      "services": {
        "554": "RTSP/1.0",
        "80": "Hikvision Web Server"
      },
      "http_titles": ["IP Camera Interface"],
      "server_banners": ["Server: Hikvision-Web/2.0"],
      "subnet": "192.168.1.0/24",
      "cve_list": ["CVE-2021-36260"],
      "cve_max_cvss": 9.8
    }
  ]
}
```

#### Successful Response (`200 OK`):
```json
{
  "success": true,
  "message": "AI/ML intelligence analysis completed for target 192.168.1.100 (1 devices analyzed).",
  "data": {
    "devices_analyzed": 1,
    "anomalous_device_count": 1,
    "risk_distribution": {
      "LOW": 0,
      "MEDIUM": 1,
      "HIGH": 0,
      "CRITICAL": 0
    },
    "device_type_counts": {
      "Surveillance Device (CCTV/NVR/DVR)": 1
    },
    "device_results": [
      {
        "ip": "192.168.1.100",
        "classification": {
          "predicted_type": "Surveillance Device (CCTV/NVR/DVR)",
          "confidence": 0.98,
          "is_surveillance": true,
          "matched_features": ["RTSP Port 554 / ONVIF protocol detected"]
        },
        "os_fingerprint": {
          "os_family": "Linux / Unix (Kernel 3.x - 6.x)",
          "confidence": 0.95,
          "rationale": "Initial TTL inferred as 64 (measured 64, estimated 0 hops) | Window size = 5840"
        },
        "anomaly": {
          "is_anomaly": true,
          "anomaly_score": 0.85,
          "reason": "Device behavior vector deviates significantly from subnet baseline"
        },
        "risk": {
          "risk_score": 6.4,
          "risk_level": "MEDIUM",
          "score_breakdown": {
            "cve_exposure": 3.92,
            "high_risk_ports": 0.5,
            "anomaly_penalty": 1.28,
            "eol_exposure": 0.5
          },
          "top_risk_factors": [
            "High/Critical CVSS vulnerability exposure (Max CVSS: 9.8)",
            "Port 554 (RTSP) exposed — video stream exposure risk"
          ]
        },
        "topology": {
          "inferred_subnet": "192.168.1.0/24",
          "network_depth": 0,
          "is_gateway_candidate": true,
          "connected_peers": []
        }
      }
    ],
    "topology_graph": {
      "nodes": [
        {
          "id": "192.168.1.100",
          "label": "192.168.1.100",
          "device_type": "Surveillance Device (CCTV/NVR/DVR)",
          "is_gateway": true,
          "is_surveillance": true,
          "subnet": "192.168.1.0/24"
        }
      ],
      "edges": []
    },
    "nl_summary": "EXECUTIVE SECURITY INTELLIGENCE SUMMARY..."
  }
}
```

---

### 3. Single Host Quick Classification Helper
- **HTTP Method**: `POST`
- **Path**: `/api/v1/ai/classify-device`
- **Request Headers**: `Content-Type: application/json`

#### Request Body Schema (`DeviceTelemetry`):
```json
{
  "ip": "192.168.1.50",
  "vendor_oui": "Canonical Ubuntu",
  "ttl": 64,
  "open_ports": [22, 80, 443]
}
```

#### Successful Response (`200 OK`):
Returns a single `SingleDeviceAIAnalysis` JSON object.
