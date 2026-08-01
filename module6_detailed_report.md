# Comprehensive Technical Report: Module 06 — AI/ML Classification & Anomaly Detection Engine

## 1. Executive Summary & Module Overview

Module 06 serves as the **Intelligence Core** of the **ANISAS (Autonomous Network Intelligence & Security Assessment System)** framework. While Modules 01 through 05 act as data gatherers (collecting network telemetry such as BGP routing tables, subnets, active hosts, open ports, protocol banners, and TCP stack behavior), Module 06 ingests this multi-layered raw telemetry and applies **Machine Learning (ML), Statistical Analytics, Graph Theory, and Natural Language Processing (NLP)** to synthesize raw data into actionable security intelligence.

### Key Architecture Components:
1. **Device Type Classifier (`device_classifier.py`)**: Predicts host role (Surveillance, Server, Router, IoT, Printer, Workstation).
2. **OS Fingerprinting Engine (`os_fingerprinter.py`)**: Infers target Operating System family via passive TCP/IP stack signals.
3. **Unsupervised Anomaly Detector (`anomaly_detector.py`)**: Detects rogue devices and abnormal traffic behaviors using Isolation Forests.
4. **Dynamic Risk Scoring Engine (`risk_engine.py`)**: Computes a quantitative 0.0 to 10.0 CVSS-weighted risk score for every asset.
5. **Graph Topology Inference Engine (`topology_infer.py`)**: Constructs network hierarchy, gateway nodes, and subnets using NetworkX.
6. **Natural Language LLM Report Generator (`report_generator.py`)**: Produces human-readable executive summaries via Groq (`llama-3.3-70b-versatile`) or template fallbacks.

---

## 2. Comprehensive Cybersecurity Terminology Glossary

Before diving into algorithmic logic, below is an explanation of key cybersecurity and networking terms used throughout Module 06:

| Term | Full Form / Category | Detailed Explanation |
| :--- | :--- | :--- |
| **IP Address** | Internet Protocol Address | A unique numerical identifier (e.g., `192.168.1.100` or `1.1.1.1`) assigned to every device connected to a network. |
| **MAC Address** | Media Access Control | A physical hardware address (e.g., `00:11:22:33:44:55`) embedded into a network card at manufacture. |
| **OUI** | Organizationally Unique Identifier | The first 3 bytes (6 hex digits) of a MAC address (e.g., `00:11:22`) assigned by IEEE to identify hardware manufacturers like Hikvision, Cisco, or Apple. |
| **TTL** | Time to Live | An 8-bit field in the IP header that limits packet lifespan. Decrements by 1 at each router hop. Initial values differ by OS (64 for Linux, 128 for Windows, 255 for Cisco). |
| **Window Size** | TCP Window Size | The amount of data (in bytes) a receiver is willing to store in memory during a TCP session before sending an acknowledgment. Standard default sizes vary by OS. |
| **DF Bit** | Don't Fragment Bit | A flag in the IP header that tells routers not to split (fragment) the packet. Used in OS stack fingerprinting. |
| **RTSP** | Real-Time Streaming Protocol | Port `554`. A network control protocol designed for controlling media streams (used by CCTV cameras, NVRs, and DVRs). |
| **ONVIF** | Open Network Video Interface Forum | An open industry standard for network camera interoperability, allowing discovery of surveillance equipment. |
| **SMB** | Server Message Block | Port `445`. A file/printer sharing protocol in Windows networks, frequently targeted by ransomware (e.g., EternalBlue, WannaCry). |
| **RDP** | Remote Desktop Protocol | Port `3389`. Microsoft protocol providing a graphical interface to connect to another computer over a network. |
| **SNMP** | Simple Network Management Protocol | Port `161`. Used by network administrators to monitor and manage switches, routers, and gateways. |
| **CVSS** | Common Vulnerability Scoring System | An industry-standard numerical score ($0.0 \text{ to } 10.0$) representing the severity of a software vulnerability. |
| **CVE** | Common Vulnerabilities and Exposures | A dictionary of publicly known cybersecurity vulnerabilities (e.g., `CVE-2021-36260`). |
| **CIDR** | Classless Inter-Domain Routing | A method for allocating IP addresses and routing IP packets (e.g., `192.168.1.0/24` represents 256 IPs). |

---

## 3. How Devices (CCTV, NVR, IoT, Routers) Are Identified

A common question is: *"How does Module 06 know that an IP address like `192.168.1.100` belongs to a CCTV camera or an IoT device?"*

### Identification Process (Multi-Layered Detection):

```
       [ Discovered IP & Raw Telemetry ]
                      │
   ┌──────────────────┼──────────────────┐
   ▼                  ▼                  ▼
[ Ports ]        [ Banners ]         [ Vendor OUI ]
 (554, 8080)    ("Hikvision-Web")    ("Hikvision Digital")
   │                  │                  │
   └──────────────────┼──────────────────┘
                      ▼
        ┌───────────────────────────┐
        │  Multi-Layer Classifier   │
        └─────────────┬─────────────┘
                      ▼
  [ Category: "Surveillance Device (CCTV/NVR/DVR)" ]
```

### 1. Port Signatures (Protocol Matching):
- **Port 554 (RTSP)**: Video streaming service. If port 554 is open, there is a >90% probability the target is a video surveillance device (CCTV, NVR, DVR, XVR).
- **Port 1883 / 5683 (MQTT / CoAP)**: Light-weight telemetry protocols used by Smart Home / IoT sensors.
- **Port 9100 / 631 / 515 (JetDirect / IPP / LPD)**: Dedicated print server ports.

### 2. Service Banner & HTTP Title Parsing:
- HTTP headers (e.g., `Server: Hikvision-Web/2.0`, `Server: Dahua-WebConsole`) or HTML `<title>` tags (`IP Camera Interface`, `DVR Login Screen`) provide direct text proof of the hardware vendor.

### 3. Vendor OUI Lookup:
- The target's MAC address prefix (e.g., `00:11:22` → Hikvision, `00:0A:F5` → Cisco, `00:50:56` → VMware) confirms hardware manufacturing identity.

---

## 4. Algorithmic Breakdown of Module 06 Components

### Component 1: Device Type Classifier (`device_classifier.py`)
- **Algorithm**: Hybrid Rule-Engine + **Random Forest Classifier** (`sklearn.ensemble.RandomForestClassifier`).
- **Feature Vector**: Multi-hot binary vector over 24 key signature ports $[x_1, x_2, \dots, x_{24}]$:
  $$\vec{x} = [21, 22, 23, 53, 80, 88, 135, 139, 161, 389, 443, 445, 515, 554, 631, 1433, 1883, 3306, 3389, 5432, 8080, 8443, 9100, 27017]$$
- **How Random Forest Works**: An ensemble of 50 decision trees. Each decision tree splits samples based on open port combinations (e.g., `if Port 554 == 1 and Port 80 == 1 -> Classify as Surveillance`). The final output is determined by majority vote across all 50 trees.

### Component 2: OS Fingerprinter (`os_fingerprinter.py`)
- **Algorithm**: Passive TCP/IP Stack Heuristic & Hop-Decay Back-Calculation.
- **Hop-Decay Logic**:
  - Measured TTL = $TTL_{\text{measured}}$
  - If $TTL_{\text{measured}} \le 64 \implies \text{Initial TTL} = 64$ (Linux/Unix/macOS/Android). Hops = $64 - TTL_{\text{measured}}$.
  - If $64 < TTL_{\text{measured}} \le 128 \implies \text{Initial TTL} = 128$ (Windows Server / Desktop). Hops = $128 - TTL_{\text{measured}}$.
  - If $128 < TTL_{\text{measured}} \le 255 \implies \text{Initial TTL} = 255$ (Cisco IOS / Network Hardware). Hops = $255 - TTL_{\text{measured}}$.

### Component 3: Unsupervised Anomaly Detector (`anomaly_detector.py`)
- **Algorithm**: **Isolation Forest** (`sklearn.ensemble.IsolationForest`).
- **Concept**: Unlike supervised classification which requires pre-labeled normal vs anomaly training data, Isolation Forest isolates anomalies by randomly partitioning feature space using isolation trees. Anomalous instances require fewer splits to isolate because they lie far from cluster centers.
- **Feature Vector**:
  $$\vec{v} = [\text{num\_ports}, \text{has\_telnet}, \text{has\_smb}, \text{has\_rtsp}, \text{ttl\_val}, \text{is\_surv}, \text{cvss\_max}]$$

### Component 4: Dynamic Composite Risk Engine (`risk_engine.py`)
- **Algorithm**: Multi-Factor Weighted Risk Scoring Matrix ($0.0 \text{ to } 10.0$ Scale).
- **Mathematical Formula**:
  $$\text{Risk Score} = \min\left(10.0, \, S_{\text{CVE}} + S_{\text{Ports}} + S_{\text{Anomaly}} + S_{\text{EOL}}\right)$$
  - **$S_{\text{CVE}}$ (CVSS Exposure, Max 4.0 pts)**: $\min\left(4.0, \frac{\text{CVSS}_{\max}}{10.0} \times 4.0\right)$
  - **$S_{\text{Ports}}$ (High Risk Ports, Max 3.0 pts)**: Cumulative penalties for Telnet (+1.2), SMB (+0.8), RDP (+0.6), RTSP (+0.5), FTP (+0.4).
  - **$S_{\text{Anomaly}}$ (Anomaly Metric, Max 1.5 pts)**: $\text{Anomaly Score} \times 1.5$
  - **$S_{\text{EOL}}$ (Outdated Firmware / Exposure, Max 1.5 pts)**: EOL banner penalty (+1.0), Surveillance hardware target penalty (+0.5).

### Component 5: Graph Topology Inference Engine (`topology_infer.py`)
- **Algorithm**: Network Graph Modeling using **NetworkX** (`networkx.Graph`).
- **Logic**: Construct nodes $V$ (devices) and edges $E$ (subnet links and gateway hops). Gateways are identified by `.1` or `.254` IP host octets, SNMP port 161, or Initial TTL = 255.
- **Output**: Generates JSON graph payloads compatible with D3.js and vis.js for visual rendering on the GUI dashboard.

### Component 6: Natural Language LLM Report Generator (`report_generator.py`)
- **Algorithm**: LLM Completion Prompting via Groq API (`llama-3.3-70b-versatile`) with structured offline template fallback.
- **Logic**: Compiles scan telemetry (asset counts, risk distribution, anomaly list, surveillance devices) into a prompt and requests an executive summary, threat driver breakdown, and remediation plan.

---

## 5. Detailed Breakdown of Scores (Risk Score & Confidence Score)

### A. The Risk Score ($0.0 \text{ to } 10.0$)

The **Risk Score** represents the quantitative vulnerability and threat severity of a device or network segment.

#### Risk Tiers & Meanings:

| Score Range | Risk Tier | Meaning & Threat Implications | Action Required |
| :--- | :--- | :--- | :--- |
| **`0.0 – 3.9`** | **`LOW`** | Standard secure baseline posture. Device has low-risk ports (80/443), no unpatched CVSS vulnerabilities, and normal stack behavior. | Routine monitoring. |
| **`4.0 – 6.9`** | **`MEDIUM`** | Moderate risk. Device exhibits open management ports, unauthenticated RTSP video streams, or moderate CVSS vulnerabilities. | Review access control & update firmware. |
| **`7.0 – 8.9`** | **`HIGH`** | Serious security exposure. High CVSS vulnerability ($\ge 7.0$), obsolete protocols like Telnet (port 23), or anomalous subnet behavior. | Immediate patching & isolation. |
| **`9.0 – 10.0`**| **`CRITICAL`**| Extreme vulnerability. Unpatched critical CVE ($\ge 9.0$, e.g., Zerologon or Log4Shell) combined with exposed high-risk management ports. | Emergency incident response. |

---

### B. The Confidence Score ($0.0 \text{ to } 1.0$)

The **Confidence Score** represents the mathematical certainty of the AI model's prediction.

#### Confidence Tiers & Meanings:

| Score Range | Confidence Level | Meaning & Calculation Logic |
| :--- | :--- | :--- |
| **`0.90 – 0.99`** | **`EXCELLENT`** | **High Certainty**. Triggered when multi-layer proof exists (e.g., Port 554 RTSP + Banner "Hikvision" + OUI "Hikvision Digital"). |
| **`0.70 – 0.89`** | **`HIGH`** | **Strong Probability**. Random Forest ML model soft-max probability distribution yields strong prediction from port vectors alone. |
| **`0.40 – 0.69`** | **`MODERATE`** | **Probable Prediction**. Limited features (e.g., single open HTTP port 80 without detailed banners). |
| **`0.00 – 0.39`** | **`LOW`** | **Uncertain / Fallback**. Host responded to ping/TTL but has no open ports or banners. Classified as "Unknown Host". |

---

## 6. Complete Data Flow Diagram of Module 06

```
 ┌─────────────────────────────────────────────────────────────────┐
 │                  Inbound Raw Scan Telemetry                    │
 │ (IP, MAC, TTL, Window Size, DF Bit, Open Ports, Banners, CVEs) │
 └────────────────────────────────┬────────────────────────────────┘
                                  │
                                  ▼
                 ┌────────────────────────────────┐
                 │ Feature Vectorization Layer    │
                 └────────────────┬───────────────┘
                                  │
       ┌──────────────────────────┼──────────────────────────┐
       ▼                          ▼                          ▼
┌──────────────┐          ┌──────────────┐           ┌──────────────┐
│ Device Type  │          │    OS Stack  │           │   Topology   │
│ Classifier   │          │ Fingerprint  │           │  Inference   │
└──────┬───────┘          └──────┬───────┘           └──────┬───────┘
       │ (Device Type &          │ (OS Family &             │ (Subnet Graph
       │  Confidence)            │  Rationale)              │  & Gateway)
       │                         │                          │
       └─────────────────────────┼──────────────────────────┘
                                 │
                                 ▼
                     ┌──────────────────────┐
                     │ Isolation Forest     │
                     │ Anomaly Detector     │
                     └──────────┬───────────┘
                                │ (Anomaly Flag & Score)
                                ▼
                     ┌──────────────────────┐
                     │  Composite Risk      │
                     │  Scoring Engine      │
                     └──────────┬───────────┘
                                │ (Risk Score 0-10 & Tier)
                                ▼
                     ┌──────────────────────┐
                     │ Groq LLM Executive   │
                     │ Report Summarizer    │
                     └──────────┬───────────┘
                                │ (NL Intelligence Summary)
                                ▼
 ┌─────────────────────────────────────────────────────────────────┐
 │               Unified Network Intelligence Data                 │
 │ (JSON Object Returned to FastAPI Router & D3 GUI Dashboard)     │
 └─────────────────────────────────────────────────────────────────┘
```
