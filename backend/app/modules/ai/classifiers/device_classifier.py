"""
modules/ai/classifiers/device_classifier.py

Device Type Classifier for Module 06 — AI/ML Engine.
Combines Random Forest ML classifier with rule signature matching.
"""

from typing import List, Tuple
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from app.modules.ai.models import DeviceTelemetry, DeviceClassificationResult
from app.core.logger import get_logger

logger = get_logger(__name__)

# Key signature ports for feature extraction
FEATURE_PORTS = [
    21,    # FTP
    22,    # SSH
    23,    # Telnet
    53,    # DNS
    80,    # HTTP
    88,    # Kerberos
    135,   # RPC
    139,   # NetBIOS
    161,   # SNMP
    389,   # LDAP
    443,   # HTTPS
    445,   # SMB
    515,   # LPD (Printer)
    554,   # RTSP (Surveillance)
    631,   # IPP (Printer)
    1433,  # MSSQL
    1883,  # MQTT (IoT)
    3306,  # MySQL
    3389,  # RDP
    5432,  # PostgreSQL
    8080,  # HTTP Alternate
    8443,  # HTTPS Alternate
    9100,  # JetDirect (Printer)
    27017, # MongoDB
]

# Device categories
DEVICE_TYPES = [
    "Surveillance Device (CCTV/NVR/DVR)",
    "Linux / Unix Server",
    "Windows Server / Domain Controller",
    "Windows Workstation",
    "Network Router / Switch / Gateway",
    "Database Server",
    "Printer / Imaging Device",
    "IoT / Smart Hardware",
    "Generic Web Server",
    "Unknown Host",
]


class DeviceTypeClassifier:
    """Classifies host device type using ML vectorization & rule-matching."""

    def __init__(self) -> None:
        self._rf_model = self._train_synthetic_rf_model()

    def _extract_port_vector(self, open_ports: List[int]) -> np.ndarray:
        """Convert open ports list to multi-hot feature vector."""
        vec = np.zeros(len(FEATURE_PORTS), dtype=np.float32)
        port_set = set(open_ports)
        for idx, port in enumerate(FEATURE_PORTS):
            if port in port_set:
                vec[idx] = 1.0
        return vec

    def _train_synthetic_rf_model(self) -> RandomForestClassifier:
        """
        Bootstrap a baseline Random Forest classifier on standard port signature vectors.
        Allows instant offline ML inference.
        """
        X_train = []
        y_train = []

        # Synthetic samples for standard profiles
        profiles: List[Tuple[List[int], str]] = [
            # Surveillance
            ([554, 80, 8080], "Surveillance Device (CCTV/NVR/DVR)"),
            ([554, 80], "Surveillance Device (CCTV/NVR/DVR)"),
            ([554, 8080], "Surveillance Device (CCTV/NVR/DVR)"),
            ([554], "Surveillance Device (CCTV/NVR/DVR)"),
            
            # Linux Server
            ([22, 80, 443], "Linux / Unix Server"),
            ([22, 8080], "Linux / Unix Server"),
            ([22, 443, 8443], "Linux / Unix Server"),
            ([22], "Linux / Unix Server"),
            
            # Windows Domain Controller / Server
            ([135, 139, 445, 3389, 53, 88, 389], "Windows Server / Domain Controller"),
            ([135, 445, 3389], "Windows Server / Domain Controller"),
            ([445, 3389], "Windows Workstation"),
            ([135, 445], "Windows Workstation"),
            
            # Network Router / Switch
            ([161, 23, 80], "Network Router / Switch / Gateway"),
            ([161, 80], "Network Router / Switch / Gateway"),
            ([161], "Network Router / Switch / Gateway"),
            
            # Database Server
            ([3306, 22], "Database Server"),
            ([5432, 22], "Database Server"),
            ([1433, 445], "Database Server"),
            ([27017], "Database Server"),
            
            # Printer
            ([9100, 515, 631, 80], "Printer / Imaging Device"),
            ([9100, 80], "Printer / Imaging Device"),
            
            # IoT
            ([1883, 80], "IoT / Smart Hardware"),
            ([1883], "IoT / Smart Hardware"),
            
            # Generic Web Server
            ([80, 443], "Generic Web Server"),
            ([80], "Generic Web Server"),
            ([443], "Generic Web Server"),
        ]

        for ports, label in profiles:
            vec = self._extract_port_vector(ports)
            X_train.append(vec)
            y_train.append(label)

        rf = RandomForestClassifier(n_estimators=50, random_state=42)
        rf.fit(np.array(X_train), np.array(y_train))
        return rf

    def classify(self, telemetry: DeviceTelemetry) -> DeviceClassificationResult:
        """Classify device using rule matching first, then Random Forest ML prediction."""
        matched_signatures: List[str] = []
        open_ports_set = set(telemetry.open_ports)
        banners_text = " ".join(telemetry.server_banners + telemetry.http_titles).lower()
        oui_text = (telemetry.vendor_oui or "").lower()

        # ── 1. Surveillance / IoT High-Priority Rule Check ───────────────────
        if 554 in open_ports_set or "rtsp" in banners_text or "onvif" in banners_text:
            matched_signatures.append("RTSP Port 554 / ONVIF protocol detected")
            if any(term in banners_text or term in oui_text for term in ["hikvision", "dahua", "axis", "cctv", "nvr", "dvr", "xvr"]):
                matched_signatures.append("Surveillance vendor keyword match")
            return DeviceClassificationResult(
                predicted_type="Surveillance Device (CCTV/NVR/DVR)",
                confidence=0.98 if matched_signatures else 0.90,
                is_surveillance=True,
                matched_features=matched_signatures,
            )

        # ── 2. Printer Check ──────────────────────────────────────────────────
        if any(p in open_ports_set for p in [9100, 515, 631]) or "jetdirect" in banners_text:
            matched_signatures.append("Printer protocol (JetDirect/IPP/LPD) detected")
            return DeviceClassificationResult(
                predicted_type="Printer / Imaging Device",
                confidence=0.95,
                is_surveillance=False,
                matched_features=matched_signatures,
            )

        # ── 3. Random Forest ML Prediction ───────────────────────────────────
        if telemetry.open_ports:
            feature_vec = self._extract_port_vector(telemetry.open_ports).reshape(1, -1)
            pred_class = str(self._rf_model.predict(feature_vec)[0])
            probs = self._rf_model.predict_proba(feature_vec)[0]
            conf = float(np.max(probs))

            matched_signatures.append(f"Random Forest ML prediction (Ports: {telemetry.open_ports})")

            # Check if vendor OUI or banner adds context
            if "cisco" in oui_text or "mikrotik" in oui_text or "ubiquiti" in oui_text:
                pred_class = "Network Router / Switch / Gateway"
                matched_signatures.append(f"Vendor OUI match: {telemetry.vendor_oui}")
                conf = min(conf + 0.15, 0.99)

            return DeviceClassificationResult(
                predicted_type=pred_class,
                confidence=round(conf, 2),
                is_surveillance="Surveillance" in pred_class,
                matched_features=matched_signatures,
            )

        # ── 4. Fallback ───────────────────────────────────────────────────────
        return DeviceClassificationResult(
            predicted_type="Unknown Host",
            confidence=0.10,
            is_surveillance=False,
            matched_features=["No open ports or signatures detected"],
        )
