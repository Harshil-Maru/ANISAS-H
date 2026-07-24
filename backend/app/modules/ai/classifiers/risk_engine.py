"""
modules/ai/classifiers/risk_engine.py

Dynamic Risk Scoring Engine for Module 06 — AI/ML Engine.
Calculates quantitative composite risk scores (0.0 to 10.0) based on CVSS, ports, EOL age, and anomaly metrics.
"""

from typing import List, Dict
from app.modules.ai.models import (
    DeviceTelemetry,
    DeviceClassificationResult,
    AnomalyDetectionResult,
    RiskScoreResult,
)
from app.core.logger import get_logger

logger = get_logger(__name__)


class RiskEngine:
    """Computes asset risk scores (0.0 to 10.0) and vulnerability factor breakdowns."""

    def calculate_risk(
        self,
        telemetry: DeviceTelemetry,
        classification: DeviceClassificationResult,
        anomaly: AnomalyDetectionResult,
    ) -> RiskScoreResult:
        factors: List[str] = []
        breakdown: Dict[str, float] = {}

        # ── 1. CVE Exposure Score (Weight: 40%, Max 4.0 pts) ─────────────────
        cve_max = telemetry.cve_max_cvss or 0.0
        cve_score = min((cve_max / 10.0) * 4.0, 4.0)
        breakdown["cve_exposure"] = round(cve_score, 2)
        if cve_max >= 7.0:
            factors.append(f"High/Critical CVSS vulnerability exposure (Max CVSS: {cve_max})")

        # ── 2. Open High-Risk Ports Penalty (Weight: 30%, Max 3.0 pts) ───────
        port_penalty = 0.0
        open_ports = set(telemetry.open_ports)
        if 23 in open_ports:
            port_penalty += 1.2
            factors.append("Port 23 (Telnet) exposed — cleartext authentication risk")
        if 445 in open_ports:
            port_penalty += 0.8
            factors.append("Port 445 (SMB) exposed — ransomware / lateral movement vector")
        if 3389 in open_ports:
            port_penalty += 0.6
            factors.append("Port 3389 (RDP) exposed — remote desktop brute-force risk")
        if 21 in open_ports:
            port_penalty += 0.4
            factors.append("Port 21 (FTP) exposed — unencrypted file transfer protocol")
        if 554 in open_ports:
            port_penalty += 0.5
            factors.append("Port 554 (RTSP) exposed — video stream exposure risk")

        port_score = min(port_penalty, 3.0)
        breakdown["high_risk_ports"] = round(port_score, 2)

        # ── 3. Anomaly Contribution (Weight: 15%, Max 1.5 pts) ───────────────
        anomaly_score = min(anomaly.anomaly_score * 1.5, 1.5)
        breakdown["anomaly_penalty"] = round(anomaly_score, 2)
        if anomaly.is_anomaly:
            factors.append(f"Anomalous device profile: {anomaly.reason}")

        # ── 4. EOL / Outdated Firmware & Exposure (Weight: 15%, Max 1.5 pts) ─
        eol_penalty = 0.0
        banners = " ".join(telemetry.server_banners + telemetry.http_titles).lower()
        if any(term in banners for term in ["apache/2.2", "apache/2.0", "nginx/1.10", "iis/6.0", "windows server 2008"]):
            eol_penalty += 1.0
            factors.append("Outdated / End-of-Life (EOL) service banner detected")

        if classification.is_surveillance:
            eol_penalty += 0.5
            factors.append("Surveillance hardware on network — high target priority")

        eol_score = min(eol_penalty, 1.5)
        breakdown["eol_exposure"] = round(eol_score, 2)

        # ── Total Composite Score (Scale: 0.0 to 10.0) ───────────────────────
        total_score = min(round(cve_score + port_score + anomaly_score + eol_score, 1), 10.0)

        # Assign Risk Level Tier
        if total_score >= 9.0:
            level = "CRITICAL"
        elif total_score >= 7.0:
            level = "HIGH"
        elif total_score >= 4.0:
            level = "MEDIUM"
        else:
            level = "LOW"

        if not factors:
            factors.append("No critical risk drivers identified — standard baseline posture")

        return RiskScoreResult(
            risk_score=total_score,
            risk_level=level,
            score_breakdown=breakdown,
            top_risk_factors=factors,
        )
