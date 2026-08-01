"""Passive default credential risk detector for Module 4."""

from __future__ import annotations

from app.modules.iot.fingerprints.credential_db import lookup_credential_profile
from app.modules.iot.models import (
    DefaultCredentialResult,
    HTTPFingerprintResult,
    MQTTDetectionResult,
    RTSPDetectionResult,
    SNMPDetectionResult,
    VendorDetectionResult,
)


class DefaultCredentialDetector:
    """Analyze observed evidence for passive indicators of default credential risk."""

    def detect(
        self,
        vendor: VendorDetectionResult,
        http: HTTPFingerprintResult,
        rtsp: RTSPDetectionResult,
        snmp: SNMPDetectionResult | None = None,
        mqtt: MQTTDetectionResult | None = None,
    ) -> DefaultCredentialResult:
        indicators: list[str] = []
        at_risk = False
        recommendations: list[str] = []

        # 1. Vendor default credential profile lookup
        profile = lookup_credential_profile(vendor.vendor)
        if profile:
            indicators.append(
                f"Vendor '{vendor.vendor}' has well-known default credentials "
                f"({profile['default_user']}:{profile['default_pass']})"
            )
            recommendations.append(profile["recommendation"])

        # 2. Check for unauthenticated RTSP stream
        for obs in rtsp.observations:
            if obs.detected and not obs.authentication_required:
                at_risk = True
                indicators.append(f"RTSP service on port {obs.port} accepts stream connections without authentication")
                recommendations.append("Enable RTSP authentication digest/basic challenge.")

        # 3. Check for unauthenticated SNMP
        if snmp and snmp.community_accessible:
            at_risk = True
            indicators.append("SNMP v1/v2c service responded to default community string 'public'")
            recommendations.append("Disable default SNMP 'public' community string.")

        # 4. Check for unauthenticated MQTT broker
        if mqtt and mqtt.broker_detected and not mqtt.authentication_required:
            at_risk = True
            indicators.append("MQTT broker accepts client connections without authentication")
            recommendations.append("Enforce username/password authentication on MQTT broker.")

        # 5. Check for HTTP login page indicators without HTTPS
        for obs in http.observations:
            if obs.scheme == "http" and obs.login_markers:
                indicators.append(f"Plaintext HTTP login form detected on port {obs.port}")
                recommendations.append("Enforce HTTPS on all management login pages.")

        if not indicators:
            return DefaultCredentialResult(status="not_tested", confidence=0.0)

        status = "at_risk" if at_risk or profile else "protected"
        risk_level = "High" if at_risk else "Medium" if profile else "Low"
        rec = " ".join(dict.fromkeys(recommendations)) if recommendations else None

        return DefaultCredentialResult(
            status=status,
            indicators=tuple(indicators),
            risk_level=risk_level,
            recommendation=rec,
            confidence=0.85 if at_risk else 0.6,
        )
