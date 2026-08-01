"""MAC OUI detection engine for Module 4."""

from __future__ import annotations

from app.modules.iot.fingerprints.oui_database import lookup_oui
from app.modules.iot.models import MACDetectionResult


class MACDetectionEngine:
    """Identify device manufacturer from MAC address OUI prefix."""

    def detect(self, mac_address: str | None) -> MACDetectionResult:
        """Perform OUI lookup if a MAC address is provided."""
        if not mac_address:
            return MACDetectionResult()

        vendor = lookup_oui(mac_address)
        if vendor:
            return MACDetectionResult(
                mac_address=mac_address,
                oui_vendor=vendor,
                confidence=90,
                evidence=(f"MAC OUI prefix matched {vendor}",),
            )

        return MACDetectionResult(
            mac_address=mac_address,
            oui_vendor=None,
            confidence=0,
            evidence=("MAC address provided but OUI not found in database",),
        )
