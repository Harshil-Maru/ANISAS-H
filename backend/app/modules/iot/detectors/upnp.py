"""UPnP / SSDP device description detector for Module 4."""

from __future__ import annotations

import re
import urllib.request
from xml.etree import ElementTree

from app.core.logger import get_logger
from app.modules.iot.models import UPnPDetectionResult

logger = get_logger(__name__)


class UPnPDetectionEngine:
    """Fetch and parse UPnP XML device descriptions."""

    def fetch_description(self, location_url: str, timeout: float = 3.0) -> UPnPDetectionResult:
        """Fetch UPnP device XML from location URL and extract device info."""
        if not location_url or not location_url.startswith("http"):
            return UPnPDetectionResult(detected=False, error="Invalid URL")

        try:
            req = urllib.request.Request(
                location_url,
                headers={"User-Agent": "ANISAS/1.0 UPnP Scanner"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as response:
                content = response.read()
                return self.parse_xml(content, location_url)
        except Exception as exc:
            logger.debug("UPnP description fetch failed url=%s: %s", location_url, exc)
            return UPnPDetectionResult(detected=False, error=str(exc))

    def parse_xml(self, xml_bytes: bytes, location_url: str = "") -> UPnPDetectionResult:
        """Parse UPnP root device XML."""
        try:
            root = ElementTree.fromstring(xml_bytes)
            # Remove namespace prefixes for easy querying
            for elem in root.iter():
                if "}" in elem.tag:
                    elem.tag = elem.tag.split("}", 1)[1]

            device = root.find(".//device")
            if device is None:
                return UPnPDetectionResult(detected=False, error="No device element in XML")

            friendly_name = device.findtext("friendlyName")
            manufacturer = device.findtext("manufacturer")
            model_name = device.findtext("modelName")
            model_number = device.findtext("modelNumber")
            serial_number = device.findtext("serialNumber")
            device_type = device.findtext("deviceType")

            evidence = []
            if friendly_name:
                evidence.append(f"UPnP friendlyName: {friendly_name}")
            if manufacturer:
                evidence.append(f"UPnP manufacturer: {manufacturer}")
            if model_name:
                evidence.append(f"UPnP modelName: {model_name}")

            return UPnPDetectionResult(
                detected=True,
                location_url=location_url,
                friendly_name=friendly_name,
                manufacturer=manufacturer,
                model_name=model_name,
                model_number=model_number,
                serial_number=serial_number,
                device_type=device_type,
                evidence=tuple(evidence),
                confidence=0.95,
            )
        except Exception as exc:
            return UPnPDetectionResult(detected=False, error=f"XML parse error: {exc}")
