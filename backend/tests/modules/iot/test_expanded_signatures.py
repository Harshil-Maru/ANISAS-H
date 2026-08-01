"""Unit tests for Phase 1 expanded signatures, classifier, firmware, and OUI database."""

import unittest

from app.modules.iot.fingerprints.signatures import match_vendor_signatures
from app.modules.iot.fingerprints.oui_database import lookup_oui
from app.modules.iot.fingerprints.firmware import FirmwareDetectionEngine
from app.modules.iot.fingerprints.classifier import DeviceClassificationEngine
from app.modules.iot.models import (
    BannerDiscoveryResult,
    BannerObservation,
    HTTPFingerprintResult,
    HTTPObservation,
    ONVIFDetectionResult,
    ONVIFStatus,
    PortDiscoveryResult,
    RTSPDetectionResult,
    ServiceDetectionResult,
    ServiceObservation,
    VendorDetectionResult,
)


class ExpandedSignaturesTests(unittest.TestCase):
    def test_oui_database_lookup(self) -> None:
        self.assertEqual(lookup_oui("C0:56:E3:12:34:56"), "Hikvision")
        self.assertEqual(lookup_oui("3c-ef-8c-ab-cd-ef"), "Dahua")
        self.assertEqual(lookup_oui("687251123456"), "Ubiquiti")
        self.assertIsNone(lookup_oui("00:00:00:00:00:00"))

    def test_vendor_signatures_matching(self) -> None:
        hints = match_vendor_signatures("Server: Hikvision-Webs/2.0")
        self.assertIn("Hikvision", hints)

        hints_smart = match_vendor_signatures("Powered by ESPHome & Tasmota")
        self.assertIn("ESPHome", hints_smart)
        self.assertIn("Tasmota", hints_smart)

    def test_firmware_vendor_patterns(self) -> None:
        engine = FirmwareDetectionEngine()
        banners = BannerDiscoveryResult(target="192.168.1.10", observations=(), duration_ms=0)
        http = HTTPFingerprintResult(
            target="192.168.1.10",
            observations=(
                HTTPObservation(
                    url="http://192.168.1.10",
                    port=80,
                    scheme="http",
                    path="/",
                    status_code=200,
                    title="Hikvision Digital Video Recorder V5.7.23 build 230413",
                    server="Hikvision-Webs",
                ),
            ),
            duration_ms=0,
        )

        result = engine.detect(banners, http)
        self.assertEqual(result.firmware, "5.7.23 build 230413")
        self.assertGreater(result.confidence, 0)

    def test_classifier_expanded_types(self) -> None:
        classifier = DeviceClassificationEngine(minimum_confidence=30)
        services = ServiceDetectionResult(
            target="192.168.1.10",
            observations=(
                ServiceObservation(port=502, service="MODBUS", confidence=90),
            ),
            duration_ms=0,
        )
        banners = BannerDiscoveryResult(target="192.168.1.10", observations=(), duration_ms=0)
        http = HTTPFingerprintResult(target="192.168.1.10", observations=(), duration_ms=0)
        rtsp = RTSPDetectionResult(target="192.168.1.10", observations=(), duration_ms=0)
        onvif = ONVIFDetectionResult(target="192.168.1.10", status=ONVIFStatus.UNKNOWN, duration_ms=0)
        vendor = VendorDetectionResult(vendor="Siemens", confidence=80)

        res = classifier.classify(services, banners, http, rtsp, onvif, vendor)
        self.assertEqual(res.device_type, "Industrial Controller")


if __name__ == "__main__":
    unittest.main()
