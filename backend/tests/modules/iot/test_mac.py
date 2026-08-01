"""Unit tests for Phase 2 MAC/OUI detection engine and active banner probes."""

import unittest

from app.modules.iot.detectors.mac import MACDetectionEngine
from app.modules.iot.detectors.banners import _receive_banner, sanitize_banner, normalize_banner


class MACTests(unittest.TestCase):
    def test_mac_detection_engine_with_mac(self) -> None:
        engine = MACDetectionEngine()

        result_hikvision = engine.detect("C0:56:E3:00:11:22")
        self.assertEqual(result_hikvision.oui_vendor, "Hikvision")
        self.assertEqual(result_hikvision.confidence, 90)

        result_unknown = engine.detect("00:00:00:11:22:33")
        self.assertIsNone(result_unknown.oui_vendor)
        self.assertEqual(result_unknown.confidence, 0)

    def test_mac_detection_engine_none(self) -> None:
        engine = MACDetectionEngine()
        result = engine.detect(None)
        self.assertIsNone(result.mac_address)
        self.assertIsNone(result.oui_vendor)

    def test_banner_sanitization(self) -> None:
        raw_banner = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
        sanitized = sanitize_banner(raw_banner)
        self.assertEqual(sanitized, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
        self.assertEqual(normalize_banner(sanitized), "ssh-2.0-openssh_8.9p1 ubuntu-3ubuntu0.6")


if __name__ == "__main__":
    unittest.main()
