"""Unit tests for Phase 6 passive credential detector & scan store."""

import unittest
import os
import tempfile

from app.modules.iot.detectors.credentials import DefaultCredentialDetector
from app.modules.iot.models import (
    HTTPFingerprintResult,
    MQTTDetectionResult,
    RTSPDetectionResult,
    SNMPDetectionResult,
    VendorDetectionResult,
)
from app.database.scan_store import ScanStore


class Phase6Tests(unittest.TestCase):
    def test_default_credential_detector(self) -> None:
        detector = DefaultCredentialDetector()
        vendor = VendorDetectionResult(vendor="Hikvision", confidence=90)
        http = HTTPFingerprintResult(target="192.168.1.10", observations=(), duration_ms=0)
        rtsp = RTSPDetectionResult(target="192.168.1.10", observations=(), duration_ms=0)
        snmp = SNMPDetectionResult(detected=True, community_accessible=True)
        mqtt = MQTTDetectionResult(broker_detected=True, authentication_required=False)

        res = detector.detect(vendor, http, rtsp, snmp, mqtt)
        self.assertEqual(res.status, "at_risk")
        self.assertEqual(res.risk_level, "High")
        self.assertTrue(len(res.indicators) >= 2)

    def test_scan_store_sqlite(self) -> None:
        temp_dir = tempfile.mkdtemp()
        db_file = os.path.join(temp_dir, "test_scans.db")

        try:
            store = ScanStore(db_path=db_file)
            scan_id = store.save_scan(
                target="192.168.1.100",
                result_data={"target": "192.168.1.100", "test": "ok"},
                risk_score=45,
                risk_level="Medium",
                duration_ms=120.5,
            )
            self.assertGreater(scan_id, 0)

            latest = store.get_latest_scan("192.168.1.100")
            self.assertIsNotNone(latest)
            self.assertEqual(latest.get("test"), "ok")

            history = store.get_scan_history("192.168.1.100")
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["risk_score"], 45)
        finally:
            if os.path.exists(db_file):
                try:
                    os.remove(db_file)
                    os.rmdir(temp_dir)
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
