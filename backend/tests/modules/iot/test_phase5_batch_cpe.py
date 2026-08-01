"""Unit tests for Phase 5 batch scanning and CPE CVE matching."""

import unittest

from app.modules.iot.batch import BatchScanEngine
from app.modules.iot.clients.cve_client import CVEIntelligenceClient


class Phase5Tests(unittest.TestCase):
    def test_batch_scan_engine_empty(self) -> None:
        batch_engine = BatchScanEngine()
        result = batch_engine.scan_batch([])
        self.assertEqual(result.total_targets, 0)
        self.assertEqual(result.completed, 0)

    def test_batch_subnet_expansion(self) -> None:
        batch_engine = BatchScanEngine()
        # Invalid subnet error checking
        with self.assertRaises(ValueError):
            batch_engine.scan_subnet("invalid-subnet")

    def test_cpe_query_formatting(self) -> None:
        client = CVEIntelligenceClient()
        res = client.lookup(vendor="Hikvision", model="DS-2CD2032", firmware="5.4.5")
        self.assertTrue(res.lookup_attempted)
        self.assertIn("hikvision", res.query.lower())


if __name__ == "__main__":
    unittest.main()
