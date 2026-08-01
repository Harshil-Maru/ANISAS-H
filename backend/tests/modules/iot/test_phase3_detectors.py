"""Unit tests for Phase 3 detectors (UDP, SNMP, UPnP, mDNS, MQTT, SSDP)."""

import unittest

from app.modules.iot.detectors.udp import UDPDiscoveryEngine
from app.modules.iot.detectors.snmp import SNMPDetectionEngine
from app.modules.iot.detectors.upnp import UPnPDetectionEngine
from app.modules.iot.detectors.mdns import MDNSDetectionEngine
from app.modules.iot.detectors.mqtt import MQTTDetectionEngine
from app.modules.iot.detectors.ssdp import SSDPDetectionEngine


class Phase3DetectorsTests(unittest.TestCase):
    def test_udp_engine_structure(self) -> None:
        engine = UDPDiscoveryEngine()
        # Non-routable loopback test with timeout
        obs = engine.scan("127.0.0.1", ports=[161], timeout_seconds=0.1)
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0].port, 161)
        self.assertEqual(obs[0].protocol, "UDP")

    def test_snmp_ber_parse(self) -> None:
        raw_ber = b"\x30\x1a\x02\x01\x01\x04\x06public\xa2\x0d\x04\x0bLinux Router"
        text = SNMPDetectionEngine._parse_snmp_text(raw_ber)
        self.assertIn("Linux Router", text)

    def test_upnp_parse_xml(self) -> None:
        engine = UPnPDetectionEngine()
        sample_xml = b"""<?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <device>
            <friendlyName>Smart Camera</friendlyName>
            <manufacturer>Hikvision</manufacturer>
            <modelName>DS-2CD2043G0-I</modelName>
          </device>
        </root>"""
        res = engine.parse_xml(sample_xml, "http://192.168.1.10:80/description.xml")
        self.assertTrue(res.detected)
        self.assertEqual(res.friendly_name, "Smart Camera")
        self.assertEqual(res.manufacturer, "Hikvision")
        self.assertEqual(res.model_name, "DS-2CD2043G0-I")

    def test_mdns_extract_service(self) -> None:
        data = b"\x05_http\x04_tcp\x05local\x00"
        services = MDNSDetectionEngine._extract_service_names(data)
        self.assertTrue(any("_http" in s for s in services))

    def test_ssdp_parse(self) -> None:
        raw_ssdp = (
            b"HTTP/1.1 200 OK\r\n"
            b"LOCATION: http://192.168.1.1:1900/rootDesc.xml\r\n"
            b"SERVER: POSIX, UPnP/1.0, Intel MicroStack/1.0.1\r\n\r\n"
        )
        res = SSDPDetectionEngine._parse_ssdp_response(raw_ssdp, 1.5)
        self.assertTrue(res.detected)
        self.assertEqual(res.location, "http://192.168.1.1:1900/rootDesc.xml")
        self.assertEqual(res.server, "POSIX, UPnP/1.0, Intel MicroStack/1.0.1")


if __name__ == "__main__":
    unittest.main()
