"""Unit tests for Phase 7 IPv6 validation and EOL/EOS database."""

import unittest

from app.modules.iot.utils import validate_ip
from app.modules.iot.fingerprints.eol_database import lookup_lifecycle
from ipaddress import IPv4Address, IPv6Address


class Phase7Tests(unittest.TestCase):
    def test_validate_ip_v4_and_v6(self) -> None:
        ip4 = validate_ip("192.168.1.1")
        self.assertIsInstance(ip4, IPv4Address)

        ip6 = validate_ip("2001:db8::1")
        self.assertIsInstance(ip6, IPv6Address)

    def test_eol_database_lookup(self) -> None:
        info_exact = lookup_lifecycle("Hikvision", "DS-2CD2032")
        self.assertIsNotNone(info_exact)
        self.assertEqual(info_exact["status"], "eos")

        info_pattern = lookup_lifecycle("Hikvision", "DS-2CD2042WD-I")
        self.assertIsNotNone(info_pattern)
        self.assertEqual(info_pattern["status"], "eos")

        info_unknown = lookup_lifecycle("Hikvision", "DS-2CD2087G2-LU")
        self.assertIsNone(info_unknown)


if __name__ == "__main__":
    unittest.main()
