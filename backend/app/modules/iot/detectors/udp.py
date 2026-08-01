"""Bounded UDP port discovery for IoT protocols (SNMP, SSDP, mDNS, CoAP, etc.)."""

from __future__ import annotations

import socket
import time
from collections.abc import Iterable

from app.core.logger import get_logger
from app.modules.iot.models import PortObservation, PortState
from app.modules.iot.utils import normalize_ports, validate_ipv4

logger = get_logger(__name__)

# Essential IoT UDP ports: 161 (SNMP), 1900 (SSDP), 5353 (mDNS), 5683 (CoAP), 67/68 (DHCP)
DEFAULT_IOT_UDP_PORTS: tuple[int, ...] = (161, 1900, 5353, 5683, 67, 68)

# Minimal probe payloads for UDP port responsiveness testing
_UDP_PROBES: dict[int, bytes] = {
    161: b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x01\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x00\x05\x00",  # SNMP v2c sysDescr
    1900: b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n",
    5353: b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01",
    5683: b"\x40\x01\x00\x01\xbb.well-known\x04core",  # CoAP GET /.well-known/core
}


class UDPDiscoveryEngine:
    """Discover open UDP service ports using bounded probe packets."""

    def scan(
        self,
        target: str,
        ports: Iterable[int] = DEFAULT_IOT_UDP_PORTS,
        timeout_seconds: float = 1.5,
    ) -> list[PortObservation]:
        """Probe UDP ports on an IPv4 target."""
        canonical_target = str(validate_ipv4(target))
        normalized = normalize_ports(ports)
        observations: list[PortObservation] = []

        for port in normalized:
            obs = self._probe_udp(canonical_target, port, timeout_seconds)
            observations.append(obs)

        return observations

    def _probe_udp(
        self,
        target: str,
        port: int,
        timeout: float,
    ) -> PortObservation:
        probe = _UDP_PROBES.get(port, b"\x00")
        started = time.perf_counter()

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(probe, (target, port))
                data, _ = sock.recvfrom(2048)
                latency = (time.perf_counter() - started) * 1000

                return PortObservation(
                    port=port,
                    state=PortState.OPEN,
                    protocol="UDP",
                    latency_ms=latency,
                    evidence=(f"UDP response received ({len(data)} bytes)",),
                    confidence=0.9,
                )
        except (TimeoutError, socket.timeout):
            return PortObservation(
                port=port,
                state=PortState.FILTERED,
                protocol="UDP",
                evidence=("No UDP response received (timeout)",),
                confidence=0.5,
            )
        except OSError as exc:
            return PortObservation(
                port=port,
                state=PortState.ERROR,
                protocol="UDP",
                error=type(exc).__name__,
                confidence=0.0,
            )
