"""mDNS service detector for Module 4."""

from __future__ import annotations

import socket
import time
from app.core.logger import get_logger
from app.modules.iot.models import MDNSDetectionResult

logger = get_logger(__name__)

# Query packet for _services._dns-sd._udp.local PTR
_MDNS_SERVICES_QUERY = (
    b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"
)


import re

_MDNS_SERVICE_REGEX = re.compile(r"(_[a-zA-Z0-9_-]+(?:\._[a-zA-Z0-9_-]+)?(?:\.local)?)")


class MDNSDetectionEngine:
    """Query mDNS port 5353 for local network services."""

    def detect(self, target: str, port: int = 5353, timeout: float = 2.0) -> MDNSDetectionResult:
        """Probe mDNS on specified target."""
        started = time.perf_counter()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(_MDNS_SERVICES_QUERY, (target, port))
                data, _ = sock.recvfrom(4096)
                latency = (time.perf_counter() - started) * 1000

                services = self._extract_service_names(data)
                return MDNSDetectionResult(
                    detected=True,
                    discovered_services=services,
                    latency_ms=latency,
                    evidence=(f"mDNS responded with {len(services)} service record(s)",),
                    confidence=0.9,
                )
        except (TimeoutError, socket.timeout):
            return MDNSDetectionResult(detected=False, error="timeout")
        except OSError as exc:
            return MDNSDetectionResult(detected=False, error=type(exc).__name__)

    @staticmethod
    def _extract_service_names(data: bytes) -> tuple[str, ...]:
        """Extract domain/service names from DNS packet."""
        text = data.decode("ascii", errors="ignore")
        matches = set(_MDNS_SERVICE_REGEX.findall(text))
        return tuple(sorted(m for m in matches if len(m) > 2))

