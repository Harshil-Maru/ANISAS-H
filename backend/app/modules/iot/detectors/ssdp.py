"""SSDP detector for Module 4."""

from __future__ import annotations

import socket
import time
from app.core.logger import get_logger
from app.modules.iot.models import SSDPDetectionResult

logger = get_logger(__name__)

_SSDP_MSEARCH_PROBE = (
    b"M-SEARCH * HTTP/1.1\r\n"
    b"HOST: 239.255.255.250:1900\r\n"
    b"MAN: \"ssdp:discover\"\r\n"
    b"MX: 1\r\n"
    b"ST: ssdp:all\r\n\r\n"
)


class SSDPDetectionEngine:
    """Probe unicast SSDP on port 1900."""

    def detect(self, target: str, port: int = 1900, timeout: float = 2.0) -> SSDPDetectionResult:
        """Send SSDP M-SEARCH to target and parse HTTP headers."""
        started = time.perf_counter()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(_SSDP_MSEARCH_PROBE, (target, port))
                data, _ = sock.recvfrom(4096)
                latency = (time.perf_counter() - started) * 1000

                return self._parse_ssdp_response(data, latency)
        except (TimeoutError, socket.timeout):
            return SSDPDetectionResult(detected=False, error="timeout")
        except OSError as exc:
            return SSDPDetectionResult(detected=False, error=type(exc).__name__)

    @staticmethod
    def _parse_ssdp_response(data: bytes, latency: float) -> SSDPDetectionResult:
        """Parse SSDP HTTP-like header lines."""
        text = data.decode("utf-8", errors="ignore")
        headers = {}
        for line in text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        location = headers.get("location")
        server = headers.get("server")
        usn = headers.get("usn")
        st = headers.get("st")

        evidence = []
        if server:
            evidence.append(f"SSDP Server: {server}")
        if location:
            evidence.append(f"SSDP Location: {location}")

        return SSDPDetectionResult(
            detected=True,
            location=location,
            server=server,
            usn=usn,
            st=st,
            latency_ms=latency,
            evidence=tuple(evidence),
            confidence=0.95,
        )
