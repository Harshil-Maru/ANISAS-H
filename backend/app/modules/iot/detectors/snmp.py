"""SNMP system information detector for Module 4."""

from __future__ import annotations

import socket
import time
from app.core.logger import get_logger
from app.modules.iot.models import SNMPDetectionResult

logger = get_logger(__name__)

# Raw SNMP v2c GET-NEXT request for sysDescr (.1.3.6.1.2.1.1.1.0) using 'public' community
_SNMP_GET_SYSDESCR_PUBLIC = (
    b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x01"
    b"\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01"
    b"\x00\x05\x00"
)


class SNMPDetectionEngine:
    """Query SNMP services for sysDescr and system identity."""

    def detect(self, target: str, port: int = 161, timeout: float = 2.0) -> SNMPDetectionResult:
        """Perform SNMP query on port 161."""
        started = time.perf_counter()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(_SNMP_GET_SYSDESCR_PUBLIC, (target, port))
                data, _ = sock.recvfrom(4096)
                latency = (time.perf_counter() - started) * 1000

                # Extract readable ASCII text from raw SNMP response packet
                sys_descr = self._parse_snmp_text(data)
                return SNMPDetectionResult(
                    detected=True,
                    community_accessible=True,
                    system_description=sys_descr,
                    latency_ms=latency,
                    evidence=(f"SNMP responded to 'public' community string: {sys_descr[:100]}",),
                    confidence=0.95,
                )
        except (TimeoutError, socket.timeout):
            return SNMPDetectionResult(detected=False, error="timeout")
        except OSError as exc:
            return SNMPDetectionResult(detected=False, error=type(exc).__name__)

    @staticmethod
    def _parse_snmp_text(data: bytes) -> str:
        """Extract plain text string from SNMP BER encoding."""
        # Find printable ASCII sequence longer than 4 chars
        text_chars = []
        best_str = ""
        for b in data:
            if 32 <= b <= 126 or b in (9, 10, 13):
                text_chars.append(chr(b))
            else:
                if len(text_chars) > len(best_str):
                    candidate = "".join(text_chars).strip()
                    if len(candidate) > 4:
                        best_str = candidate
                text_chars = []
        if len(text_chars) > len(best_str):
            candidate = "".join(text_chars).strip()
            if len(candidate) > 4:
                best_str = candidate
        return best_str or "SNMP service detected (binary payload)"
