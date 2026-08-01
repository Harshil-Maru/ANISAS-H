"""MQTT broker detector for Module 4."""

from __future__ import annotations

import socket
import time
from app.core.logger import get_logger
from app.modules.iot.models import MQTTDetectionResult

logger = get_logger(__name__)

# MQTT v3.1.1 CONNECT packet (Clean Session=1, Keep Alive=60, ClientId="ANISAS")
_MQTT_CONNECT_PACKET = (
    b"\x10\x12\x00\x04MQTT\x04\x02\x00\x3c\x00\x06ANISAS"
)


class MQTTDetectionEngine:
    """Probe MQTT broker on port 1883 or 8883."""

    def detect(self, target: str, port: int = 1883, timeout: float = 2.0) -> MQTTDetectionResult:
        """Send MQTT CONNECT packet and check CONNACK response."""
        started = time.perf_counter()
        try:
            with socket.create_connection((target, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(_MQTT_CONNECT_PACKET)
                data = sock.recv(64)
                latency = (time.perf_counter() - started) * 1000

                if len(data) >= 4 and data[0] == 0x20 and data[1] == 0x02:
                    return_code = data[3]
                    auth_required = return_code in (4, 5)  # 4=Bad User/Pass, 5=Not Authorized
                    return MQTTDetectionResult(
                        broker_detected=True,
                        authentication_required=auth_required,
                        return_code=return_code,
                        latency_ms=latency,
                        evidence=(f"MQTT CONNACK received (code={return_code}, auth_required={auth_required})",),
                        confidence=0.95,
                    )

                return MQTTDetectionResult(broker_detected=False, error="Invalid MQTT response")
        except (TimeoutError, socket.timeout):
            return MQTTDetectionResult(broker_detected=False, error="timeout")
        except OSError as exc:
            return MQTTDetectionResult(broker_detected=False, error=type(exc).__name__)
