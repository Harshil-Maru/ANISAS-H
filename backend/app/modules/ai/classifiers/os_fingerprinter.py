"""
modules/ai/classifiers/os_fingerprinter.py

OS Fingerprinting Model for Module 06 — AI/ML Engine.
Analyzes TCP/IP stack behavior features: Initial TTL, Window Size, DF Bit, and TCP Options.
"""

from app.modules.ai.models import DeviceTelemetry, OSFingerprintResult
from app.core.logger import get_logger

logger = get_logger(__name__)


class OSFingerprinter:
    """Classifies OS family based on passive TCP/IP stack fingerprinting."""

    def fingerprint(self, telemetry: DeviceTelemetry) -> OSFingerprintResult:
        ttl = telemetry.ttl
        win = telemetry.window_size
        df = telemetry.df_bit
        banners = " ".join(telemetry.server_banners + telemetry.http_titles).lower()

        # If banner explicitly declares OS
        if "ubuntu" in banners or "debian" in banners or "centos" in banners or "rhel" in banners:
            return OSFingerprintResult(
                os_family="Linux / Unix",
                confidence=0.99,
                rationale="Explicit OS string identified in HTTP/service banner header",
            )
        if "windows" in banners or "microsoft-iis" in banners:
            return OSFingerprintResult(
                os_family="Windows Server",
                confidence=0.99,
                rationale="Microsoft IIS banner / Windows signature identified in service probe",
            )

        if ttl is None:
            return OSFingerprintResult(
                os_family="Unknown OS",
                confidence=0.10,
                rationale="No TTL or TCP header features provided for passive fingerprinting",
            )

        # Determine original initial TTL before hop decay
        # Typical initial TTLs: 64, 128, 255
        if ttl <= 64:
            initial_ttl = 64
            hops = 64 - ttl
        elif ttl <= 128:
            initial_ttl = 128
            hops = 128 - ttl
        else:
            initial_ttl = 255
            hops = 255 - ttl

        rationale_bits = [f"Initial TTL inferred as {initial_ttl} (measured {ttl}, estimated {hops} hops)"]

        # Fingerprint logic based on Initial TTL & Window Size
        if initial_ttl == 64:
            os_family = "Linux / Unix (Kernel 3.x - 6.x)"
            conf = 0.85
            if win is not None:
                rationale_bits.append(f"Window size = {win}")
                if win in [5840, 14600, 29200, 5720]:
                    conf = 0.95
                    rationale_bits.append("Window size matches standard Linux TCP stack default")
            if df:
                rationale_bits.append("DF (Don't Fragment) bit set")

            return OSFingerprintResult(
                os_family=os_family,
                confidence=round(conf, 2),
                rationale=" | ".join(rationale_bits),
            )

        elif initial_ttl == 128:
            os_family = "Windows (Server 2016/2019/2022 or Win 10/11)"
            conf = 0.88
            if win is not None:
                rationale_bits.append(f"Window size = {win}")
                if win in [8192, 65535, 64240]:
                    conf = 0.96
                    rationale_bits.append("Window size matches Microsoft TCP/IP stack signature")

            return OSFingerprintResult(
                os_family=os_family,
                confidence=round(conf, 2),
                rationale=" | ".join(rationale_bits),
            )

        elif initial_ttl == 255:
            os_family = "Cisco IOS / Network Embedded OS"
            conf = 0.90
            if win is not None:
                rationale_bits.append(f"Window size = {win}")

            return OSFingerprintResult(
                os_family=os_family,
                confidence=round(conf, 2),
                rationale=" | ".join(rationale_bits),
            )

        return OSFingerprintResult(
            os_family="Generic Embedded OS",
            confidence=0.50,
            rationale=f"Measured TTL {ttl} did not strongly correlate to standard stacks",
        )
