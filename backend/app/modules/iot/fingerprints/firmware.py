"""Conservative model and firmware extraction from observed text."""

from __future__ import annotations

import re

from app.modules.iot.models import (
    BannerDiscoveryResult,
    FirmwareDetectionResult,
    HTTPFingerprintResult,
)

# ── Generic firmware and model patterns ──────────────────────────────────────
_FIRMWARE_PATTERN = re.compile(
    r"\bfirmware(?:\s+version)?\s*[:=\-]?\s*v?([0-9][a-z0-9._-]{1,31})",
    re.I,
)
_MODEL_PATTERN = re.compile(
    r"\bmodel(?:\s+(?:name|number|no\.?))?\s*[:=\-]\s*"
    r"([a-z0-9][a-z0-9._/-]{1,63})",
    re.I,
)

# ── Version / build fallback patterns ────────────────────────────────────────
_VERSION_PATTERN = re.compile(
    r"\b(?:software\s+)?version\s*[:=\-]?\s*v?([0-9][a-z0-9._-]{1,31})",
    re.I,
)
_BUILD_PATTERN = re.compile(
    r"\bbuild\s*[:=\-]?\s*([0-9][a-z0-9._-]{1,31})",
    re.I,
)

# ── Vendor-specific firmware patterns ────────────────────────────────────────
# Hikvision: "V5.7.23 build 230413" or "V4.74.000"
_HIKVISION_FW_PATTERN = re.compile(
    r"\bV(\d+\.\d+\.\d+(?:\s+build\s+\d+)?)\b",
    re.I,
)

# Dahua: "2.800.0000000.0.R" firmware strings
_DAHUA_FW_PATTERN = re.compile(
    r"\b(\d+\.\d{3}\.\d{4,}(?:\.\d+)?(?:\.R)?)\b",
)

# Dahua model prefixes: "DH-IPC-HDW5442T", "DH-XVR5108HS"
_DAHUA_MODEL_PATTERN = re.compile(
    r"\b(DH-[A-Z]{2,6}-[A-Z0-9]{3,20}(?:-[A-Z0-9]+)*)\b",
    re.I,
)

# Axis model: "AXIS M3065-V", "AXIS P1448-LE"
_AXIS_MODEL_PATTERN = re.compile(
    r"\b(AXIS\s+[A-Z]\d{3,5}(?:-[A-Z0-9]+)*)\b",
    re.I,
)

# Hikvision model: "DS-2CD2385G1-I", "DS-2DE4A425IW-DE"
_HIKVISION_MODEL_PATTERN = re.compile(
    r"\b(DS-[0-9A-Z]{3,20}(?:-[A-Z0-9]+)*)\b",
)

# Ubiquiti model: "UAP-AC-PRO", "USG-PRO-4", "USW-24-POE"
_UBIQUITI_MODEL_PATTERN = re.compile(
    r"\b(U(?:AP|SG|SW|DM|CK|XG)-[A-Z0-9-]+)\b",
)

# Generic product patterns from HTTP Server header:
# "mini_httpd/1.30", "GoAhead-Webs/2.5", "nginx/1.25.3"
_SERVER_PRODUCT_PATTERN = re.compile(
    r"^([a-zA-Z][a-zA-Z0-9_.-]+)/(\d+\.\d+(?:\.\d+)*)",
)

# Custom HTTP headers that carry firmware/model data.
_FIRMWARE_HEADERS = (
    "x-firmware",
    "x-firmware-version",
    "x-device-firmware",
    "x-sw-version",
    "x-software-version",
)
_MODEL_HEADERS = (
    "x-model",
    "x-device-model",
    "x-device-name",
    "x-product",
    "x-device-type",
)
_VERSION_HEADERS = (
    "x-device-version",
    "x-app-version",
)


class FirmwareDetectionEngine:
    """Extract identifiers only when explicitly labelled in evidence."""

    def detect(
        self,
        banners: BannerDiscoveryResult,
        http: HTTPFingerprintResult,
    ) -> FirmwareDetectionResult:
        sources: list[tuple[str, str]] = []
        header_sources: list[tuple[str, str, str]] = []  # (label, key, value)

        for item in banners.observations:
            if item.banner:
                sources.append((f"banner on port {item.port}", item.banner))

        for item in http.observations:
            for label, value in (
                ("HTTP title", item.title),
                ("HTTP server", item.server),
                ("meta generator", item.meta_generator),
            ):
                if value:
                    sources.append((f"{label} on port {item.port}", value))
            # Collect custom HTTP headers for firmware/model extraction.
            for key, value in item.headers.items():
                key_lower = key.lower()
                if key_lower in _FIRMWARE_HEADERS or key_lower in _MODEL_HEADERS \
                        or key_lower in _VERSION_HEADERS:
                    header_sources.append(
                        (f"HTTP header '{key}' on port {item.port}", key_lower, value)
                    )

        firmware = "Unknown"
        model = "Unknown"
        evidence: list[str] = []

        # ── Phase 1: Try vendor-specific patterns first ──────────────────
        for source, text in sources:
            if firmware == "Unknown":
                for pattern, label in (
                    (_HIKVISION_FW_PATTERN, "Hikvision firmware"),
                    (_DAHUA_FW_PATTERN, "Dahua firmware"),
                ):
                    match = pattern.search(text)
                    if match:
                        firmware = match.group(1).strip()
                        evidence.append(
                            f"{label} detected in {source}"
                        )
                        break

            if model == "Unknown":
                for pattern, label in (
                    (_HIKVISION_MODEL_PATTERN, "Hikvision model"),
                    (_DAHUA_MODEL_PATTERN, "Dahua model"),
                    (_AXIS_MODEL_PATTERN, "Axis model"),
                    (_UBIQUITI_MODEL_PATTERN, "Ubiquiti model"),
                ):
                    match = pattern.search(text)
                    if match:
                        model = match.group(1).strip()
                        evidence.append(
                            f"{label} detected in {source}"
                        )
                        break

        # ── Phase 2: Try generic firmware/model labels ───────────────────
        for source, text in sources:
            if firmware == "Unknown" and (match := _FIRMWARE_PATTERN.search(text)):
                firmware = match.group(1)
                evidence.append(f"Firmware explicitly labelled in {source}")
            if model == "Unknown" and (match := _MODEL_PATTERN.search(text)):
                model = match.group(1)
                evidence.append(f"Model explicitly labelled in {source}")

        # ── Phase 3: Try version/build fallback patterns ─────────────────
        if firmware == "Unknown":
            for source, text in sources:
                if match := _VERSION_PATTERN.search(text):
                    firmware = match.group(1)
                    evidence.append(f"Software version detected in {source}")
                    break
            if firmware == "Unknown":
                for source, text in sources:
                    if match := _BUILD_PATTERN.search(text):
                        firmware = f"build {match.group(1)}"
                        evidence.append(f"Build number detected in {source}")
                        break

        # ── Phase 4: Extract from custom HTTP headers ────────────────────
        for label, key_lower, value in header_sources:
            if firmware == "Unknown" and key_lower in _FIRMWARE_HEADERS:
                firmware = value.strip()[:64]
                evidence.append(f"Firmware from {label}")
            if firmware == "Unknown" and key_lower in _VERSION_HEADERS:
                firmware = value.strip()[:64]
                evidence.append(f"Version from {label}")
            if model == "Unknown" and key_lower in _MODEL_HEADERS:
                model = value.strip()[:64]
                evidence.append(f"Model from {label}")

        # ── Phase 5: Extract product from HTTP Server header ─────────────
        if model == "Unknown":
            for item in http.observations:
                if item.server:
                    match = _SERVER_PRODUCT_PATTERN.match(item.server)
                    if match:
                        product = match.group(1)
                        version = match.group(2)
                        # Only use as model if it's not a generic web server.
                        generic_servers = {
                            "nginx", "apache", "lighttpd", "caddy",
                            "openresty", "microsoft-iis",
                        }
                        if product.lower() not in generic_servers:
                            model = product
                            if firmware == "Unknown":
                                firmware = version
                            evidence.append(
                                f"Product/version from HTTP Server header "
                                f"on port {item.port}"
                            )
                            break

        confidence = (50 if firmware != "Unknown" else 0) + (
            50 if model != "Unknown" else 0
        )
        return FirmwareDetectionResult(
            model=model,
            firmware=firmware,
            confidence=confidence,
            evidence=tuple(evidence),
        )

