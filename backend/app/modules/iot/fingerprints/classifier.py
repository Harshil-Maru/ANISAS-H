"""Weighted device classification from correlated Module 4 evidence."""

from __future__ import annotations

from collections import defaultdict

from app.core.config import settings
from app.modules.iot.models import (
    BannerDiscoveryResult,
    ClassificationAlternative,
    DeviceClassificationResult,
    HTTPFingerprintResult,
    ONVIFDetectionResult,
    ONVIFStatus,
    RTSPDetectionResult,
    ServiceDetectionResult,
    VendorDetectionResult,
)

SURVEILLANCE_VENDORS = {
    "Hikvision", "Dahua", "Axis", "Hanwha", "Uniview", "Bosch", "Vivotek",
    "Amcrest", "Lorex", "Swann", "Zmodo", "Foscam", "Wansview",
    "Avigilon", "Genetec", "Milestone", "March Networks", "Digital Watchdog",
    "GeoVision", "ACTi", "Mobotix", "Arecont Vision", "Pelco", "Honeywell",
    "FLIR", "Sony", "Panasonic", "Samsung", "CP Plus", "Tiandy", "Sunell",
    "Milesight", "XMEye", "Jovision", "Reolink",
}

NAS_VENDORS = {"Synology", "QNAP", "Western Digital", "Drobo",
               "TerraMaster", "ASUSTOR", "Buffalo", "NetApp",
               "TrueNAS", "Unraid"}

NETWORKING_VENDORS = {"MikroTik", "TP-Link", "Netgear", "Ubiquiti",
                      "Cisco", "Cisco Meraki", "Juniper", "Aruba",
                      "Fortinet", "Ruckus", "Cambium", "EnGenius",
                      "Zyxel", "D-Link", "Linksys", "Tenda", "ASUS",
                      "pfSense", "OPNsense", "OpenWrt", "DD-WRT",
                      "SonicWall", "WatchGuard", "Peplink", "Cradlepoint",
                      "DrayTek", "Ruijie", "Huawei"}

PRINTER_VENDORS = {"Canon", "HP", "Epson", "Brother", "Lexmark", "Xerox",
                   "Ricoh", "Sharp", "Konica Minolta", "Kyocera", "Dell",
                   "OKI", "Zebra"}

INDUSTRIAL_VENDORS = {"Siemens", "Schneider Electric", "Allen-Bradley",
                      "ABB", "Emerson", "Phoenix Contact", "Beckhoff",
                      "Omron", "Mitsubishi Electric", "WAGO", "Moxa",
                      "Advantech", "Delta Electronics", "Weintek"}

SMART_HOME_VENDORS = {"Ring", "Google Nest", "Wyze", "Arlo", "Blink",
                      "Eufy", "SimpliSafe", "Xiaomi", "Tuya", "Shelly",
                      "Sonoff", "Tasmota", "ESPHome", "Belkin WeMo",
                      "Philips Hue", "LIFX", "TP-Link Kasa", "ecobee",
                      "Amazon Echo", "Apple HomeKit", "Home Assistant",
                      "openHAB", "Hubitat", "SmartThings"}

SMART_LOCK_VENDORS = {"August", "Yale", "Schlage", "Kwikset"}


class DeviceClassificationEngine:
    """Classify only when multiple or explicit high-quality signals agree."""

    def __init__(
        self,
        minimum_confidence: int = settings.IOT_DEVICE_MIN_CONFIDENCE,
    ) -> None:
        if not 0 <= minimum_confidence <= 100:
            raise ValueError("Device confidence threshold must be 0-100")
        self._minimum_confidence = minimum_confidence

    def classify(
        self,
        services: ServiceDetectionResult,
        banners: BannerDiscoveryResult,
        http: HTTPFingerprintResult,
        rtsp: RTSPDetectionResult,
        onvif: ONVIFDetectionResult,
        vendor: VendorDetectionResult,
    ) -> DeviceClassificationResult:
        scores: dict[str, int] = defaultdict(int)
        evidence: dict[str, list[str]] = defaultdict(list)

        # ── Protocol-based signals ───────────────────────────────────────
        if any(item.detected for item in rtsp.observations):
            self._add(scores, evidence, "IP Camera", 25, "RTSP responded")
            for device_type in ("NVR", "DVR", "XVR", "Media Server"):
                self._add(scores, evidence, device_type, 15, "RTSP responded")
        if onvif.status in {
            ONVIFStatus.DETECTED,
            ONVIFStatus.AUTHENTICATION_REQUIRED,
        }:
            self._add(scores, evidence, "IP Camera", 35, "ONVIF endpoint detected")
            for device_type in ("NVR", "DVR", "XVR"):
                self._add(
                    scores, evidence, device_type, 20, "ONVIF endpoint detected"
                )

        # ── Vendor-based classification ──────────────────────────────────
        if vendor.vendor in SURVEILLANCE_VENDORS:
            self._add(
                scores, evidence, "IP Camera", 25,
                f"Surveillance vendor evidence: {vendor.vendor}",
            )
        if vendor.vendor in NAS_VENDORS:
            self._add(scores, evidence, "NAS", 50, f"NAS vendor: {vendor.vendor}")
        if vendor.vendor in NETWORKING_VENDORS:
            self._add(
                scores, evidence, "Router", 40, f"Network vendor: {vendor.vendor}"
            )
        if vendor.vendor in PRINTER_VENDORS:
            self._add(
                scores, evidence, "Printer", 40, f"Printer vendor: {vendor.vendor}"
            )
        if vendor.vendor in INDUSTRIAL_VENDORS:
            self._add(
                scores, evidence, "Industrial Controller", 45,
                f"Industrial vendor: {vendor.vendor}",
            )
        if vendor.vendor in SMART_HOME_VENDORS:
            self._add(
                scores, evidence, "Smart Home Device", 35,
                f"Smart home vendor: {vendor.vendor}",
            )
        if vendor.vendor in SMART_LOCK_VENDORS:
            self._add(
                scores, evidence, "Smart Lock", 55,
                f"Smart lock vendor: {vendor.vendor}",
            )

        # ── Service-based signals ────────────────────────────────────────
        service_names = {item.service for item in services.observations}
        if service_names.intersection({"IPP", "LPD"}):
            self._add(scores, evidence, "Printer", 50, "Printing service detected")
        if "SMB" in service_names:
            self._add(scores, evidence, "NAS", 20, "SMB service detected")
        if "DNS" in service_names:
            self._add(scores, evidence, "Router", 15, "DNS service detected")
        if "SIP" in service_names:
            self._add(scores, evidence, "VoIP Phone", 50, "SIP service detected")
        if "IMAP" in service_names or "POP3" in service_names:
            self._add(scores, evidence, "Mail Server", 45, "Mail service detected")
        if "MQTT" in service_names:
            self._add(scores, evidence, "IoT Hub", 40, "MQTT broker detected")

        # ── Port-based signals for industrial protocols ──────────────────
        open_ports = set()
        for item in services.observations:
            open_ports.add(item.port)

        if 502 in open_ports:
            self._add(
                scores, evidence, "Industrial Controller", 45,
                "Modbus port 502 open",
            )
        if 47808 in open_ports:
            self._add(
                scores, evidence, "Building Automation Controller", 50,
                "BACnet port 47808 open",
            )
        if 20000 in open_ports:
            self._add(
                scores, evidence, "SCADA Gateway", 45,
                "DNP3 port 20000 open",
            )
        if 4840 in open_ports:
            self._add(
                scores, evidence, "Industrial Controller", 40,
                "OPC-UA port 4840 open",
            )
        if 5060 in open_ports:
            self._add(
                scores, evidence, "VoIP Phone", 40,
                "SIP port 5060 open",
            )

        # ── Text-based signals ───────────────────────────────────────────
        text = _combined_text(banners, http)
        rules = (
            # Surveillance / recording
            ("xvr", "XVR", 65), ("nvr", "NVR", 65), ("dvr", "DVR", 65),
            ("ip camera", "IP Camera", 50),
            ("network camera", "IP Camera", 50),
            ("web camera", "IP Camera", 40),
            ("webcam", "IP Camera", 40),
            ("video server", "Video Encoder", 50),
            ("video encoder", "Video Encoder", 55),
            # Networking
            ("wireless access point", "Wireless Access Point", 60),
            ("access point", "Wireless Access Point", 50),
            ("router", "Router", 50),
            ("gateway", "Gateway", 40),
            ("managed switch", "Managed Switch", 55),
            ("network switch", "Managed Switch", 50),
            ("firewall", "Firewall", 55),
            ("vpn concentrator", "VPN Appliance", 55),
            # Printers
            ("printer", "Printer", 50),
            ("laserjet", "Printer", 55),
            ("multifunction", "Printer", 45),
            ("mfp", "Printer", 45),
            # Smart home
            ("smart speaker", "Smart Speaker", 65),
            ("smart display", "Smart Display", 65),
            ("smart tv", "Smart TV", 60),
            ("smart plug", "Smart Plug", 60),
            ("smart bulb", "Smart Light", 60),
            ("smart light", "Smart Light", 55),
            ("thermostat", "Thermostat", 65),
            ("smart lock", "Smart Lock", 60),
            ("doorbell", "Smart Doorbell", 60),
            ("baby monitor", "Baby Monitor", 60),
            # Access control
            ("door access", "Door Access Controller", 60),
            ("access control", "Door Access Controller", 55),
            ("attendance", "Attendance Device", 60),
            ("biometric", "Biometric Device", 55),
            # Industrial
            ("plc", "Industrial PLC", 55),
            ("hmi", "Industrial HMI", 55),
            ("scada", "SCADA Gateway", 55),
            ("programmable logic controller", "Industrial PLC", 65),
            ("human machine interface", "Industrial HMI", 65),
            ("building automation", "Building Automation Controller", 60),
            # IoT hubs and servers
            ("iot hub", "IoT Hub", 60),
            ("iot gateway", "IoT Gateway", 60),
            ("media server", "Media Server", 50),
            ("nas", "NAS", 40),
            ("network attached storage", "NAS", 60),
            # VoIP
            ("voip", "VoIP Phone", 55),
            ("sip phone", "VoIP Phone", 60),
            ("ip phone", "VoIP Phone", 55),
            ("pbx", "PBX System", 55),
        )
        for signature, device_type, weight in rules:
            if signature in text:
                self._add(
                    scores, evidence, device_type, weight,
                    f"Explicit text signature: {signature}",
                )

        ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
        if not ranked or ranked[0][1] < self._minimum_confidence:
            return DeviceClassificationResult()
        primary, score = ranked[0]
        alternatives = tuple(
            ClassificationAlternative(
                device_type=device_type,
                confidence=min(candidate_score, 100),
            )
            for device_type, candidate_score in ranked[1:4]
            if candidate_score >= 30
        )
        primary_evidence = tuple(evidence[primary])
        return DeviceClassificationResult(
            device_type=primary,
            confidence=min(score, 100),
            alternatives=alternatives,
            evidence=primary_evidence,
            explanation=(
                f"{primary} selected from {len(primary_evidence)} "
                "independent or explicit evidence signal(s)."
            ),
        )

    @staticmethod
    def _add(scores, evidence, device_type, weight, detail) -> None:
        if detail not in evidence[device_type]:
            scores[device_type] += weight
            evidence[device_type].append(detail)


def _combined_text(
    banners: BannerDiscoveryResult,
    http: HTTPFingerprintResult,
) -> str:
    values = [
        item.normalized_banner
        for item in banners.observations
        if item.normalized_banner
    ]
    for item in http.observations:
        values.extend(
            value.lower()
            for value in (item.title, item.server, item.meta_generator)
            if value
        )
    return " ".join(values)

