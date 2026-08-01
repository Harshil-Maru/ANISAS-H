"""Embedded MAC OUI prefix database for IoT vendor identification.

Contains the top 200 IoT-relevant OUI prefixes (first 3 bytes of a MAC
address) mapped to manufacturer names. This avoids requiring an external
database or network lookup while covering the most common IoT devices.

Source: IEEE OUI registry, filtered for surveillance, networking, smart
home, industrial, and consumer IoT manufacturers.
"""

from __future__ import annotations

import re

_MAC_PATTERN = re.compile(
    r"^([0-9a-fA-F]{2})[:\-.]?"
    r"([0-9a-fA-F]{2})[:\-.]?"
    r"([0-9a-fA-F]{2})"
    r"(?:[:\-.]?[0-9a-fA-F]{2}){0,3}$"
)

# {normalized_oui_prefix: manufacturer_name}
# Prefix is uppercase, colon-separated: "AA:BB:CC"
OUI_DATABASE: dict[str, str] = {
    # ── Hikvision ────────────────────────────────────────────────────────
    "C0:56:E3": "Hikvision",
    "44:19:B6": "Hikvision",
    "54:C4:15": "Hikvision",
    "C4:2F:90": "Hikvision",
    "18:68:CB": "Hikvision",
    "BC:AD:28": "Hikvision",
    "28:57:BE": "Hikvision",
    "A4:14:37": "Hikvision",
    "E0:50:8B": "Hikvision",
    "64:A2:F9": "Hikvision",
    # ── Dahua ────────────────────────────────────────────────────────────
    "3C:EF:8C": "Dahua",
    "40:F4:FD": "Dahua",
    "A0:BD:1D": "Dahua",
    "E0:50:8B": "Dahua",
    "E4:24:6C": "Dahua",
    "40:A3:6B": "Dahua",
    "D4:43:A8": "Dahua",
    "AC:B7:E0": "Dahua",
    # ── Axis Communications ──────────────────────────────────────────────
    "00:40:8C": "Axis",
    "AC:CC:8E": "Axis",
    "B8:A4:4F": "Axis",
    "64:A0:E7": "Axis",
    # ── Hanwha / Samsung Techwin ─────────────────────────────────────────
    "00:09:18": "Hanwha",
    "00:16:6C": "Hanwha",
    "28:E3:1F": "Hanwha",
    "F4:E1:1E": "Hanwha",
    # ── Ubiquiti ─────────────────────────────────────────────────────────
    "68:72:51": "Ubiquiti",
    "80:2A:A8": "Ubiquiti",
    "04:18:D6": "Ubiquiti",
    "24:5A:4C": "Ubiquiti",
    "B4:FB:E4": "Ubiquiti",
    "DC:9F:DB": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti",
    "18:E8:29": "Ubiquiti",
    "44:D9:E7": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "E0:63:DA": "Ubiquiti",
    # ── Reolink ──────────────────────────────────────────────────────────
    "EC:71:DB": "Reolink",
    "BC:51:FE": "Reolink",
    # ── TP-Link ──────────────────────────────────────────────────────────
    "54:AF:97": "TP-Link",
    "50:C7:BF": "TP-Link",
    "C0:06:C3": "TP-Link",
    "70:4F:57": "TP-Link",
    "30:B5:C2": "TP-Link",
    "14:CC:20": "TP-Link",
    "98:DA:C4": "TP-Link",
    "A8:42:A1": "TP-Link",
    "EC:08:6B": "TP-Link",
    "B0:4E:26": "TP-Link",
    # ── Netgear ──────────────────────────────────────────────────────────
    "28:80:88": "Netgear",
    "A4:2B:8C": "Netgear",
    "C4:04:15": "Netgear",
    "E0:46:9A": "Netgear",
    "44:94:FC": "Netgear",
    # ── Cisco ────────────────────────────────────────────────────────────
    "00:1E:BD": "Cisco",
    "00:26:0B": "Cisco",
    "58:97:BD": "Cisco",
    "F8:C2:88": "Cisco",
    "00:23:BE": "Cisco Meraki",
    "0C:8D:DB": "Cisco Meraki",
    "AC:17:C8": "Cisco Meraki",
    "E8:26:89": "Cisco Meraki",
    # ── MikroTik ─────────────────────────────────────────────────────────
    "4C:5E:0C": "MikroTik",
    "48:A9:8A": "MikroTik",
    "2C:C8:1B": "MikroTik",
    "B8:69:F4": "MikroTik",
    "D4:CA:6D": "MikroTik",
    "E4:8D:8C": "MikroTik",
    "64:D1:54": "MikroTik",
    # ── Synology ─────────────────────────────────────────────────────────
    "00:11:32": "Synology",
    # ── QNAP ────────────────────────────────────────────────────────────
    "24:5E:BE": "QNAP",
    "00:08:9B": "QNAP",
    # ── Ring (Amazon) ────────────────────────────────────────────────────
    "B0:09:DA": "Ring",
    "34:D2:70": "Ring",
    "50:DC:E7": "Ring",
    # ── Google / Nest ────────────────────────────────────────────────────
    "54:60:09": "Google Nest",
    "18:D6:C7": "Google Nest",
    "F4:F5:D8": "Google Nest",
    "A4:77:33": "Google Nest",
    # ── Amazon Echo ──────────────────────────────────────────────────────
    "CC:F7:35": "Amazon Echo",
    "FC:65:DE": "Amazon Echo",
    "68:54:FD": "Amazon Echo",
    # ── Wyze ─────────────────────────────────────────────────────────────
    "2C:AA:8E": "Wyze",
    "7C:78:B2": "Wyze",
    # ── Xiaomi ───────────────────────────────────────────────────────────
    "78:11:DC": "Xiaomi",
    "64:09:80": "Xiaomi",
    "28:6C:07": "Xiaomi",
    "04:CF:8C": "Xiaomi",
    "50:64:2B": "Xiaomi",
    "7C:49:EB": "Xiaomi",
    "74:23:44": "Xiaomi",
    # ── Tuya / SmartLife ─────────────────────────────────────────────────
    "D8:F1:5B": "Tuya",
    "10:D5:61": "Tuya",
    # ── Shelly ───────────────────────────────────────────────────────────
    "E8:68:E7": "Shelly",
    "3C:61:05": "Shelly",
    # ── Philips Hue ──────────────────────────────────────────────────────
    "00:17:88": "Philips Hue",
    "EC:B5:FA": "Philips Hue",
    # ── Sonos ────────────────────────────────────────────────────────────
    "B8:E9:37": "Sonos",
    "5C:AA:FD": "Sonos",
    "78:28:CA": "Sonos",
    # ── Apple ────────────────────────────────────────────────────────────
    "AC:DE:48": "Apple HomeKit",
    "70:56:81": "Apple HomeKit",
    # ── Aruba ────────────────────────────────────────────────────────────
    "00:0B:86": "Aruba",
    "D8:C7:C8": "Aruba",
    "24:DE:C6": "Aruba",
    # ── Fortinet ─────────────────────────────────────────────────────────
    "00:09:0F": "Fortinet",
    "70:4C:A5": "Fortinet",
    # ── Ruckus ───────────────────────────────────────────────────────────
    "58:B6:33": "Ruckus",
    "C4:01:7C": "Ruckus",
    "00:25:C4": "Ruckus",
    # ── D-Link ───────────────────────────────────────────────────────────
    "28:10:7B": "D-Link",
    "1C:7E:E5": "D-Link",
    "B8:A3:86": "D-Link",
    # ── ASUS ─────────────────────────────────────────────────────────────
    "04:D9:F5": "ASUS",
    "2C:FD:A1": "ASUS",
    "AC:9E:17": "ASUS",
    # ── Canon ────────────────────────────────────────────────────────────
    "00:1E:8F": "Canon",
    "18:0C:AC": "Canon",
    # ── HP Printers ──────────────────────────────────────────────────────
    "3C:D9:2B": "HP",
    "10:60:4B": "HP",
    "C8:CB:B8": "HP",
    # ── Epson ────────────────────────────────────────────────────────────
    "00:26:AB": "Epson",
    "AC:18:26": "Epson",
    # ── Brother ──────────────────────────────────────────────────────────
    "00:80:77": "Brother",
    "30:05:5C": "Brother",
    # ── Zebra ────────────────────────────────────────────────────────────
    "00:A0:F8": "Zebra",
    "AC:3F:A4": "Zebra",
    # ── Siemens ──────────────────────────────────────────────────────────
    "00:0E:8C": "Siemens",
    "4C:69:6E": "Siemens",
    "64:00:6A": "Siemens",
    # ── Schneider Electric ───────────────────────────────────────────────
    "00:80:F4": "Schneider Electric",
    # ── Moxa ─────────────────────────────────────────────────────────────
    "00:90:E8": "Moxa",
    # ── Honeywell ────────────────────────────────────────────────────────
    "00:1A:E8": "Honeywell",
    "54:4A:16": "Honeywell",
    # ── FLIR ─────────────────────────────────────────────────────────────
    "00:40:7F": "FLIR",
    # ── Bosch ────────────────────────────────────────────────────────────
    "00:07:5F": "Bosch",
    "64:B5:C6": "Bosch",
    # ── Pelco ────────────────────────────────────────────────────────────
    "00:30:53": "Pelco",
    # ── Amcrest ──────────────────────────────────────────────────────────
    "9C:8E:CD": "Amcrest",
    # ── Eufy ─────────────────────────────────────────────────────────────
    "98:83:89": "Eufy",
    # ── Arlo ─────────────────────────────────────────────────────────────
    "3C:37:86": "Arlo",
    "20:A6:0C": "Arlo",
    # ── Roku ─────────────────────────────────────────────────────────────
    "B0:A7:37": "Roku",
    "DC:3A:5E": "Roku",
    # ── Espressif (ESP8266/ESP32 — Tasmota, ESPHome, Shelly, Tuya) ─────
    "24:0A:C4": "Espressif",
    "24:6F:28": "Espressif",
    "30:AE:A4": "Espressif",
    "3C:71:BF": "Espressif",
    "A4:CF:12": "Espressif",
    "BC:DD:C2": "Espressif",
    "CC:50:E3": "Espressif",
    "84:CC:A8": "Espressif",
    "EC:FA:BC": "Espressif",
    "AC:67:B2": "Espressif",
}


def lookup_oui(mac_address: str) -> str | None:
    """Look up the manufacturer from a MAC address.

    Accepts MAC addresses in any common format:
    ``AA:BB:CC:DD:EE:FF``, ``AA-BB-CC-DD-EE-FF``,
    ``AA.BB.CC.DD.EE.FF``, ``AABBCCDDEEFF``, or partial (first 3 bytes).

    Returns the manufacturer name, or ``None`` if the OUI is not in the
    embedded database.
    """
    if not mac_address:
        return None

    cleaned = mac_address.strip().upper().replace("-", ":").replace(".", ":")

    # Handle bare hex without separators: "AABBCCDDEEFF" → "AA:BB:CC"
    no_sep = cleaned.replace(":", "")
    if len(no_sep) >= 6 and all(c in "0123456789ABCDEF" for c in no_sep[:6]):
        prefix = f"{no_sep[0:2]}:{no_sep[2:4]}:{no_sep[4:6]}"
        return OUI_DATABASE.get(prefix)

    # Handle already-separated formats
    match = _MAC_PATTERN.match(cleaned)
    if not match:
        return None

    prefix = f"{match.group(1)}:{match.group(2)}:{match.group(3)}"
    return OUI_DATABASE.get(prefix)
