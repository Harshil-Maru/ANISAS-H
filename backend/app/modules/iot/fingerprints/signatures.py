"""Reusable deterministic signature data for IoT fingerprint correlation."""

# These are evidence hints, not final classifications. The vendor engine will
# later combine them with HTTP, RTSP, ONVIF, model, and port observations.
#
# Organized by category for maintainability. Each entry is (signature, vendor)
# where the signature is matched against lowercased text.

# ── Surveillance & Security Cameras ──────────────────────────────────────────
_SURVEILLANCE_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("hikvision", "Hikvision"),
    ("hikvision-webs", "Hikvision"),
    ("hik-connect", "Hikvision"),
    ("isapi", "Hikvision"),
    ("dahua", "Dahua"),
    ("dhip", "Dahua"),
    ("dh-", "Dahua"),
    ("dahua technology", "Dahua"),
    ("axis communications", "Axis"),
    ("axis", "Axis"),
    ("vapix", "Axis"),
    ("hanwha", "Hanwha"),
    ("wisenet", "Hanwha"),
    ("samsung techwin", "Hanwha"),
    ("uniview", "Uniview"),
    ("unv", "Uniview"),
    ("bosch security", "Bosch"),
    ("bosch", "Bosch"),
    ("vivotek", "Vivotek"),
    ("reolink", "Reolink"),
    ("amcrest", "Amcrest"),
    ("lorex", "Lorex"),
    ("swann", "Swann"),
    ("zmodo", "Zmodo"),
    ("foscam", "Foscam"),
    ("wansview", "Wansview"),
    ("avigilon", "Avigilon"),
    ("genetec", "Genetec"),
    ("milestone", "Milestone"),
    ("march networks", "March Networks"),
    ("digital watchdog", "Digital Watchdog"),
    ("geovision", "GeoVision"),
    ("gv-", "GeoVision"),
    ("acti", "ACTi"),
    ("mobotix", "Mobotix"),
    ("arecont", "Arecont Vision"),
    ("pelco", "Pelco"),
    ("sarix", "Pelco"),
    ("honeywell", "Honeywell"),
    ("flir", "FLIR"),
    ("sony", "Sony"),
    ("panasonic", "Panasonic"),
    ("i-pro", "Panasonic"),
    ("lg", "LG"),
    ("samsung", "Samsung"),
    ("cp plus", "CP Plus"),
    ("cpplus", "CP Plus"),
    ("tiandy", "Tiandy"),
    ("sunell", "Sunell"),
    ("milesight", "Milesight"),
    ("xmeye", "XMEye"),
    ("jovision", "Jovision"),
)

# ── Smart Home & Consumer IoT ────────────────────────────────────────────────
_SMART_HOME_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("ring", "Ring"),
    ("ring.com", "Ring"),
    ("nest", "Google Nest"),
    ("google home", "Google Nest"),
    ("chromecast", "Google Nest"),
    ("wyze", "Wyze"),
    ("arlo", "Arlo"),
    ("blink", "Blink"),
    ("eufy", "Eufy"),
    ("anker", "Eufy"),
    ("simplisafe", "SimpliSafe"),
    ("xiaomi", "Xiaomi"),
    ("mi smart", "Xiaomi"),
    ("yeelight", "Xiaomi"),
    ("tuya", "Tuya"),
    ("smartlife", "Tuya"),
    ("shelly", "Shelly"),
    ("sonoff", "Sonoff"),
    ("itead", "Sonoff"),
    ("tasmota", "Tasmota"),
    ("esphome", "ESPHome"),
    ("wemo", "Belkin WeMo"),
    ("belkin", "Belkin WeMo"),
    ("hue", "Philips Hue"),
    ("philips hue", "Philips Hue"),
    ("lifx", "LIFX"),
    ("tp-link kasa", "TP-Link Kasa"),
    ("kasa", "TP-Link Kasa"),
    ("ecobee", "ecobee"),
    ("august", "August"),
    ("yale", "Yale"),
    ("schlage", "Schlage"),
    ("kwikset", "Kwikset"),
    ("roku", "Roku"),
    ("amazon echo", "Amazon Echo"),
    ("alexa", "Amazon Echo"),
    ("homekit", "Apple HomeKit"),
    ("home assistant", "Home Assistant"),
    ("openhab", "openHAB"),
    ("hubitat", "Hubitat"),
    ("smartthings", "SmartThings"),
    ("z-wave", "Z-Wave"),
    ("zigbee", "Zigbee"),
    ("matter", "Matter"),
)

# ── Networking Equipment ─────────────────────────────────────────────────────
_NETWORKING_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("ubiquiti", "Ubiquiti"),
    ("unifi", "Ubiquiti"),
    ("edgeos", "Ubiquiti"),
    ("synology", "Synology"),
    ("qnap", "QNAP"),
    ("mikrotik", "MikroTik"),
    ("routeros", "MikroTik"),
    ("tp-link", "TP-Link"),
    ("tplink", "TP-Link"),
    ("netgear", "Netgear"),
    ("cisco", "Cisco"),
    ("cisco ios", "Cisco"),
    ("meraki", "Cisco Meraki"),
    ("juniper", "Juniper"),
    ("junos", "Juniper"),
    ("aruba", "Aruba"),
    ("arubaos", "Aruba"),
    ("fortinet", "Fortinet"),
    ("fortigate", "Fortinet"),
    ("ruckus", "Ruckus"),
    ("cambium", "Cambium"),
    ("engenius", "EnGenius"),
    ("zyxel", "Zyxel"),
    ("d-link", "D-Link"),
    ("dlink", "D-Link"),
    ("linksys", "Linksys"),
    ("tenda", "Tenda"),
    ("asus rt-", "ASUS"),
    ("asuswrt", "ASUS"),
    ("pfsense", "pfSense"),
    ("opnsense", "OPNsense"),
    ("openwrt", "OpenWrt"),
    ("dd-wrt", "DD-WRT"),
    ("sonicwall", "SonicWall"),
    ("watchguard", "WatchGuard"),
    ("peplink", "Peplink"),
    ("cradlepoint", "Cradlepoint"),
    ("draytek", "DrayTek"),
    ("ruijie", "Ruijie"),
    ("huawei", "Huawei"),
)

# ── Industrial / SCADA ───────────────────────────────────────────────────────
_INDUSTRIAL_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("siemens", "Siemens"),
    ("simatic", "Siemens"),
    ("scalance", "Siemens"),
    ("schneider electric", "Schneider Electric"),
    ("modicon", "Schneider Electric"),
    ("allen-bradley", "Allen-Bradley"),
    ("rockwell", "Allen-Bradley"),
    ("compactlogix", "Allen-Bradley"),
    ("controllogix", "Allen-Bradley"),
    ("abb", "ABB"),
    ("emerson", "Emerson"),
    ("phoenix contact", "Phoenix Contact"),
    ("beckhoff", "Beckhoff"),
    ("omron", "Omron"),
    ("mitsubishi electric", "Mitsubishi Electric"),
    ("wago", "WAGO"),
    ("moxa", "Moxa"),
    ("advantech", "Advantech"),
    ("delta electronics", "Delta Electronics"),
    ("weintek", "Weintek"),
)

# ── Printers & MFPs ─────────────────────────────────────────────────────────
_PRINTER_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("canon", "Canon"),
    ("hewlett-packard", "HP"),
    ("hp laserjet", "HP"),
    ("hp officejet", "HP"),
    ("hp deskjet", "HP"),
    ("hp color", "HP"),
    ("hp pagewide", "HP"),
    ("epson", "Epson"),
    ("brother", "Brother"),
    ("lexmark", "Lexmark"),
    ("xerox", "Xerox"),
    ("phaser", "Xerox"),
    ("ricoh", "Ricoh"),
    ("sharp", "Sharp"),
    ("konica minolta", "Konica Minolta"),
    ("kyocera", "Kyocera"),
    ("dell printer", "Dell"),
    ("samsung printer", "Samsung"),
    ("oki", "OKI"),
    ("zebra", "Zebra"),
)

# ── NAS & Storage ────────────────────────────────────────────────────────────
_STORAGE_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("western digital", "Western Digital"),
    ("wd my cloud", "Western Digital"),
    ("drobo", "Drobo"),
    ("terramaster", "TerraMaster"),
    ("asustor", "ASUSTOR"),
    ("buffalo", "Buffalo"),
    ("linkstation", "Buffalo"),
    ("netapp", "NetApp"),
    ("freenas", "TrueNAS"),
    ("truenas", "TrueNAS"),
    ("unraid", "Unraid"),
)

# Combined banner vendor signatures — single tuple for matching.
BANNER_VENDOR_SIGNATURES: tuple[tuple[str, str], ...] = (
    _SURVEILLANCE_SIGNATURES
    + _SMART_HOME_SIGNATURES
    + _NETWORKING_SIGNATURES
    + _INDUSTRIAL_SIGNATURES
    + _PRINTER_SIGNATURES
    + _STORAGE_SIGNATURES
)


# Port-based vendor hints: {port: (vendor, confidence_weight)}
VENDOR_PORT_HINTS: dict[int, tuple[str, int]] = {
    # Surveillance / DVR / NVR
    37777: ("Dahua", 35),
    8000: ("Hikvision", 10),
    34567: ("XMEye", 40),
    34599: ("XMEye", 35),
    9527: ("Dahua", 30),
    # NAS
    5000: ("Synology", 30),
    5001: ("Synology", 30),
    8080: ("QNAP", 5),
    # Networking
    8291: ("MikroTik", 45),
    8728: ("MikroTik", 40),
    8729: ("MikroTik", 40),
    8443: ("Ubiquiti", 5),
    # Industrial / SCADA
    502: ("Siemens", 10),
    102: ("Siemens", 20),
    44818: ("Allen-Bradley", 35),
    2222: ("Allen-Bradley", 25),
    47808: ("BACnet Device", 15),
    20000: ("DNP3 Device", 15),
    4840: ("OPC-UA Device", 15),
    # Printers
    9100: ("Printer", 10),
    515: ("Printer", 10),
    631: ("Printer", 8),
    # VoIP
    5060: ("VoIP Device", 10),
}


# Path-based vendor hints: (url_path, vendor, confidence_weight)
VENDOR_PATH_HINTS: tuple[tuple[str, str, int], ...] = (
    # Hikvision
    ("/ISAPI/", "Hikvision", 35),
    ("/doc/page/login.asp", "Hikvision", 25),
    ("/SDK/", "Hikvision", 30),
    ("/PSIA/", "Hikvision", 25),
    # Dahua
    ("/cgi-bin/magicBox.cgi", "Dahua", 35),
    ("/RPC2", "Dahua", 30),
    # Axis
    ("/axis-cgi/", "Axis", 40),
    ("/vapix/", "Axis", 35),
    ("/view/viewer_index.shtml", "Axis", 30),
    # Hanwha / Wisenet
    ("/stw-cgi/", "Hanwha", 35),
    # Vivotek
    ("/cgi-bin/viewer/video.jpg", "Vivotek", 30),
    # Ubiquiti
    ("/api/2.0/", "Ubiquiti", 25),
    ("/inform", "Ubiquiti", 30),
    # Synology
    ("/webapi/", "Synology", 25),
    # QNAP
    ("/cgi-bin/authLogin.cgi", "QNAP", 30),
)


HTTP_TECHNOLOGY_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("nginx", "nginx"),
    ("apache", "Apache HTTP Server"),
    ("microsoft-iis", "Microsoft IIS"),
    ("caddy", "Caddy"),
    ("express", "Express"),
    ("node.js", "Node.js"),
    ("nodejs", "Node.js"),
    ("php", "PHP"),
    ("asp.net", "ASP.NET"),
    ("wordpress", "WordPress"),
    ("react", "React"),
    ("angular", "Angular"),
    ("vue.js", "Vue.js"),
    ("jquery", "jQuery"),
    ("bootstrap", "Bootstrap"),
    ("tomcat", "Apache Tomcat"),
    ("lighttpd", "lighttpd"),
    ("openresty", "OpenResty"),
    ("gunicorn", "Gunicorn"),
    ("uvicorn", "Uvicorn"),
    ("flask", "Flask"),
    ("django", "Django"),
    ("spring", "Spring Framework"),
    ("ruby on rails", "Ruby on Rails"),
    ("next.js", "Next.js"),
    ("nuxt", "Nuxt.js"),
)


SERVICE_PRODUCT_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    ("openssh", "SSH", "OpenSSH"),
    ("dropbear", "SSH", "Dropbear SSH"),
    ("vsftpd", "FTP", "vsFTPd"),
    ("proftpd", "FTP", "ProFTPD"),
    ("filezilla server", "FTP", "FileZilla Server"),
    ("pure-ftpd", "FTP", "Pure-FTPd"),
    ("postfix", "SMTP", "Postfix"),
    ("exim", "SMTP", "Exim"),
    ("sendmail", "SMTP", "Sendmail"),
    ("nginx", "HTTP", "nginx"),
    ("apache", "HTTP", "Apache HTTP Server"),
    ("microsoft-iis", "HTTP", "Microsoft IIS"),
    ("caddy", "HTTP", "Caddy"),
    ("lighttpd", "HTTP", "lighttpd"),
    ("openresty", "HTTP", "OpenResty"),
    ("mini_httpd", "HTTP", "mini_httpd"),
    ("boa", "HTTP", "Boa"),
    ("goahead", "HTTP", "GoAhead"),
    ("mongoose", "HTTP", "Mongoose"),
    ("micro_httpd", "HTTP", "micro_httpd"),
    ("thttpd", "HTTP", "thttpd"),
    ("uhttpd", "HTTP", "uHTTPd"),
    ("dovecot", "IMAP", "Dovecot"),
    ("courier", "IMAP", "Courier"),
    ("cyrus", "IMAP", "Cyrus IMAP"),
    ("asterisk", "SIP", "Asterisk PBX"),
    ("freeswitch", "SIP", "FreeSWITCH"),
    ("cups", "IPP", "CUPS"),
)


def match_vendor_signatures(text: str) -> tuple[str, ...]:
    """Return vendors explicitly supported by normalized textual evidence."""
    normalized = text.lower()
    return tuple(
        sorted(
            {
                vendor
                for signature, vendor in BANNER_VENDOR_SIGNATURES
                if signature in normalized
            }
        )
    )
