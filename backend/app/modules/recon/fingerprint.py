"""
modules/recon/fingerprint.py

Device fingerprinting and service identification engine for Module 2.

Responsibilities:
  - Classify each discovered host into a ``DeviceCategory``.
  - Infer the operating system from TTL, banner, and probe characteristics.
  - Identify services running on open ports via banner analysis.
  - Produce confidence-scored ``Device`` and ``Service`` models.

Fingerprinting methods (in order of reliability):
  1. TTL-based OS family inference   — fast, requires only one probe response.
  2. Banner grabbing                 — medium speed, service-level accuracy.
  3. HTTP header analysis            — web server identification.
  4. nmap integration (optional)     — high accuracy, requires nmap binary.

Design:
  - Pure analysis layer — no network calls inside fingerprint functions.
  - ``fingerprint_host()`` accepts pre-collected banners and TTL from
    discovery output + banner results from ``client.py``.
  - Port scanning is performed by ``scan_ports()`` which wraps client.py.
  - Confidence scoring is additive: each evidence source contributes a weight.

Security note:
  Fingerprinting uses straightforward banner grabbing and TTL analysis.
  No TCP/IP stack manipulation or crafted malformed packets are used.
"""

from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Tuple

from app.core.config import settings
from app.modules.recon.models import (
    Device,
    DeviceCategory,
    Host,
    OperatingSystem,
    Port,
    PortState,
    Service,
)
from app.modules.recon.client import (
    grab_banner,
    tcp_probe,
    port_to_service_name,
)
from app.modules.recon.validators import parse_port_list
from app.modules.recon.exceptions import FingerprintError, ServiceEnumError

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# TTL → OS mapping
# ---------------------------------------------------------------------------

#: Ordered list of (max_ttl, os_family, os_name, confidence) tuples.
#: Lower TTL bands are matched first.
_TTL_OS_MAP: List[Tuple[int, str, str, float]] = [
    (64,  "Linux",   "Linux/Unix",     0.55),
    (65,  "Linux",   "Linux",          0.50),
    (128, "Windows", "Microsoft Windows", 0.60),
    (129, "Windows", "Windows",        0.45),
    (255, "Network", "Cisco IOS / Network Device", 0.65),
    (256, "Network", "Network Device", 0.45),
]


def infer_os_from_ttl(ttl: int) -> Optional[OperatingSystem]:
    """
    Infer the OS family from a raw observed TTL value.

    TTL heuristic:
    - Initial TTL 64  → Linux / Unix / macOS / iOS / Android
    - Initial TTL 128 → Microsoft Windows (all versions)
    - Initial TTL 255 → Cisco IOS, BSD routers, some embedded devices

    The observed TTL may be lower than the initial value due to routing hops;
    we classify by finding the smallest ``max_ttl`` that is ≥ the observed value.

    Args:
        ttl: Observed TTL integer from a probe response.

    Returns:
        ``OperatingSystem`` model, or ``None`` if TTL is 0 or negative.
    """
    if ttl <= 0:
        return None

    for max_ttl, family, name, confidence in _TTL_OS_MAP:
        if ttl <= max_ttl:
            return OperatingSystem(
                family=family,
                name=name,
                confidence=confidence,
                detection_method="ttl",
                raw_ttl=ttl,
            )

    # TTL > 255 — unusual, treat as network device
    return OperatingSystem(
        family="Network",
        name="Network Device",
        confidence=0.30,
        detection_method="ttl",
        raw_ttl=ttl,
    )


# ---------------------------------------------------------------------------
# Banner → service + OS mapping
# ---------------------------------------------------------------------------

#: Extended (regex_pattern, service_name, os_hint, confidence_boost) tuples.
_BANNER_SERVICE_PATTERNS: List[Tuple[str, str, Optional[str], float]] = [
    # SSH
    (r"SSH-2\.0-OpenSSH",      "ssh",   "Linux", 0.30),
    (r"SSH-2\.0-",             "ssh",   None,    0.20),
    (r"SSH-1\.",               "ssh",   None,    0.15),
    # HTTP
    (r"HTTP/1\.[01]",          "http",  None,    0.20),
    (r"Server:\s*Apache",      "http",  "Linux", 0.30),
    (r"Server:\s*nginx",       "http",  "Linux", 0.30),
    (r"Server:\s*Microsoft-IIS", "http", "Windows", 0.35),
    (r"Server:\s*LiteSpeed",   "http",  "Linux", 0.25),
    # FTP
    (r"220.*FTP",              "ftp",   None,    0.20),
    (r"220.*FileZilla",        "ftp",   "Windows", 0.30),
    (r"220.*vsftpd",           "ftp",   "Linux", 0.30),
    (r"220.*ProFTPD",          "ftp",   "Linux", 0.25),
    # SMTP / Mail
    (r"220.*SMTP",             "smtp",  None,    0.20),
    (r"220.*Postfix",          "smtp",  "Linux", 0.30),
    (r"220.*Exim",             "smtp",  "Linux", 0.30),
    (r"220.*Microsoft ESMTP",  "smtp",  "Windows", 0.35),
    # Telnet / network devices
    (r"User Access Verification", "telnet", "Network", 0.35),
    (r"Cisco",                 "telnet", "Network", 0.35),
    # MySQL / MariaDB / Postgres
    (r"mysql_native_password", "mysql", None,    0.40),
    (r"MariaDB",               "mysql", "Linux", 0.40),
    (r"PostgreSQL",            "postgresql", "Linux", 0.40),
    # RDP
    (r"\x03\x00\x00",         "rdp",   "Windows", 0.35),
    # VNC
    (r"RFB 00",               "vnc",   None,    0.35),
]

#: Extended patterns for device category inference from banner text.
_BANNER_CATEGORY_PATTERNS: List[Tuple[str, DeviceCategory]] = [
    (r"cisco|juniper|huawei|mikrotik|extreme networks", DeviceCategory.ROUTER),
    (r"hp procurve|catalyst|arista|dell powerconnect",  DeviceCategory.SWITCH),
    (r"palo alto|fortinet|checkpoint|sophos|asa",        DeviceCategory.FIREWALL),
    (r"synology|qnap|freenas|truenas|nas",              DeviceCategory.NAS),
    (r"jetdirect|printer|cups",                          DeviceCategory.PRINTER),
    (r"camera|axis|hikvision|dahua|onvif",              DeviceCategory.CAMERA),
    (r"vmware|esxi|hyper-v|proxmox|kvm",               DeviceCategory.HYPERVISOR),
    (r"named|bind|unbound|dnsmasq",                      DeviceCategory.DNS_SERVER),
    (r"postfix|exim|sendmail|exchange",                  DeviceCategory.MAIL_SERVER),
    (r"apache|nginx|litespeed",                          DeviceCategory.WEB_SERVER),
    (r"squid|haproxy|envoy|traefik",                     DeviceCategory.PROXY),
    (r"tomcat|gunicorn|uwsgi|jboss|wildfly",             DeviceCategory.APP_SERVER),
    (r"windows|microsoft",                               DeviceCategory.WINDOWS),
    (r"linux|ubuntu|debian|centos|fedora|arch|alpine",  DeviceCategory.LINUX),
    (r"freebsd|openbsd|netbsd",                         DeviceCategory.BSD),
]


def _analyze_banner(
    banner: str,
    port: int,
) -> Tuple[Optional[str], Optional[str], Optional[DeviceCategory], float]:
    """
    Extract service name, OS hint, and device category from a banner string.

    Args:
        banner: Raw banner text from banner grabbing.
        port:   Port the banner was collected from (used for context).

    Returns:
        Tuple of ``(service_name, os_hint, device_category, confidence_boost)``.
        Any element may be ``None`` if not determinable.
    """
    service_name: Optional[str] = port_to_service_name(port)
    os_hint: Optional[str] = None
    category: Optional[DeviceCategory] = None
    confidence_boost: float = 0.0

    banner_lower = banner.lower()

    # ── Service + OS hints ────────────────────────────────────────────────────
    # Iterate all patterns and keep the highest-confidence match.
    # This ensures that a specific pattern like "Server: Apache" wins over
    # the generic "HTTP/1.1" match even when both appear in the banner.
    best_conf: float = 0.0
    best_svc: Optional[str] = None
    best_os: Optional[str] = None

    for pattern, svc, os_h, conf in _BANNER_SERVICE_PATTERNS:
        if re.search(pattern, banner, re.IGNORECASE):
            if conf > best_conf:
                best_conf = conf
                best_svc = svc
                best_os = os_h

    if best_svc is not None:
        service_name = best_svc
        os_hint = best_os
        confidence_boost = best_conf

    # ── Device category hints ─────────────────────────────────────────────────
    for pattern, cat in _BANNER_CATEGORY_PATTERNS:
        if re.search(pattern, banner_lower):
            category = cat
            break

    return service_name, os_hint, category, confidence_boost


# ---------------------------------------------------------------------------
# Port scanning
# ---------------------------------------------------------------------------


def scan_ports(
    host: Host,
    ports: Optional[List[int]] = None,
    max_workers: int = settings.RECON_MAX_WORKERS,
    port_timeout: float = settings.RECON_PORT_TIMEOUT_S,
) -> Tuple[List[Port], Dict[str, str]]:
    """
    Scan a list of TCP ports on a host and collect banners from open ports.

    Args:
        host:         The target ``Host`` model (must have ``is_reachable=True``).
        ports:        Port numbers to scan. Defaults to ``settings.RECON_DEFAULT_PORTS``.
        max_workers:  Concurrent probe threads.
        port_timeout: Per-port TCP timeout.

    Returns:
        Tuple ``(port_results, banners)`` where:
        - ``port_results``: List of ``Port`` models.
        - ``banners``:      Dict mapping port-number-string to raw banner text.

    Raises:
        ServiceEnumError: If the port list cannot be parsed.
    """
    if not host.is_reachable:
        logger.debug("scan_ports: skipping unreachable host %s", host.ip)
        return [], {}

    if ports is None:
        try:
            ports = parse_port_list(settings.RECON_DEFAULT_PORTS)
        except Exception as exc:
            raise ServiceEnumError(
                f"Failed to parse default port list: {exc}",
                context={"host": host.ip},
            ) from exc

    port_results: List[Port] = []
    banners: Dict[str, str] = {}

    def _probe(port: int) -> Tuple[int, bool, Optional[str]]:
        is_open, _ = tcp_probe(host.ip, port, timeout=port_timeout)
        banner: Optional[str] = None
        if is_open:
            banner = grab_banner(host.ip, port, timeout=port_timeout)
        return port, is_open, banner

    with ThreadPoolExecutor(max_workers=min(max_workers, len(ports))) as executor:
        futures = {executor.submit(_probe, p): p for p in ports}
        for future in as_completed(futures):
            try:
                port_num, is_open, banner = future.result()
                state = PortState.OPEN if is_open else PortState.CLOSED
                port_results.append(
                    Port(port_number=port_num, state=state, protocol="tcp")
                )
                if banner:
                    banners[str(port_num)] = banner
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "scan_ports: probe failed for %s:%d — %s",
                    host.ip,
                    futures[future],
                    exc,
                )

    open_count = sum(1 for p in port_results if p.state == PortState.OPEN)
    logger.info(
        "scan_ports: %s — %d open / %d scanned",
        host.ip,
        open_count,
        len(port_results),
    )
    return port_results, banners


# ---------------------------------------------------------------------------
# Service identification
# ---------------------------------------------------------------------------


def identify_services(
    host_ip: str,
    port_results: List[Port],
    banners: Dict[str, str],
) -> List[Service]:
    """
    Build ``Service`` models for all open ports on a host.

    Combines well-known port names (from ``client.WELL_KNOWN_PORTS``) with
    banner analysis to produce named, versioned service entries.

    Args:
        host_ip:      Host IP address string.
        port_results: List of ``Port`` models from ``scan_ports()``.
        banners:      Dict of port-string → banner text.

    Returns:
        List of ``Service`` models for open ports only.
    """
    services: List[Service] = []

    for port in port_results:
        if port.state != PortState.OPEN:
            continue

        port_str = str(port.port_number)
        banner = banners.get(port_str)

        name: Optional[str] = port_to_service_name(port.port_number)
        version: Optional[str] = None
        confidence: float = 0.20 if name else 0.05

        if banner:
            svc_name, _, _, conf_boost = _analyze_banner(banner, port.port_number)
            if svc_name:
                name = svc_name
            confidence = min(1.0, confidence + conf_boost)

            # Attempt version extraction for SSH
            ssh_match = re.search(r"SSH-\d+\.\d+-([^\s\r\n]+)", banner)
            if ssh_match:
                version = ssh_match.group(1)

            # HTTP server header version
            server_match = re.search(r"Server:\s*([^\r\n]+)", banner, re.IGNORECASE)
            if server_match:
                version = server_match.group(1).strip()[:80]

        services.append(
            Service(
                port_number=port.port_number,
                name=name,
                version=version,
                banner=banner[:settings.RECON_BANNER_MAX_BYTES] if banner else None,
                confidence=round(confidence, 2),
                host_ip=host_ip,
            )
        )

    return services


# ---------------------------------------------------------------------------
# Device fingerprinting
# ---------------------------------------------------------------------------


def infer_vendor(host: Host, banners: Dict[str, str], category: DeviceCategory) -> Tuple[Optional[str], List[str]]:
    """Infer device vendor from rDNS, banners, ASN organization, and MAC OUI."""
    vendor_signals: List[str] = []
    vendor: Optional[str] = host.vendor

    if vendor:
        vendor_signals.append(f"MAC OUI Vendor: {vendor}")

    # Reverse DNS
    hname = (host.hostname or host.reverse_dns or "").lower()
    if hname:
        if "cisco" in hname:
            vendor = vendor or "Cisco Systems"
            vendor_signals.append(f"rDNS '{hname}' matched Cisco")
        elif "juniper" in hname:
            vendor = vendor or "Juniper Networks"
            vendor_signals.append(f"rDNS '{hname}' matched Juniper")
        elif "mikrotik" in hname:
            vendor = vendor or "MikroTik"
            vendor_signals.append(f"rDNS '{hname}' matched MikroTik")
        elif "synology" in hname:
            vendor = vendor or "Synology"
            vendor_signals.append(f"rDNS '{hname}' matched Synology")
        elif "aws" in hname or "amazon" in hname:
            vendor = vendor or "Amazon Web Services"
            vendor_signals.append(f"rDNS '{hname}' matched AWS")
        elif "google" in hname or "1e100" in hname:
            vendor = vendor or "Google LLC"
            vendor_signals.append(f"rDNS '{hname}' matched Google")
        elif "azure" in hname or "microsoft" in hname:
            vendor = vendor or "Microsoft Corporation"
            vendor_signals.append(f"rDNS '{hname}' matched Microsoft")

    # Banners
    for port, banner in banners.items():
        b_lower = banner.lower()
        if "cisco" in b_lower:
            vendor = vendor or "Cisco Systems"
            vendor_signals.append(f"Port {port} banner matched Cisco")
        elif "microsoft" in b_lower or "iis" in b_lower:
            vendor = vendor or "Microsoft Corporation"
            vendor_signals.append(f"Port {port} banner matched Microsoft")
        elif "fortinet" in b_lower or "fortigate" in b_lower:
            vendor = vendor or "Fortinet"
            vendor_signals.append(f"Port {port} banner matched Fortinet")
        elif "palo alto" in b_lower:
            vendor = vendor or "Palo Alto Networks"
            vendor_signals.append(f"Port {port} banner matched Palo Alto")

    # Organization / ASN
    if not vendor and host.organization:
        org_lower = host.organization.lower()
        if any(k in org_lower for k in ["amazon", "aws", "google", "microsoft", "cisco", "oracle", "cloudflare", "digitalocean", "hetzner"]):
            vendor = host.organization
            vendor_signals.append(f"ASN Organisation matched '{host.organization}'")

    return vendor, vendor_signals


def fingerprint_device(
    host: Host,
    port_results: List[Port],
    banners: Dict[str, str],
) -> Device:
    """
    Build a full ``Device`` profile for a discovered host.

    Aggregates evidence from:
    1. TTL-based OS inference.
    2. Banner analysis across all open ports.
    3. Port signature patterns and service combinations.
    4. Reverse DNS and Vendor hints.

    Args:
        host:         The ``Host`` model from discovery.
        port_results: Port scan results from ``scan_ports()``.
        banners:      Banner dict from ``scan_ports()``.

    Returns:
        ``Device`` model with OS, category, vendor, confidence, and evidence.
    """
    os_result: Optional[OperatingSystem] = None
    category: DeviceCategory = DeviceCategory.UNKNOWN
    confidence: float = 0.0
    evidence: List[str] = []

    open_ports = {p.port_number for p in port_results if p.state == PortState.OPEN}
    if open_ports:
        evidence.append(f"Open TCP ports: {sorted(list(open_ports))}")

    # ── Banner-based OS + category inference ─────────────────────────────────
    os_hints: Dict[str, float] = {}      # os_family → cumulative confidence
    category_hints: Dict[DeviceCategory, float] = {}

    for port_str, banner in banners.items():
        port_num = int(port_str) if port_str.isdigit() else 0
        _, os_hint, cat_hint, conf_boost = _analyze_banner(banner, port_num)
        if os_hint:
            os_hints[os_hint] = os_hints.get(os_hint, 0.0) + conf_boost
            evidence.append(f"Port {port_str} banner OS signal: '{os_hint}'")
        if cat_hint:
            category_hints[cat_hint] = category_hints.get(cat_hint, 0.0) + conf_boost
            evidence.append(f"Port {port_str} banner category signal: '{cat_hint.value}'")

    # ── Port signature & service combination → category ──────────────────────
    _port_category_map: Dict[int, DeviceCategory] = {
        3389: DeviceCategory.WINDOWS,   # RDP
        445:  DeviceCategory.WINDOWS,   # SMB
        139:  DeviceCategory.WINDOWS,   # NetBIOS
        53:   DeviceCategory.DNS_SERVER, # DNS
        25:   DeviceCategory.MAIL_SERVER,# SMTP
        587:  DeviceCategory.MAIL_SERVER,
        80:   DeviceCategory.WEB_SERVER, # HTTP
        443:  DeviceCategory.WEB_SERVER, # HTTPS
        8080: DeviceCategory.WEB_SERVER,
        9100: DeviceCategory.PRINTER,   # JetDirect
    }
    for port_num, cat in _port_category_map.items():
        if port_num in open_ports:
            category_hints[cat] = category_hints.get(cat, 0.0) + 0.25
            evidence.append(f"Port signature {port_num} matched '{cat.value}'")

    # ── Resolve best OS ───────────────────────────────────────────────────────
    if os_hints:
        best_os_family = max(os_hints, key=lambda k: os_hints[k])
        os_confidence = min(os_hints[best_os_family], 1.0)
        os_result = OperatingSystem(
            family=best_os_family,
            name=best_os_family,
            confidence=round(os_confidence, 2),
            detection_method="banner",
        )
        confidence = max(confidence, os_confidence)

    # ── Resolve best category ─────────────────────────────────────────────────
    if category_hints:
        category = max(category_hints, key=lambda k: category_hints[k])
        confidence = max(confidence, min(category_hints[category], 1.0))

    # ── Map OS family → DeviceCategory if no category from banners ────────────
    if category == DeviceCategory.UNKNOWN and os_result:
        _family_to_category = {
            "Windows": DeviceCategory.WINDOWS,
            "Linux":   DeviceCategory.LINUX,
            "BSD":     DeviceCategory.BSD,
            "Network": DeviceCategory.ROUTER,
        }
        category = _family_to_category.get(os_result.family, DeviceCategory.UNKNOWN)

    # ── Vendor Detection Engine ────────────────────────────────────────────────
    vendor, vendor_evidence = infer_vendor(host, banners, category)
    evidence.extend(vendor_evidence)

    # ── Ensure confidence is never 0 if evidence exists ───────────────────────
    if evidence and confidence == 0.0:
        confidence = 0.25
    elif host.is_reachable and confidence == 0.0:
        confidence = 0.10

    return Device(
        ip=host.ip,
        category=category,
        operating_system=os_result,
        vendor=vendor,
        hostname=host.hostname,
        raw_ttl=None,
        banner_snippets={
            k: v[:200] for k, v in banners.items()
        },
        fingerprint_confidence=round(confidence, 2),
        evidence=evidence,
    )


# ---------------------------------------------------------------------------
# Batch fingerprinting
# ---------------------------------------------------------------------------


def fingerprint_hosts(
    hosts: List[Host],
    max_workers: Optional[int] = None,
    port_timeout: float = settings.RECON_PORT_TIMEOUT_S,
    ports: Optional[List[int]] = None,
) -> Tuple[List[Device], Dict[str, List[Port]], Dict[str, List[Service]]]:
    """
    Run port scanning + fingerprinting for every reachable host in parallel.

    Args:
        hosts:       Reachable ``Host`` models from discovery.
        max_workers: Thread pool concurrency limit.
        port_timeout: Per-port timeout.
        ports:        Optional explicit list of TCP port numbers to scan.

    Returns:
        Tuple ``(devices, ports_map, services_map)`` where:
        - ``devices``:      One ``Device`` per host.
        - ``ports_map``:    Dict host_ip → List[Port].
        - ``services_map``: Dict host_ip → List[Service].
    """
    reachable = [h for h in hosts if h.is_reachable]
    if not reachable:
        logger.info("fingerprint_hosts: no reachable hosts to fingerprint")
        return [], {}, {}

    devices: List[Device] = []
    ports_map: Dict[str, List[Port]] = {}
    services_map: Dict[str, List[Service]] = {}

    workers_to_use = max_workers if max_workers is not None else min(100, max(10, len(reachable) * 2))

    logger.info("fingerprint_hosts: fingerprinting %d hosts concurrently with %d workers", len(reachable), workers_to_use)

    def _process_single_host(host: Host) -> Tuple[str, Device, List[Port], List[Service]]:
        port_results, banners = scan_ports(
            host,
            ports=ports,
            max_workers=5,
            port_timeout=port_timeout,
        )
        services = identify_services(host.ip, port_results, banners)
        device = fingerprint_device(host, port_results, banners)
        return host.ip, device, port_results, services

    with ThreadPoolExecutor(max_workers=workers_to_use) as executor:
        futures = {executor.submit(_process_single_host, h): h for h in reachable}
        for future in as_completed(futures):
            host = futures[future]
            try:
                ip, device, port_results, services = future.result()
                ports_map[ip] = port_results
                services_map[ip] = services
                devices.append(device)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "fingerprint_hosts: failed for %s — %s", host.ip, exc
                )
                ports_map[host.ip] = []
                services_map[host.ip] = []
                devices.append(
                    Device(
                        ip=host.ip,
                        category=DeviceCategory.UNKNOWN,
                        fingerprint_confidence=0.0,
                    )
                )

    logger.info(
        "fingerprint_hosts: completed — %d devices fingerprinted",
        len(devices),
    )
    return devices, ports_map, services_map
