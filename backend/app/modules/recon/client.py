"""
modules/recon/client.py

Low-level network client utilities for Module 2.

Responsibilities:
  - TCP port probing (connect-scan, no raw sockets required).
  - Banner grabbing over TCP for service identification.
  - ICMP-style host reachability check via subprocess ping.
  - All operations are time-bounded and raise no unhandled exceptions.

Design:
  - Pure stdlib: ``socket``, ``subprocess``, ``select``.
  - No elevated privileges required (connect-scan only).
  - Every function returns a result tuple instead of raising on failure,
    so the calling layer can accumulate partial results safely.

Security note:
  These utilities implement straightforward, detectable scanning suitable
  for authorised lab assessments only. No evasion or obfuscation is applied.
"""

from __future__ import annotations

import platform
import socket
import subprocess
import time
from typing import Optional, Tuple

from app.core.config import settings
from app.core.logger import get_logger
from app.modules.recon.exceptions import ReconError

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# TCP port probe
# ---------------------------------------------------------------------------


def tcp_probe(
    host: str,
    port: int,
    timeout: float = settings.RECON_PORT_TIMEOUT_S,
) -> Tuple[bool, Optional[float]]:
    """
    Attempt a TCP connect to ``host:port``.

    This is a full TCP handshake (SYN → SYN-ACK → ACK → RST).
    No raw socket or half-open technique is used.

    Args:
        host:    Target hostname or IP address.
        port:    Target TCP port (1–65535).
        timeout: Connect timeout in seconds.

    Returns:
        Tuple ``(is_open, latency_ms)``:
        - ``is_open`` — True if the TCP handshake succeeded.
        - ``latency_ms`` — Round-trip time in milliseconds, or None on failure.
    """
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            latency = (time.monotonic() - start) * 1000.0
            logger.debug("tcp_probe: %s:%d OPEN (%.1f ms)", host, port, latency)
            return True, round(latency, 2)
    except (OSError, socket.timeout):
        return False, None


# ---------------------------------------------------------------------------
# Banner grabbing
# ---------------------------------------------------------------------------


def normalize_banner(banner: str) -> str:
    """
    Clean and normalize raw banner text by removing non-printable characters,
    stripping excessive whitespace, and standardising line endings.
    """
    if not banner:
        return ""
    # Filter out control characters except newline and tab
    clean = "".join(ch if (32 <= ord(ch) <= 126 or ch in "\n\r\t") else " " for ch in banner)
    # Standardise line breaks and strip leading/trailing spaces
    lines = [line.strip() for line in clean.replace("\r\n", "\n").split("\n") if line.strip()]
    return " | ".join(lines)


def grab_banner(
    host: str,
    port: int,
    timeout: float = settings.RECON_PORT_TIMEOUT_S,
    max_bytes: int = settings.RECON_BANNER_MAX_BYTES,
) -> Optional[str]:
    """
    Connect to ``host:port`` and read the initial service banner.

    Supports protocol-tailored probes for HTTP, HTTPS, SSH, SMTP, FTP,
    DNS, RTSP, and Telnet services.

    Args:
        host:      Target hostname or IP address.
        port:      TCP port to connect to.
        timeout:   Socket timeout in seconds.
        max_bytes: Maximum bytes to read from the banner.

    Returns:
        Normalized banner string, or ``None`` if no banner received.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)

            # Protocol-tailored probe strings
            if port in (80, 443, 8000, 8080, 8443, 8888, 3000):
                sock.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ANISAS/1.1\r\nConnection: close\r\n\r\n".encode())
            elif port == 554:  # RTSP
                sock.sendall(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: ANISAS/1.1\r\n\r\n")
            elif port in (25, 587):  # SMTP
                # Read greeting first, then send EHLO if needed
                try:
                    greeting = sock.recv(max_bytes)
                    if greeting:
                        sock.sendall(b"EHLO anisas.local\r\n")
                except Exception:
                    pass
            elif port in (21, 22, 110, 143, 993, 995, 23):
                # Immediate greeting protocol (SSH/FTP/POP3/IMAP/Telnet) — do not send payload immediately
                pass
            else:
                # Generic fallback probe
                sock.sendall(b"\r\n")

            raw = sock.recv(max_bytes)
            if not raw:
                return None

            raw_text = raw.decode("utf-8", errors="replace")
            banner = normalize_banner(raw_text)
            logger.debug("grab_banner: %s:%d → %r", host, port, banner[:80])
            return banner[:max_bytes] if len(banner) > max_bytes else banner

    except (OSError, socket.timeout, UnicodeDecodeError):
        return None


# ---------------------------------------------------------------------------
# ICMP reachability check (ping)
# ---------------------------------------------------------------------------


def ping_host(
    host: str,
    timeout: float = settings.RECON_HOST_TIMEOUT_S,
    count: int = 1,
) -> Tuple[bool, Optional[float]]:
    """
    Check host reachability using the OS ``ping`` command.

    Uses ``subprocess`` to invoke the system ping utility; no raw sockets
    or elevated privileges are required.

    Platform detection:
    - Windows: ``ping -n {count} -w {timeout_ms} {host}``
    - Linux/macOS: ``ping -c {count} -W {timeout_s} {host}``

    Args:
        host:    Target hostname or IP address.
        timeout: Ping timeout in seconds.
        count:   Number of ICMP echo packets to send.

    Returns:
        Tuple ``(is_reachable, latency_ms)``:
        - ``is_reachable`` — True if ping returned exit code 0.
        - ``latency_ms`` — Parsed average RTT in milliseconds, or None.
    """
    is_windows = platform.system().lower() == "windows"
    timeout_ms = int(timeout * 1000)

    if is_windows:
        cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), host]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(int(timeout)), host]

    try:
        start = time.monotonic()
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout + 2,  # extra buffer for subprocess overhead
        )
        elapsed = (time.monotonic() - start) * 1000.0
        is_reachable = result.returncode == 0
        latency = round(elapsed, 2) if is_reachable else None
        logger.debug(
            "ping_host: %s → %s (%.1f ms)",
            host,
            "UP" if is_reachable else "DOWN",
            elapsed,
        )
        return is_reachable, latency

    except subprocess.TimeoutExpired:
        logger.debug("ping_host: %s timed out", host)
        return False, None
    except (OSError, FileNotFoundError) as exc:
        logger.warning("ping_host: ping binary unavailable — %s", exc)
        return False, None


# ---------------------------------------------------------------------------
# TCP fallback reachability check
# ---------------------------------------------------------------------------

# Common ports used as ICMP alternatives when ping is blocked (streamlined for high-speed discovery)
_FALLBACK_PORTS: Tuple[int, ...] = (80, 443, 53)


def tcp_reachability_check(
    host: str,
    timeout: float = settings.RECON_HOST_TIMEOUT_S,
) -> Tuple[bool, Optional[float]]:
    """
    Determine host reachability by probing a set of common TCP ports.

    Used as a fallback when ICMP is filtered or ping is unavailable.
    Returns ``True`` as soon as any port responds.

    Args:
        host:    Target hostname or IP address.
        timeout: Per-port connect timeout.

    Returns:
        Tuple ``(is_reachable, latency_ms)`` — same semantics as
        ``ping_host()``.
    """
    for port in _FALLBACK_PORTS:
        open_, latency = tcp_probe(host, port, timeout=timeout)
        if open_:
            logger.debug(
                "tcp_reachability_check: %s reachable via port %d (%.1f ms)",
                host,
                port,
                latency or 0.0,
            )
            return True, latency
    return False, None


# ---------------------------------------------------------------------------
# Hostname resolution
# ---------------------------------------------------------------------------


def resolve_hostname(ip: str) -> Optional[str]:
    """
    Perform a reverse DNS lookup for an IP address.

    Args:
        ip: IPv4 or IPv6 address string.

    Returns:
        Resolved hostname string, or ``None`` if lookup fails.
    """
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return None


# ---------------------------------------------------------------------------
# Well-known port→service mapping
# ---------------------------------------------------------------------------

#: Lightweight mapping of port number to common service name.
#: Extended at runtime by banner analysis in fingerprint.py.
WELL_KNOWN_PORTS: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "smb",
    993: "imaps",
    995: "pop3s",
    1723: "pptp",
    3306: "mysql",
    3389: "rdp",
    5900: "vnc",
    8080: "http-alt",
    8443: "https-alt",
    8888: "http-alt",
}


def port_to_service_name(port: int) -> Optional[str]:
    """
    Map a port number to a well-known service name.

    Args:
        port: TCP port number.

    Returns:
        Service name string, or ``None`` if not in the well-known table.
    """
    return WELL_KNOWN_PORTS.get(port)
