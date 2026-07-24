"""
modules/recon/discovery.py

Host discovery engine for Module 2.

Responsibilities:
  - Enumerate candidate host IPs within each authorised target subnet.
  - Probe each candidate with ICMP ping (primary) and TCP fallback (secondary).
  - Resolve hostnames via reverse DNS where possible.
  - Collect latency measurements for topology weighting.
  - Return structured ``Host`` objects for every reachable address.

Design:
  - Uses ``concurrent.futures.ThreadPoolExecutor`` for parallel scanning.
  - Worker count and timeouts are driven by ``settings``.
  - ICMP filtering is handled gracefully: falls through to TCP fallback.
  - IPv6 host enumeration is supported but limited by ``RECON_MAX_HOSTS_PER_SUBNET``.
  - No host results are silently dropped — all unreachable addresses are
    recorded with ``is_reachable=False`` if ``include_unreachable=True``.

Security note:
  All probing is straightforward connect-scan / ICMP. No stealth, fragmentation,
  decoy, or timing manipulation is applied. For authorised lab use only.
"""

from __future__ import annotations

import ipaddress
import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Optional

from app.core.config import settings
from app.core.logger import get_logger
from app.modules.recon.models import Host, Subnet
from app.modules.recon.client import (
    ping_host,
    tcp_reachability_check,
    resolve_hostname,
)
from app.modules.recon.exceptions import HostDiscoveryError

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Internal per-host probe worker
# ---------------------------------------------------------------------------


def _probe_host(
    ip: str,
    subnet_cidr: str,
    host_timeout: float,
    asn_meta: Optional[dict] = None,
) -> Host:
    """
    Probe a single IP address and build an enriched ``Host`` model.

    Strategy:
      1. ICMP ping — fast, works for most lab environments.
      2. TCP fallback — used if ping returns False (ICMP filtered).
      3. Hostname resolution & metadata enrichment.

    Args:
        ip:          Candidate IP address string.
        subnet_cidr: Parent subnet CIDR (for the Host model).
        host_timeout: Probe timeout per attempt.
        asn_meta:    Optional metadata dictionary from Module 1.

    Returns:
        ``Host`` model with ``is_reachable`` set appropriately.
    """
    is_reachable = False
    latency_ms: Optional[float] = None
    discovery_method: Optional[str] = None

    # ── Step 1: Fast TCP socket reachability probe ───────────────────────────
    tcp_ok, tcp_latency = tcp_reachability_check(ip, timeout=min(host_timeout, 0.15))
    if tcp_ok:
        is_reachable = True
        latency_ms = tcp_latency
        discovery_method = "tcp"

    # ── Step 3: Hostname resolution for reachable hosts ─────────────────────
    hostname: Optional[str] = None
    if is_reachable:
        hostname = resolve_hostname(ip)

    # ── Step 4: Enrich Host metadata ─────────────────────────────────────────
    geo_dict = None
    asn_str = None
    org_str = None

    if asn_meta:
        asn_str = asn_meta.get("asn")
        org_str = asn_meta.get("organization") or asn_meta.get("isp")
        geo_dict = {
            "city": asn_meta.get("city"),
            "region": asn_meta.get("region"),
            "country": asn_meta.get("country"),
            "latitude": asn_meta.get("geo_details", {}).get("latitude") if isinstance(asn_meta.get("geo_details"), dict) else None,
            "longitude": asn_meta.get("geo_details", {}).get("longitude") if isinstance(asn_meta.get("geo_details"), dict) else None,
        }

    return Host(
        ip=ip,
        hostname=hostname,
        reverse_dns=hostname,
        mac_address=None,       # ARP lookup not implemented (requires elevated privileges)
        vendor=None,
        latency_ms=latency_ms,
        is_reachable=is_reachable,
        subnet_cidr=subnet_cidr,
        discovery_method=discovery_method,
        geo=geo_dict,
        asn=asn_str,
        organization=org_str,
        risk_placeholder={"risk_score": 0.0, "risk_level": "LOW", "vulnerabilities_count": 0},
    )


# ---------------------------------------------------------------------------
# Subnet IP iterator
# ---------------------------------------------------------------------------


def _iter_host_ips(
    subnet: Subnet,
    max_hosts: Optional[int] = None,
) -> List[str]:
    """
    Generate the list of candidate host IPs for a subnet.

    For IPv4:
    - Skips network address and broadcast address.
    - If ``max_hosts`` is specified and > 0, caps candidate count.
      Otherwise, enumerates 100% of usable host IPs in the subnet.

    For IPv6:
    - Enumerates candidate IPs up to max_hosts or default block limit.

    Args:
        subnet:    The ``Subnet`` to enumerate.
        max_hosts: Optional hard cap on candidate IP count (None for uncapped).

    Returns:
        List of IP address strings to probe.
    """
    try:
        network = ipaddress.ip_network(subnet.cidr, strict=False)
    except ValueError as exc:
        logger.error("_iter_host_ips: invalid subnet cidr=%s — %s", subnet.cidr, exc)
        return []

    ips: List[str] = []
    count = 0

    if isinstance(network, ipaddress.IPv4Network):
        # hosts() excludes network and broadcast for /0–/30; /31,/32 return all
        for addr in network.hosts():
            if max_hosts and max_hosts > 0 and count >= max_hosts:
                logger.debug(
                    "_iter_host_ips: capped at %d hosts for %s", max_hosts, subnet.cidr
                )
                break
            ips.append(str(addr))
            count += 1
    else:
        # IPv6: iterate from network_address up to max_hosts or 1024
        start = int(network.network_address)
        end = int(network.broadcast_address)
        limit = max_hosts if (max_hosts and max_hosts > 0) else min(1024, end - start + 1)
        for i in range(limit):
            ips.append(str(ipaddress.IPv6Address(start + i)))
            count += 1

    logger.debug(
        "_iter_host_ips: %s → %d candidate IPs (usable=%d)",
        subnet.cidr,
        len(ips),
        subnet.usable_hosts,
    )
    return ips


def calculate_dynamic_chunking(total_ips: int) -> tuple[int, int, int]:
    """
    Dynamically determine (num_chunks, chunk_size, total_workers) based on total candidate IP count.
    Ensures candidate hosts are scanned concurrently in optimal batch sizes without overloading host sockets.
    """
    if total_ips <= 16:
        num_chunks = 2
    elif total_ips <= 64:
        num_chunks = 4
    else:
        num_chunks = 8

    chunk_size = (total_ips + num_chunks - 1) // num_chunks
    total_workers = min(25, max(5, num_chunks * 2))
    return num_chunks, chunk_size, total_workers


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------


def discover_hosts(
    subnets: List[Subnet],
    max_workers: Optional[int] = None,
    host_timeout: float = settings.RECON_HOST_TIMEOUT_S,
    max_hosts_per_subnet: Optional[int] = settings.RECON_MAX_HOSTS_PER_SUBNET,
    include_unreachable: bool = False,
    asn_meta: Optional[Dict[str, Any]] = None,
    target_ip: Optional[str] = None,
) -> List[Host]:
    """
    Discover all reachable hosts across a list of target subnets using dynamic adaptive chunking.

    Launches parallel probes using a dynamic thread pool scaled according to total candidate IPs.

    Args:
        subnets:              Validated ``Subnet`` objects from parser.py.
        max_workers:          Optional explicit worker thread count.
        host_timeout:         Per-host probe timeout in seconds.
        max_hosts_per_subnet: Host count cap per subnet.
        include_unreachable:  If True, unreachable hosts are included in output.
        asn_meta:             Optional ASN metadata from Module 1 for host enrichment.
        target_ip:            Primary target IP address to probe first.

    Returns:
        List of ``Host`` objects. By default only reachable hosts are returned.
    """
    if not subnets and not target_ip:
        raise HostDiscoveryError("discover_hosts: no subnets or target IP provided.")

    # Build (ip, subnet_cidr) pairs across all subnets
    probe_targets: List[tuple[str, str]] = []
    seen_ips = set()

    # 1. ALWAYS prioritize target_ip if provided
    if target_ip:
        parent_cidr = subnets[0].cidr if subnets else f"{target_ip}/32"
        probe_targets.append((target_ip, parent_cidr))
        seen_ips.add(target_ip)

    # 2. Add candidate IPs from subnets (capped per subnet)
    host_cap = max_hosts_per_subnet if (max_hosts_per_subnet and max_hosts_per_subnet > 0) else 16
    for subnet in subnets:
        ips = _iter_host_ips(subnet, max_hosts=host_cap)
        for ip in ips:
            if ip not in seen_ips:
                seen_ips.add(ip)
                probe_targets.append((ip, subnet.cidr))

    if not probe_targets:
        raise HostDiscoveryError(
            "discover_hosts: no candidate IPs could be enumerated from provided subnets.",
            context={"subnet_count": len(subnets)},
        )

    total = len(probe_targets)
    
    # Calculate dynamic chunking and concurrency (max 25 workers)
    num_chunks, chunk_size, dyn_workers = calculate_dynamic_chunking(total)
    workers_to_use = min(max_workers or 20, dyn_workers)

    logger.info(
        "discover_hosts: dynamic adaptive chunking — %d candidate IPs, %d chunks (chunk_size=%d), %d total workers",
        total,
        num_chunks,
        chunk_size,
        workers_to_use,
    )

    hosts: List[Host] = []
    start_time = time.monotonic()

    with ThreadPoolExecutor(max_workers=workers_to_use) as executor:
        future_map = {
            executor.submit(_probe_host, ip, cidr, host_timeout, asn_meta): (ip, cidr)
            for ip, cidr in probe_targets
        }

        completed = 0
        for future in as_completed(future_map):
            ip, cidr = future_map[future]
            try:
                host = future.result()
                if host.is_reachable or include_unreachable:
                    hosts.append(host)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "discover_hosts: probe failed for %s — %s",
                    ip,
                    exc,
                )
            finally:
                completed += 1
                if completed % 100 == 0 or completed == total:
                    elapsed = time.monotonic() - start_time
                    logger.info(
                        "discover_hosts: %d/%d probed, %d reachable so far (%.1fs)",
                        completed,
                        total,
                        len(hosts),
                        elapsed,
                    )

    elapsed_total = time.monotonic() - start_time
    reachable_count = sum(1 for h in hosts if h.is_reachable)
    logger.info(
        "discover_hosts: completed — %d/%d reachable in %.2fs",
        reachable_count,
        total,
        elapsed_total,
    )
    return hosts


def discover_hosts_for_subnet(
    subnet: Subnet,
    max_workers: int = settings.RECON_MAX_WORKERS,
    host_timeout: float = settings.RECON_HOST_TIMEOUT_S,
    max_hosts: int = settings.RECON_MAX_HOSTS_PER_SUBNET,
) -> List[Host]:
    """
    Convenience wrapper: discover hosts in a single subnet.

    Args:
        subnet:      Target ``Subnet``.
        max_workers: Thread pool size.
        host_timeout: Per-host timeout.
        max_hosts:   Maximum hosts to probe.

    Returns:
        List of reachable ``Host`` objects.
    """
    return discover_hosts(
        subnets=[subnet],
        max_workers=max_workers,
        host_timeout=host_timeout,
        max_hosts_per_subnet=max_hosts,
        include_unreachable=False,
    )
