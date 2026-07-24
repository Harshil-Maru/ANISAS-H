"""
modules/recon/validators.py

Input validation and CIDR normalisation utilities for Module 2.

Responsibilities:
  - Validate raw CIDR strings from ASNData prefix lists.
  - Deduplicate overlapping or identical prefixes.
  - Detect RFC-1918 / RFC-4193 private address space.
  - Filter prefixes whose host count exceeds the configured maximum.
  - Return clean, ordered ``ipaddress.ip_network`` objects ready for enumeration.

Design:
  Pure functions, no side effects. All network operations are stdlib-only
  (``ipaddress`` module). This module has no external dependencies.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import List, Optional, Tuple

from app.core.config import settings
from app.modules.recon.exceptions import SubnetEnumerationError, ReconValidationError

logger = logging.getLogger(__name__)

# Private / reserved IPv4 ranges (RFC 1918, loopback, link-local, etc.)
_PRIVATE_IPV4_NETWORKS: List[ipaddress.IPv4Network] = [
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),       # loopback
    ipaddress.IPv4Network("169.254.0.0/16"),    # link-local
    ipaddress.IPv4Network("100.64.0.0/10"),     # CGNAT
    ipaddress.IPv4Network("192.0.2.0/24"),      # TEST-NET-1
    ipaddress.IPv4Network("198.51.100.0/24"),   # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),    # TEST-NET-3
    ipaddress.IPv4Network("240.0.0.0/4"),       # reserved
    ipaddress.IPv4Network("0.0.0.0/8"),         # "this" network
]

# Private IPv6 ranges
_PRIVATE_IPV6_NETWORKS: List[ipaddress.IPv6Network] = [
    ipaddress.IPv6Network("fc00::/7"),     # ULA
    ipaddress.IPv6Network("::1/128"),      # loopback
    ipaddress.IPv6Network("fe80::/10"),    # link-local
    ipaddress.IPv6Network("::ffff:0:0/96"),  # IPv4-mapped
]


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------


def validate_cidr(cidr: str) -> Optional[ipaddress.ip_network]:
    """
    Parse and validate a CIDR string.

    Args:
        cidr: Raw CIDR string such as ``"192.168.1.0/24"`` or ``"2001:db8::/32"``.

    Returns:
        An ``ipaddress.ip_network`` object with ``strict=False`` (host bits are
        silently zeroed), or ``None`` if the string is not a valid CIDR.
    """
    if not cidr or not isinstance(cidr, str):
        return None
    cidr = cidr.strip()
    try:
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        logger.debug("validate_cidr: rejected %r — %s", cidr, exc)
        return None


def is_private_network(network: ipaddress.ip_network) -> bool:
    """
    Determine whether a network address belongs to private / reserved space.

    Args:
        network: A parsed ``ipaddress.ip_network`` object.

    Returns:
        ``True`` if the network overlaps any private/reserved range.
    """
    if isinstance(network, ipaddress.IPv4Network):
        return any(network.overlaps(private) for private in _PRIVATE_IPV4_NETWORKS)
    if isinstance(network, ipaddress.IPv6Network):
        return any(network.overlaps(private) for private in _PRIVATE_IPV6_NETWORKS)
    return False


def deduplicate_networks(
    networks: List[ipaddress.ip_network],
) -> List[ipaddress.ip_network]:
    """
    Remove duplicate and fully-contained (supernet-covered) networks.

    Algorithm:
      1. Sort networks by prefix length ascending (largest blocks first).
      2. Iterate; skip any network that is a subnet of an already-accepted network.

    Args:
        networks: Raw list of ``ip_network`` objects (may contain duplicates).

    Returns:
        Deduplicated list — no network is a subnet of another in the result.
    """
    if not networks:
        return []

    # Separate IPv4 and IPv6 to avoid type comparison errors
    ipv4 = sorted(
        [n for n in networks if isinstance(n, ipaddress.IPv4Network)],
        key=lambda n: n.prefixlen,
    )
    ipv6 = sorted(
        [n for n in networks if isinstance(n, ipaddress.IPv6Network)],
        key=lambda n: n.prefixlen,
    )

    def _dedup(nets: list) -> list:
        result = []
        for net in nets:
            if not any(net.subnet_of(accepted) for accepted in result):  # type: ignore[arg-type]
                result.append(net)
        return result

    return _dedup(ipv4) + _dedup(ipv6)


def parse_port_list(port_string: str) -> List[int]:
    """
    Parse a comma-separated port string into a sorted list of valid port numbers.

    Args:
        port_string: Comma-separated ports, e.g. ``"22,80,443,8080"``.

    Returns:
        Sorted list of integers in the range [1, 65535].

    Raises:
        ReconValidationError: If no valid ports can be parsed.
    """
    ports: List[int] = []
    for token in port_string.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            port = int(token)
            if 1 <= port <= 65535:
                ports.append(port)
            else:
                logger.warning("parse_port_list: port %d out of range, skipped", port)
        except ValueError:
            logger.warning("parse_port_list: non-integer token %r skipped", token)

    if not ports:
        raise ReconValidationError(
            "Port list configuration produced no valid ports.",
            context={"raw_input": port_string},
        )

    return sorted(set(ports))


def collect_and_validate_prefixes(
    raw_prefixes: List[str],
    max_hosts_per_subnet: int = settings.RECON_MAX_HOSTS_PER_SUBNET,
    max_ipv6_prefix_len: int = settings.RECON_MAX_IPV6_PREFIX_LEN,
) -> Tuple[List[ipaddress.ip_network], List[str]]:
    """
    Validate, deduplicate, and filter a raw list of CIDR strings.

    Filtering rules:
    - Invalid CIDR strings are dropped (logged as warnings).
    - IPv4 subnets whose host count exceeds ``max_hosts_per_subnet`` are
      retained but flagged; callers decide whether to cap scanning.
    - IPv6 prefixes shorter than ``max_ipv6_prefix_len`` are accepted;
      longer ones are skipped to avoid impractical host enumeration.

    Args:
        raw_prefixes: Raw CIDR strings from ASNData.
        max_hosts_per_subnet: Upper limit on hosts to scan per subnet.
        max_ipv6_prefix_len: Maximum IPv6 prefix length to accept.

    Returns:
        Tuple of (valid_networks, rejected_cidrs).

    Raises:
        ReconValidationError: If the input list is empty or all entries are invalid.
    """
    if not raw_prefixes:
        raise ReconValidationError("No prefixes provided for validation.")

    valid: List[ipaddress.ip_network] = []
    rejected: List[str] = []

    for raw in raw_prefixes:
        net = validate_cidr(raw)
        if net is None:
            logger.warning("collect_and_validate_prefixes: invalid CIDR %r — rejected", raw)
            rejected.append(raw)
            continue

        # IPv6 prefix length guard
        if isinstance(net, ipaddress.IPv6Network) and net.prefixlen > max_ipv6_prefix_len:
            logger.debug(
                "collect_and_validate_prefixes: IPv6 prefix %s too long (%d > %d) — skipped",
                raw,
                net.prefixlen,
                max_ipv6_prefix_len,
            )
            continue

        valid.append(net)

    if not valid:
        raise SubnetEnumerationError(
            "No valid CIDR prefixes remained after validation.",
            context={"total_input": len(raw_prefixes), "rejected": rejected},
        )

    deduplicated = deduplicate_networks(valid)
    logger.info(
        "collect_and_validate_prefixes: %d raw → %d valid → %d after dedup",
        len(raw_prefixes),
        len(valid),
        len(deduplicated),
    )
    return deduplicated, rejected


def estimate_host_count(network: ipaddress.ip_network) -> int:
    """
    Estimate the number of usable host addresses in a network.

    For IPv4:
    - /31 and /32 are treated as point-to-point or host routes (return 1).
    - All others subtract network and broadcast (num_addresses - 2).

    For IPv6:
    - Returns ``min(num_addresses, 2**32)`` to prevent integer overflow in
      downstream code dealing with enormous IPv6 blocks.

    Args:
        network: A parsed ``ip_network`` object.

    Returns:
        Estimated usable host count as an integer.
    """
    num = network.num_addresses
    if isinstance(network, ipaddress.IPv4Network):
        if network.prefixlen >= 31:
            return max(1, num)
        return max(0, num - 2)
    # IPv6: cap to avoid absurdly large numbers
    return min(num, 2 ** 32)
