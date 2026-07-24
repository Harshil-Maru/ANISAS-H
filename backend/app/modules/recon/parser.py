"""
modules/recon/parser.py

Input parser for Module 2 — transforms raw ASNData into structured Subnet objects.

Responsibilities:
  - Accept the ``asn_data`` dict (from the API boundary) and deserialise it.
  - Extract all usable prefix lists: ``ipv4_prefixes``, ``ipv6_prefixes``,
    ``cidr_prefixes``, and ``announced_prefixes.sample_ipv4/ipv6``.
  - Deduplicate and validate all collected CIDRs via ``validators.py``.
  - Construct ``Subnet`` models with full network metadata.
  - Return a clean ``List[Subnet]`` ready for host discovery.

Design:
  - No network calls. Pure data transformation.
  - Tolerates partial or missing prefix fields — always returns whatever is valid.
  - Does not import Module 1 models directly to avoid circular dependency;
    instead operates on the plain ``dict`` passed from the API layer.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Any, Dict, List, Set

from app.modules.recon.models import Subnet
from app.modules.recon.validators import (
    collect_and_validate_prefixes,
    is_private_network,
    estimate_host_count,
)
from app.modules.recon.exceptions import ReconValidationError

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _extract_raw_prefixes(asn_data: Dict[str, Any]) -> List[str]:
    """
    Extract all raw CIDR strings from an ASNData-shaped dictionary.

    Collects from:
    - ``ipv4_prefixes``
    - ``ipv6_prefixes``
    - ``cidr_prefixes``
    - ``announced_prefixes.sample_ipv4``
    - ``announced_prefixes.sample_ipv6``

    Args:
        asn_data: ASNData as a plain dict (API boundary format).

    Returns:
        Deduplicated list of raw CIDR strings.
    """
    seen: Set[str] = set()
    raw: List[str] = []

    def _add(prefixes: Any) -> None:
        if not isinstance(prefixes, list):
            return
        for item in prefixes:
            if isinstance(item, str) and item and item not in seen:
                seen.add(item)
                raw.append(item)

    _add(asn_data.get("ipv4_prefixes", []))
    _add(asn_data.get("ipv6_prefixes", []))
    _add(asn_data.get("cidr_prefixes", []))

    # Nested announced_prefixes structure
    announced = asn_data.get("announced_prefixes")
    if isinstance(announced, dict):
        _add(announced.get("sample_ipv4", []))
        _add(announced.get("sample_ipv6", []))

    logger.debug(
        "_extract_raw_prefixes: collected %d unique raw CIDRs from asn_data",
        len(raw),
    )
    return raw


def _network_to_subnet(network: ipaddress.ip_network) -> Subnet:
    """
    Convert an ``ipaddress.ip_network`` object to a ``Subnet`` model.

    Args:
        network: A validated ``ip_network`` object.

    Returns:
        A fully-populated ``Subnet`` model.
    """
    is_ipv4 = isinstance(network, ipaddress.IPv4Network)
    broadcast = str(network.broadcast_address) if is_ipv4 else None

    return Subnet(
        cidr=str(network),
        network_address=str(network.network_address),
        broadcast_address=broadcast,
        prefix_len=network.prefixlen,
        ip_version=network.version,
        num_addresses=int(network.num_addresses),
        usable_hosts=estimate_host_count(network),
        is_private=is_private_network(network),
    )


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------


def parse_asn_data_to_subnets(asn_data: Dict[str, Any]) -> List[Subnet]:
    """
    Parse an ASNData dictionary into a validated list of ``Subnet`` objects.

    This is the primary entry point consumed by ``ReconService``.

    Pipeline:
      1. Extract all raw CIDR strings from the ASNData dict.
      2. Validate and deduplicate via ``collect_and_validate_prefixes()``.
      3. Build ``Subnet`` models for each valid network.

    Args:
        asn_data: ASNData as a plain ``dict`` from the API request body.

    Returns:
        List of ``Subnet`` objects, sorted by IP version then prefix length.

    Raises:
        ReconValidationError: If ``asn_data`` contains no usable prefixes.
    """
    if not asn_data or not isinstance(asn_data, dict):
        raise ReconValidationError(
            "asn_data must be a non-empty dictionary.",
            context={"received_type": type(asn_data).__name__},
        )

    raw_prefixes = _extract_raw_prefixes(asn_data)

    if not raw_prefixes:
        raise ReconValidationError(
            "asn_data contains no prefix lists (ipv4_prefixes, ipv6_prefixes, "
            "cidr_prefixes, announced_prefixes) — cannot enumerate subnets.",
            context={"asn_data_keys": list(asn_data.keys())},
        )

    valid_networks, rejected = collect_and_validate_prefixes(raw_prefixes)

    if rejected:
        logger.warning(
            "parse_asn_data_to_subnets: %d CIDRs rejected during validation: %s",
            len(rejected),
            rejected[:10],  # log up to 10 for brevity
        )

    subnets = [_network_to_subnet(net) for net in valid_networks]

    # Sort: IPv4 first, then by prefix length ascending (largest blocks first)
    subnets.sort(key=lambda s: (s.ip_version, s.prefix_len))

    logger.info(
        "parse_asn_data_to_subnets: produced %d subnets (%d private, %d public)",
        len(subnets),
        sum(1 for s in subnets if s.is_private),
        sum(1 for s in subnets if not s.is_private),
    )
    return subnets


def extract_target_metadata(asn_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extract lightweight metadata from an ASNData dict for session tracking.

    Returns a dict with:
    - ``asn``: ASN string (e.g. 'AS15169')
    - ``organization``: Organisation name
    - ``country``: ISO country code
    - ``registry``: RIR name

    Args:
        asn_data: ASNData as a plain dict.

    Returns:
        Dict of scalar metadata fields.
    """
    return {
        "asn": asn_data.get("asn") or asn_data.get("origin_asn"),
        "organization": asn_data.get("organization") or asn_data.get("isp"),
        "country": asn_data.get("country") or asn_data.get("bgp_country"),
        "registry": asn_data.get("registry"),
    }
