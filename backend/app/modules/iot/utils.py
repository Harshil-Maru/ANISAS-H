"""Validation utilities for the IoT fingerprinting module."""

from ipaddress import IPv4Address, ip_address
from typing import Iterable

from app.modules.iot.exceptions import (
    InvalidTargetError,
    PortScanConfigurationError,
)


from ipaddress import IPv4Address, IPv6Address, ip_address


def validate_ip(target: str) -> IPv4Address | IPv6Address:
    """Return a canonical IPv4 or IPv6 address without resolving hostnames."""
    try:
        return ip_address(target.strip())
    except (AttributeError, ValueError) as exc:
        raise InvalidTargetError("Target must be a valid IPv4 or IPv6 address") from exc


def validate_ipv4(target: str) -> IPv4Address | IPv6Address:
    """Legacy alias: accepts valid IPv4 and IPv6 addresses."""
    return validate_ip(target)


def normalize_ports(ports: Iterable[int]) -> tuple[int, ...]:
    """Validate, deduplicate, and sort a collection of TCP ports."""
    normalized: set[int] = set()
    for port in ports:
        if isinstance(port, bool) or not isinstance(port, int):
            raise PortScanConfigurationError("Every port must be an integer")
        if not 1 <= port <= 65535:
            raise PortScanConfigurationError(
                f"Port {port} is outside the valid range 1-65535"
            )
        normalized.add(port)

    if not normalized:
        raise PortScanConfigurationError("At least one TCP port is required")
    return tuple(sorted(normalized))
