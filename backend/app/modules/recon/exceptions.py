"""
modules/recon/exceptions.py

Custom exception hierarchy for Module 2 — Network Reconnaissance Engine.

Design:
  All exceptions inherit from ``ReconError`` so callers can catch the entire
  Module 2 exception surface with a single ``except ReconError`` clause while
  still being able to handle specific failure categories when needed.

  Every exception accepts an optional ``context`` dict for structured logging.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class ReconError(Exception):
    """
    Base exception for all Module 2 failures.

    Attributes:
        message: Human-readable description of the error.
        context: Optional dictionary of structured context fields for logging.
    """

    def __init__(
        self,
        message: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.context: Dict[str, Any] = context or {}

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(message={self.message!r}, context={self.context!r})"


class SubnetEnumerationError(ReconError):
    """
    Raised when CIDR normalisation or subnet enumeration fails.

    Typical causes:
    - Invalid CIDR notation in the ASN prefix list.
    - Network address computation errors.
    - Prefix length out of valid range.
    """


class HostDiscoveryError(ReconError):
    """
    Raised when the host discovery stage encounters an unrecoverable error.

    Typical causes:
    - All probe methods exhausted with no response.
    - Thread pool failure.
    - Socket permission denied (requires elevated privileges for raw sockets).
    """


class FingerprintError(ReconError):
    """
    Raised when device fingerprinting fails for a host.

    Typical causes:
    - Banner grab connection refused on all attempted ports.
    - OS detection returned no valid result.
    - TTL value absent from probe response.
    """


class ServiceEnumError(ReconError):
    """
    Raised when port / service enumeration encounters a fatal error.

    Typical causes:
    - Malformed port list in configuration.
    - Connection pool exhausted.
    - Unexpected socket error during scanning.
    """


class TopologyError(ReconError):
    """
    Raised when topology graph construction fails.

    Typical causes:
    - NetworkX graph operation error.
    - Serialisation failure.
    - Missing gateway node (no hosts discovered to anchor the graph).
    """


class ReconValidationError(ReconError):
    """
    Raised when input validation fails before any network operation begins.

    Typical causes:
    - ``asn_data`` contains no usable prefix lists.
    - All provided CIDRs are invalid.
    - Required fields missing from the ``ASNData`` input.
    """


class ReconStoreError(ReconError):
    """
    Raised when a database/store operation fails.

    Typical causes:
    - JSON serialisation error during report persistence.
    - File I/O error when writing to the reports directory.
    - Duplicate session detected and strict mode is active.
    """


class ReconTimeoutError(ReconError):
    """
    Raised when a scanning stage exceeds its configured time budget.

    Typical causes:
    - Host discovery taking longer than allowed per subnet.
    - Port scan stalling on filtered hosts.
    """
