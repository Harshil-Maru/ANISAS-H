"""Batch and subnet scanning engine for Module 4."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import time
from typing import Iterable

from app.core.config import settings
from app.core.logger import get_logger
from app.modules.iot.engine import IoTFingerprintEngine
from app.modules.iot.models import HTTPFingerprintScanResult, IoTCapabilityStatus
from pydantic import BaseModel, ConfigDict, Field

logger = get_logger(__name__)


class BatchScanRequest(BaseModel):
    """API input for batch / subnet scanning."""

    targets: list[str] = Field(
        default_factory=list,
        description="List of IPv4/IPv6 target addresses.",
        max_length=256,
    )
    subnet: str | None = Field(
        default=None,
        description="Optional CIDR subnet string (e.g. '192.168.1.0/24').",
    )
    ports: list[int] | None = Field(
        default=None,
        description="Optional explicit TCP ports.",
        max_length=1024,
    )
    max_workers: int = Field(
        default=8,
        ge=1,
        le=32,
        description="Concurrent scan worker threads.",
    )


class BatchScanResult(BaseModel):
    """Aggregate result of a batch scan operation."""

    model_config = ConfigDict(frozen=True)

    total_targets: int
    completed: int
    failed: int
    results: tuple[HTTPFingerprintScanResult, ...]
    duration_ms: float


class BatchScanEngine:
    """Execute concurrent fingerprinting scans across target lists or subnets."""

    def __init__(self, engine: IoTFingerprintEngine | None = None) -> None:
        self._engine = engine or IoTFingerprintEngine()

    def scan_batch(
        self,
        targets: Iterable[str],
        ports: Iterable[int] | None = None,
        max_workers: int = 8,
    ) -> BatchScanResult:
        started = time.perf_counter()
        target_list = list(dict.fromkeys(targets))[:256]
        if not target_list:
            return BatchScanResult(
                total_targets=0,
                completed=0,
                failed=0,
                results=(),
                duration_ms=0.0,
            )

        results: list[HTTPFingerprintScanResult] = []
        completed = 0
        failed = 0

        def _scan_one(target_ip: str) -> HTTPFingerprintScanResult | None:
            try:
                return self._engine.fingerprint_http(target_ip, ports=ports)
            except Exception as exc:
                logger.warning("Batch scan target %s failed: %s", target_ip, exc)
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_ip = {
                executor.submit(_scan_one, ip): ip for ip in target_list
            }
            for future in concurrent.futures.as_completed(future_to_ip):
                res = future.result()
                if res is not None:
                    results.append(res)
                    completed += 1
                else:
                    failed += 1

        duration_ms = (time.perf_counter() - started) * 1000
        return BatchScanResult(
            total_targets=len(target_list),
            completed=completed,
            failed=failed,
            results=tuple(results),
            duration_ms=duration_ms,
        )

    def scan_subnet(
        self,
        cidr: str,
        ports: Iterable[int] | None = None,
        max_workers: int = 8,
    ) -> BatchScanResult:
        """Expand CIDR subnet and execute batch scan."""
        try:
            network = ipaddress.ip_network(cidr.strip(), strict=False)
            hosts = [str(ip) for ip in network.hosts()][:256]
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR subnet: {cidr}") from exc

        return self.scan_batch(hosts, ports=ports, max_workers=max_workers)
