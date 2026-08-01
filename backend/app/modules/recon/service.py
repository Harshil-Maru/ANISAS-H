"""
modules/recon/service.py

Central orchestrator for Module 2 — Network Reconnaissance Engine.

Responsibility:
  Coordinate all recon pipeline stages in order:
    1. Parse ASNData → Subnet list
    2. Validate and deduplicate prefixes
    3. VLAN / segmentation inference
    4. Host discovery (ICMP + TCP probe)
    5. Device fingerprinting + port scanning
    6. Service identification
    7. Network topology construction
    8. Report generation + JSON persistence

Architecture contract:
  - No HTTP code lives here.  All networking delegated to client.py.
  - No business logic lives in the API layer.
  - One stage failing NEVER crashes the entire pipeline.
  - Partial results are returned when individual stages fail.
  - Sessions are tracked via ReconSession and persisted in recon_cache.
  - The ``run()`` method is the single public entry point for Module 3.

Thread safety:
  ``ReconService`` is stateless per call — all mutable state is inside
  the ``ReconSession`` object passed through the pipeline.
"""

from __future__ import annotations

import datetime
import logging
import time
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.core.logger import get_logger
from app.modules.recon.cache import recon_cache
from app.modules.recon.discovery import discover_hosts
from app.modules.recon.exceptions import (
    FingerprintError,
    HostDiscoveryError,
    ReconError,
    ReconValidationError,
    SubnetEnumerationError,
    TopologyError,
)
from app.modules.recon.fingerprint import fingerprint_hosts
from app.modules.recon.models import (
    Device,
    Host,
    Port,
    ReconReport,
    ReconSession,
    ReconStatus,
    Service,
    Subnet,
    TopologyGraph,
    VLANInference,
)
from app.modules.recon.parser import extract_target_metadata, parse_asn_data_to_subnets
from app.modules.recon.report import generate_report, write_report_json
from app.modules.recon.topology import build_topology
from app.modules.recon.validators import parse_port_list

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Session management helpers
# ---------------------------------------------------------------------------


def _update_session(
    session: ReconSession,
    status: ReconStatus,
    stage_done: Optional[str] = None,
    stage_failed: Optional[str] = None,
    error: Optional[str] = None,
) -> None:
    """
    Mutate ``session`` in place and persist its current state to the cache.

    Args:
        session:      The session to update.
        status:       New ``ReconStatus`` value.
        stage_done:   Stage name to add to ``stages_completed``.
        stage_failed: Stage name to add to ``stages_failed``.
        error:        Error summary string for FAILED status.
    """
    session.status = status
    if stage_done:
        session.stages_completed.append(stage_done)
    if stage_failed:
        session.stages_failed.append(stage_failed)
    if error:
        session.error_summary = error

    recon_cache.store_session(session.session_id, session.model_dump(mode="json"))
    logger.debug(
        "session %s: status=%s completed=%s failed=%s",
        session.session_id,
        status.value,
        session.stages_completed,
        session.stages_failed,
    )


# ---------------------------------------------------------------------------
# ReconService
# ---------------------------------------------------------------------------


class ReconService:
    """
    Module 2 orchestration layer — Network Reconnaissance Engine.

    Provides a single ``run()`` method that executes the complete recon
    pipeline and returns a ``ReconReport``.

    Each stage is isolated in a try/except block so that failures in one
    stage produce partial results rather than an unrecoverable crash.

    Usage::

        service = ReconService()
        report = service.run(target_ip="8.8.8.8", asn_data={...})
    """

    def __init__(self) -> None:
        """Initialise the service with configuration-driven parameters."""
        self._max_workers: int = settings.RECON_MAX_WORKERS
        self._host_timeout: float = settings.RECON_HOST_TIMEOUT_S
        self._port_timeout: float = settings.RECON_PORT_TIMEOUT_S
        self._max_hosts: int = settings.RECON_MAX_HOSTS_PER_SUBNET
        self._enable_port_scan: bool = settings.RECON_ENABLE_PORT_SCAN
        self._enable_fingerprint: bool = settings.RECON_ENABLE_OS_FINGERPRINT
        logger.info(
            "ReconService: initialised (workers=%d, host_timeout=%.1fs, port_scan=%s, fingerprint=%s)",
            self._max_workers,
            self._host_timeout,
            self._enable_port_scan,
            self._enable_fingerprint,
        )

    # ── Public API ────────────────────────────────────────────────────────────

    def run(
        self,
        target_ip: str,
        asn_data: Dict[str, Any],
        profile: Optional[str] = "standard",
    ) -> ReconReport:
        """
        Execute the full Module 2 reconnaissance pipeline.

        Pipeline stages:
          1. Subnet enumeration (parser + validators)
          2. Host discovery (ICMP + TCP)
          3. Device fingerprinting + port scanning
          4. Service identification
          5. Topology construction
          6. Report generation + JSON persistence

        Args:
            target_ip: The IP address that was looked up via Module 1.
            asn_data:  The full ASNData dict from Module 1.
            profile:   Optional scan profile ('quick', 'standard', 'comprehensive').

        Returns:
            A complete ``ReconReport``. On partial failures, completed
            stages contribute their results and failed stages are noted
            in ``session.stages_failed``.
        """
        start_time = time.monotonic()

        # Load scan profile configuration
        profile_key = str(profile).lower() if profile else "standard"
        prof_cfg = settings.RECON_PROFILES.get(profile_key, settings.RECON_PROFILES["standard"])
        max_workers = prof_cfg.get("max_workers", self._max_workers)
        host_timeout = prof_cfg.get("host_timeout_s", self._host_timeout)
        port_timeout = prof_cfg.get("port_timeout_s", self._port_timeout)
        max_hosts = prof_cfg.get("max_hosts_per_subnet", self._max_hosts)

        # ── Create session ────────────────────────────────────────────────────
        meta = extract_target_metadata(asn_data)
        session = ReconSession(
            target_ip=target_ip,
            asn=meta.get("asn"),
            organization=meta.get("organization"),
            status=ReconStatus.RUNNING,
        )
        _update_session(session, ReconStatus.RUNNING)

        logger.info(
            "ReconService.run: session=%s target=%s asn=%s org=%s profile=%s",
            session.session_id,
            target_ip,
            session.asn,
            session.organization,
            profile_key,
        )

        # Pipeline accumulators
        subnets: List[Subnet] = []
        hosts: List[Host] = []
        devices: List[Device] = []
        ports_map: Dict[str, List[Port]] = {}
        services_map: Dict[str, List[Service]] = {}
        topology: Optional[TopologyGraph] = None
        skipped_subnets: int = 0
        discovery_duration_s: float = 0.0
        fingerprint_duration_s: float = 0.0

        # ── Stage 1: Subnet Enumeration ───────────────────────────────────────
        try:
            logger.info("Stage 1/5: Subnet Enumeration — session=%s", session.session_id)
            subnets = parse_asn_data_to_subnets(asn_data)
            _update_session(session, ReconStatus.RUNNING, stage_done="subnet_enumeration")
            logger.info("Stage 1/5: %d subnets enumerated", len(subnets))
        except (ReconValidationError, SubnetEnumerationError) as exc:
            logger.error("Stage 1/5 FAILED: %s", exc)
            _update_session(
                session,
                ReconStatus.FAILED,
                stage_failed="subnet_enumeration",
                error=str(exc),
            )
            # Cannot continue without subnets
            return self._build_empty_report(session, start_time, asn_data)

        # ── Stage 2: Host Discovery ───────────────────────────────────────────
        try:
            t_disc_start = time.monotonic()
            logger.info(
                "Stage 2/5: Host Discovery — %d subnets, session=%s",
                len(subnets),
                session.session_id,
            )
            hosts = discover_hosts(
                subnets=subnets,
                max_workers=max_workers,
                host_timeout=host_timeout,
                max_hosts_per_subnet=max_hosts,
                include_unreachable=False,
                asn_meta=asn_data,
                target_ip=target_ip,
            )
            discovery_duration_s = time.monotonic() - t_disc_start
            _update_session(session, ReconStatus.RUNNING, stage_done="host_discovery")
            logger.info("Stage 2/5: %d reachable hosts discovered in %.2fs", len(hosts), discovery_duration_s)
        except HostDiscoveryError as exc:
            logger.warning("Stage 2/5 FAILED: %s — continuing with empty host list", exc)
            _update_session(session, ReconStatus.RUNNING, stage_failed="host_discovery")
            # Continue — topology can still be built from subnets

        # ── Stage 3: Fingerprinting & Port Scanning ───────────────────────────
        if hosts and self._enable_fingerprint:
            try:
                t_fp_start = time.monotonic()
                logger.info(
                    "Stage 3/5: Fingerprinting %d hosts — session=%s",
                    len(hosts),
                    session.session_id,
                )
                ports_to_scan = None
                if prof_cfg.get("ports"):
                    try:
                        from app.modules.recon.validators import parse_port_list
                        ports_to_scan = parse_port_list(prof_cfg["ports"])
                    except Exception as parse_exc:
                        logger.warning("ReconService: Failed to parse profile ports '%s': %s", prof_cfg.get("ports"), parse_exc)

                devices, ports_map, services_map = fingerprint_hosts(
                    hosts=hosts,
                    max_workers=max_workers,
                    port_timeout=port_timeout,
                    ports=ports_to_scan,
                )
                fingerprint_duration_s = time.monotonic() - t_fp_start
                _update_session(session, ReconStatus.RUNNING, stage_done="fingerprinting")
                logger.info(
                    "Stage 3/5: %d devices fingerprinted in %.2fs",
                    len(devices),
                    fingerprint_duration_s,
                )
            except FingerprintError as exc:
                logger.warning("Stage 3/5 FAILED: %s — continuing", exc)
                _update_session(session, ReconStatus.RUNNING, stage_failed="fingerprinting")
        elif not self._enable_fingerprint:
            logger.info("Stage 3/5: skipped (RECON_ENABLE_OS_FINGERPRINT=false)")
            _update_session(session, ReconStatus.RUNNING, stage_done="fingerprinting")

        # ── Stage 4: Topology Construction ───────────────────────────────────
        try:
            logger.info(
                "Stage 4/5: Building topology — session=%s", session.session_id
            )
            reachable_for_topo = [h for h in hosts if h.is_reachable]
            topology = build_topology(subnets=subnets, hosts=reachable_for_topo, devices=devices)
            _update_session(session, ReconStatus.RUNNING, stage_done="topology")
            logger.info(
                "Stage 4/5: topology built — %d nodes, %d edges",
                topology.total_nodes,
                topology.total_edges,
            )
        except TopologyError as exc:
            logger.warning("Stage 4/5 FAILED: %s — topology will be None", exc)
            _update_session(session, ReconStatus.RUNNING, stage_failed="topology")

        # ── Stage 5: Report Generation ────────────────────────────────────────
        try:
            logger.info("Stage 5/5: Generating report — session=%s", session.session_id)
            scan_duration = time.monotonic() - start_time
            session.completed_at = datetime.datetime.utcnow().isoformat() + "Z"

            final_status = (
                ReconStatus.PARTIAL if session.stages_failed else ReconStatus.COMPLETED
            )
            _update_session(session, final_status, stage_done="report_generation")

            report = generate_report(
                session=session,
                subnets=subnets,
                hosts=hosts,
                devices=devices,
                ports_map=ports_map,
                services_map=services_map,
                topology=topology,
                scan_duration_s=scan_duration,
                asn_data=asn_data,
                skipped_subnets=skipped_subnets,
                discovery_duration_s=discovery_duration_s,
                fingerprint_duration_s=fingerprint_duration_s,
            )

            # Persist JSON report
            try:
                report_path = write_report_json(report)
                logger.info("Stage 5/5: report written to %s", report_path)
            except Exception as exc_w:  # noqa: BLE001
                logger.warning("Stage 5/5: report write failed — %s", exc_w)

            # Cache the report
            recon_cache.store_report(
                session.session_id, report.model_dump(mode="json")
            )

            logger.info(
                "ReconService.run: COMPLETE session=%s status=%s duration=%.2fs",
                session.session_id,
                final_status.value,
                scan_duration,
            )
            return report

        except Exception as exc:  # noqa: BLE001
            logger.error("Stage 5/5 FAILED: %s", exc, exc_info=True)
            _update_session(
                session,
                ReconStatus.FAILED,
                stage_failed="report_generation",
                error=str(exc),
            )
            return self._build_empty_report(session, start_time, asn_data)

    # ── Private helpers ───────────────────────────────────────────────────────

    def _build_empty_report(
        self,
        session: ReconSession,
        start_time: float,
        asn_data: Dict[str, Any],
    ) -> ReconReport:
        """
        Build a minimal ``ReconReport`` when the pipeline fails early.

        Returns an empty but structurally valid report containing only the
        session record, so callers always receive a ``ReconReport`` object.

        Args:
            session:    The (failed) session record.
            start_time: Pipeline start time (``time.monotonic()``).
            asn_data:   Raw ASNData for metadata extraction.

        Returns:
            Empty ``ReconReport``.
        """
        from app.modules.recon.models import ReconStatistics, ReconSummary

        scan_duration = time.monotonic() - start_time
        session.completed_at = datetime.datetime.utcnow().isoformat() + "Z"

        empty_stats = ReconStatistics(scan_duration_s=round(scan_duration, 2))
        empty_summary = ReconSummary(
            session_id=session.session_id,
            target_ip=session.target_ip,
            asn=session.asn,
            organization=session.organization,
            statistics=empty_stats,
        )
        return ReconReport(session=session, summary=empty_summary)


# ── Module-level singleton ─────────────────────────────────────────────────────
_recon_service: Optional[ReconService] = None


def get_recon_service() -> ReconService:
    """
    Return the module-level ``ReconService`` singleton.

    Lazy-initialised on first call to avoid startup cost.

    Returns:
        The shared ``ReconService`` instance.
    """
    global _recon_service  # noqa: PLW0603
    if _recon_service is None:
        _recon_service = ReconService()
    return _recon_service


def run_recon(target_ip: str, asn_data: Dict[str, Any]) -> ReconReport:
    """
    Module-level convenience function for starting a recon session.

    Equivalent to ``get_recon_service().run(target_ip, asn_data)``.

    Args:
        target_ip: IP used for Module 1 lookup.
        asn_data:  Full ASNData dict from Module 1.

    Returns:
        Complete ``ReconReport``.
    """
    return get_recon_service().run(target_ip=target_ip, asn_data=asn_data)
