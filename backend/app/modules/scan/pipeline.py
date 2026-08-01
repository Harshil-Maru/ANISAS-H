"""
modules/scan/pipeline.py

End-to-end scanning pipeline orchestrator for ANISAS.
Executes Module 1, Module 2, and Module 6 sequentially.
Allows future stages (Modules 3, 4, 5) to be registered seamlessly.
"""

import time
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional
import datetime

from app.core.config import settings
from app.core.logger import get_logger
from app.modules.asn.service import get_asn_information
from app.modules.recon.service import get_recon_service
from app.modules.iot.service import get_iot_service
from app.modules.wireless.service import get_wireless_service
from app.modules.wireless.models import WirelessFullScanRequest
from app.modules.ai.service import run_ai_analysis
from app.modules.ai.models import DeviceTelemetry, AIAnalysisRequest
from app.modules.scan.models import UnifiedScanReport, ScanRequest

logger = get_logger(__name__)


class PipelineContext:
    """Carries the state and accumulated outputs through the scan pipeline stages."""

    def __init__(self, target_ip: str, profile: str = "standard", use_llm: bool = True):
        self.target_ip = target_ip
        self.profile = profile
        self.profile_config = settings.RECON_PROFILES.get(profile, settings.RECON_PROFILES.get("standard", {}))
        self.use_llm = use_llm
        self.asn_data = None
        self.recon_report = None
        self.module3_data = None  # Placeholder for future perimeter detection
        self.module4_data = None  # Module 4: Surveillance & IoT Device Fingerprinting
        self.module5_data = None  # Module 5: Wireless Network Intelligence & MAC Analysis
        self.ai_analysis = None

        self.stages_completed: List[str] = []
        self.errors: Dict[str, str] = {}


class PipelineStage(ABC):
    """Abstract base class representing a single module stage in the pipeline."""

    @property
    @abstractmethod
    def name(self) -> str:
        """The identifier name of the stage."""
        pass

    @abstractmethod
    def execute(self, context: PipelineContext) -> None:
        """Execute the stage logic using the pipeline context."""
        pass


class ASNStage(PipelineStage):
    """Stage 1: ASN & ISP Intelligence Lookup."""

    @property
    def name(self) -> str:
        return "asn_lookup"

    def execute(self, context: PipelineContext) -> None:
        logger.info("Pipeline Stage: Running ASN lookup for %s", context.target_ip)
        # Runs Module 1 lookup
        context.asn_data = get_asn_information(context.target_ip)
        context.stages_completed.append(self.name)


class ReconStage(PipelineStage):
    """Stage 2: Network Reconnaissance (Subnet, Host Discovery, Port Scan, Fingerprint)."""

    @property
    def name(self) -> str:
        return "network_recon"

    def execute(self, context: PipelineContext) -> None:
        logger.info("Pipeline Stage: Running network reconnaissance for %s (profile=%s)", context.target_ip, context.profile)
        if not context.asn_data:
            raise ValueError("ASN data is required to run network reconnaissance.")

        # Runs Module 2 network scanning
        asn_dict = context.asn_data.model_dump()
        context.recon_report = get_recon_service().run(
            target_ip=context.target_ip,
            asn_data=asn_dict,
            profile=context.profile
        )
        context.stages_completed.append(self.name)


class IoTStage(PipelineStage):
    """Stage 4: Surveillance & IoT Device Fingerprinting Engine."""

    @property
    def name(self) -> str:
        return "iot_fingerprint"

    def execute(self, context: PipelineContext) -> None:
        logger.info("Pipeline Stage: Running IoT/Surveillance device fingerprinting for %s", context.target_ip)
        iot_service = get_iot_service()
        iot_ports = context.profile_config.get("iot_ports")
        
        # Runs Module 4 port discovery and IoT signature enrichment on target IP
        context.module4_data = iot_service.discover_ports(target=context.target_ip, ports=iot_ports)
        
        # Concurrently run IoT fingerprinting on all reachable hosts discovered by Recon
        if context.recon_report and context.recon_report.hosts:
            secondary_hosts = [
                host for host in context.recon_report.hosts
                if host.ip != context.target_ip and host.is_reachable
            ]
            if secondary_hosts:
                max_workers = settings.IOT_PIPELINE_MAX_WORKERS
                logger.info(
                    "IoTStage: fingerprinting %d secondary hosts (workers=%d)",
                    len(secondary_hosts), max_workers,
                )

                def _fingerprint_host(host):
                    try:
                        iot_service.discover_ports(target=host.ip, ports=iot_ports)
                    except Exception as exc:
                        logger.warning("IoTStage: Fingerprint skipped for host %s — %s", host.ip, exc)

                with ThreadPoolExecutor(max_workers=max_workers) as executor:
                    futures = {executor.submit(_fingerprint_host, h): h for h in secondary_hosts}
                    for future in as_completed(futures):
                        future.result()  # exceptions already handled inside _fingerprint_host

        context.stages_completed.append(self.name)


class WirelessStage(PipelineStage):
    """Stage 5: Wireless Network Intelligence & MAC Analysis Engine."""

    @property
    def name(self) -> str:
        return "wireless_intelligence"

    def execute(self, context: PipelineContext) -> None:
        logger.info("Pipeline Stage: Running Wireless intelligence and MAC analysis for %s", context.target_ip)
        wireless_service = get_wireless_service()
        rescan_mode = context.profile_config.get("wireless_rescan", False)
        # Wireless analysis with profile-configured rescan flag
        context.module5_data = wireless_service.run_full_scan(WirelessFullScanRequest(rescan=rescan_mode))
        context.stages_completed.append(self.name)


class AIStage(PipelineStage):
    """Stage 6: AI/ML Classification & Anomaly Detection Engine."""

    @property
    def name(self) -> str:
        return "ai_engine"

    def execute(self, context: PipelineContext) -> None:
        logger.info("Pipeline Stage: Running AI/ML analysis for %s", context.target_ip)
        if not context.recon_report:
            raise ValueError("Recon report is required to run AI analysis.")

        # Map ReconReport to DeviceTelemetry list
        devices_telemetry: List[DeviceTelemetry] = []
        recon = context.recon_report

        # Create lookup helper dicts
        devices_by_ip = {d.ip: d for d in recon.devices}

        # Lookup vlan_id from vlans list
        vlan_by_subnet = {}
        for v in recon.vlans:
            if v.subnet_cidr and v.inferred_vlan_id is not None:
                vlan_by_subnet[v.subnet_cidr] = v.inferred_vlan_id

        for host in recon.hosts:
            dev = devices_by_ip.get(host.ip)

            # Map open ports
            open_ports = []
            host_ports = recon.ports.get(host.ip, [])
            for p in host_ports:
                if getattr(p.state, "value", p.state) == "open":
                    open_ports.append(p.port_number)

            # Map services
            services_map = {}
            host_services = recon.services.get(host.ip, [])
            for s in host_services:
                services_map[str(s.port_number)] = {
                    "name": s.name,
                    "version": s.version,
                    "banner": s.banner,
                }

            # Map server banners
            server_banners = []
            if dev:
                for b_val in dev.banner_snippets.values():
                    if b_val and b_val not in server_banners:
                        server_banners.append(b_val)
            for s in host_services:
                if s.banner and s.banner not in server_banners:
                    server_banners.append(s.banner)

            # Map VLAN ID
            vlan_id = vlan_by_subnet.get(host.subnet_cidr)

            # Build telemetry object
            telemetry = DeviceTelemetry(
                ip=host.ip,
                mac=host.mac_address,
                vendor_oui=host.vendor or (dev.vendor if dev else None),
                ttl=dev.raw_ttl if dev else None,
                window_size=dev.tcp_window_size if dev else None,
                df_bit=None,
                tcp_options=[],
                open_ports=open_ports,
                services=services_map,
                http_titles=[],
                server_banners=server_banners,
                subnet=host.subnet_cidr,
                vlan_id=vlan_id,
                cve_list=[],
                cve_max_cvss=0.0
            )
            devices_telemetry.append(telemetry)

        # Run Module 6 AI Engine
        ai_request = AIAnalysisRequest(
            target_ip=context.target_ip,
            devices=devices_telemetry,
            use_llm=context.use_llm
        )
        context.ai_analysis = run_ai_analysis(ai_request)
        context.stages_completed.append(self.name)


class ScanPipeline:
    """Orchestrates the execution of all registered scanning pipeline stages."""

    def __init__(self) -> None:
        # Complete stage execution sequence: Modules 1 -> 2 -> 4 -> 5 -> 6
        self.stages: List[PipelineStage] = [
            ASNStage(),
            ReconStage(),
            IoTStage(),
            WirelessStage(),
            AIStage(),
        ]

    def run(self, request: ScanRequest) -> UnifiedScanReport:
        """Run the full end-to-end scan pipeline."""
        start_time = time.monotonic()
        context = PipelineContext(
            target_ip=request.target_ip,
            profile=request.profile.value,
            use_llm=request.use_llm,
        )

        for stage in self.stages:
            try:
                stage.execute(context)
            except Exception as e:
                logger.error("Pipeline: Stage %s failed for %s: %s", stage.name, context.target_ip, e, exc_info=True)
                context.errors[stage.name] = str(e)

        duration = time.monotonic() - start_time

        return UnifiedScanReport(
            target_ip=context.target_ip,
            scan_profile=context.profile,
            asn_data=context.asn_data,
            recon_report=context.recon_report,
            module3_data=context.module3_data,
            module4_data=context.module4_data,
            module5_data=context.module5_data,
            ai_analysis=context.ai_analysis,
            stages_completed=context.stages_completed,
            errors=context.errors,
            scan_duration_s=round(duration, 2),
        )
