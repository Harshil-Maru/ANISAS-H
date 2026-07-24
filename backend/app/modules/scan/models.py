"""
modules/scan/models.py

Pydantic data models for the unified ANISAS Scan Pipeline.
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from app.modules.asn.models import ASNData
from app.modules.recon.models import ReconReport, ScanProfile
from app.modules.iot.models import PortDiscoveryResult
from app.modules.wireless.models import WirelessFullScanResult
from app.modules.ai.models import NetworkAIAnalysisData


class ScanRequest(BaseModel):
    """Request payload for the end-to-end scanning pipeline."""

    target_ip: str = Field(..., description="Target IP address or CIDR range to scan.")
    profile: ScanProfile = Field(
        ScanProfile.STANDARD,
        description="Scanning profile: quick, standard, or comprehensive.",
    )
    use_llm: bool = Field(
        True,
        description="Whether to generate a natural language executive summary using LLM.",
    )

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "target_ip": "8.8.8.8",
                    "profile": "standard",
                    "use_llm": True,
                }
            ]
        }
    }


class UnifiedScanReport(BaseModel):
    """The consolidated report containing output data from all executed ANISAS modules."""

    target_ip: str = Field(..., description="Primary scan target IP address.")
    scan_profile: str = Field("standard", description="Profile configuration used for the scan.")

    # Executed module outputs
    asn_data: Optional[ASNData] = Field(None, description="Module 1: ASN & ISP intelligence database lookup results.")
    recon_report: Optional[ReconReport] = Field(None, description="Module 2: Host discovery, port scanning, & device fingerprinting.")
    module3_data: Optional[Any] = Field(None, description="Module 3: Security Perimeter Detection & Evasion Analysis placeholder.")
    module4_data: Optional[PortDiscoveryResult] = Field(None, description="Module 4: Surveillance & IoT Device Fingerprinting engine results.")
    module5_data: Optional[WirelessFullScanResult] = Field(None, description="Module 5: Wireless Network Intelligence & MAC Analysis engine results.")
    ai_analysis: Optional[NetworkAIAnalysisData] = Field(None, description="Module 6: AI/ML anomaly detection, classification, & LLM summary.")

    # Execution metadata
    stages_completed: List[str] = Field(default_factory=list, description="List of pipeline stages that executed successfully.")
    errors: Dict[str, str] = Field(default_factory=dict, description="Dictionary tracking failures per pipeline stage.")
    scan_duration_s: float = Field(0.0, description="Total pipeline execution wall-clock time in seconds.")
    generated_at: str = Field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z",
        description="ISO 8601 UTC timestamp indicating when this report was finalized."
    )
