"""
modules/ai/models.py

Pydantic models for Module 6 — AI/ML Classification & Anomaly Detection Engine.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field


# =============================================================================
# Input Telemetry Models
# =============================================================================

class DeviceTelemetry(BaseModel):
    """Raw scan telemetry for an individual host in the network."""

    ip: str = Field(..., description="Target IP address")
    mac: Optional[str] = Field(None, description="MAC address if available")
    vendor_oui: Optional[str] = Field(None, description="Vendor name from MAC OUI lookup")
    
    # TCP/IP Stack behavior features for OS fingerprinting
    ttl: Optional[int] = Field(None, description="Initial TTL from ICMP/TCP probe (e.g. 64, 128, 255)")
    window_size: Optional[int] = Field(None, description="TCP initial window size")
    df_bit: Optional[bool] = Field(None, description="Don't Fragment IP header flag")
    tcp_options: List[str] = Field(default_factory=list, description="Ordered TCP options list")

    # Port & Service mapping
    open_ports: List[int] = Field(default_factory=list, description="List of open TCP/UDP ports")
    services: Dict[str, Any] = Field(default_factory=dict, description="Map of port number (as str) to service details/banners")
    
    # Contextual data from previous modules
    http_titles: List[str] = Field(default_factory=list, description="Extracted HTTP title tags")
    server_banners: List[str] = Field(default_factory=list, description="Extracted Server / HTTP headers")
    subnet: Optional[str] = Field(None, description="Known subnet or CIDR range")
    vlan_id: Optional[int] = Field(None, description="Discovered VLAN ID")
    cve_list: List[str] = Field(default_factory=list, description="CVE IDs identified on host")
    cve_max_cvss: Optional[float] = Field(0.0, description="Highest CVSS score among identified CVEs")


# =============================================================================
# Output Component Models
# =============================================================================

class DeviceClassificationResult(BaseModel):
    """Output from the Device Type Classifier model."""

    predicted_type: str = Field("Unknown", description="Predicted device classification (e.g. Surveillance Camera, Linux Server)")
    confidence: float = Field(0.0, ge=0.0, le=1.0, description="Model confidence score")
    is_surveillance: bool = Field(False, description="Flag indicating if hardware is surveillance/IoT")
    matched_features: List[str] = Field(default_factory=list, description="Features/signatures triggering prediction")


class OSFingerprintResult(BaseModel):
    """Output from the OS Fingerprinting model."""

    os_family: str = Field("Unknown", description="Predicted OS family (e.g. Linux, Windows Server, Cisco IOS)")
    confidence: float = Field(0.0, ge=0.0, le=1.0, description="OS prediction confidence score")
    rationale: str = Field("", description="Explanation of TCP stack fingerprint matching")


class AnomalyDetectionResult(BaseModel):
    """Output from the Unsupervised Anomaly Detection engine."""

    is_anomaly: bool = Field(False, description="True if host deviates significantly from subnet baseline")
    anomaly_score: float = Field(0.0, ge=0.0, le=1.0, description="Normalized anomaly score (0.0 normal -> 1.0 highly anomalous)")
    reason: str = Field("", description="Human-readable explanation of why device is anomalous")


class RiskScoreResult(BaseModel):
    """Output from the Dynamic Composite Risk Scoring Engine."""

    risk_score: float = Field(0.0, ge=0.0, le=10.0, description="Composite risk score from 0.0 to 10.0")
    risk_level: str = Field("LOW", description="Risk tier: LOW, MEDIUM, HIGH, CRITICAL")
    score_breakdown: Dict[str, float] = Field(default_factory=dict, description="Factor weight contributions")
    top_risk_factors: List[str] = Field(default_factory=list, description="Primary drivers of elevated risk")


class TopologyInferenceResult(BaseModel):
    """Output from Graph Topology Inference for a device."""

    inferred_subnet: Optional[str] = Field(None, description="Inferred subnet CIDR boundary")
    network_depth: int = Field(0, description="Inferred distance/depth from network edge gateway")
    is_gateway_candidate: bool = Field(False, description="Flag indicating if node acts as a gateway/router")
    connected_peers: List[str] = Field(default_factory=list, description="Inferred connected adjacent IP nodes")


class SingleDeviceAIAnalysis(BaseModel):
    """Combined AI analysis result for a single device."""

    ip: str
    classification: DeviceClassificationResult
    os_fingerprint: OSFingerprintResult
    anomaly: AnomalyDetectionResult
    risk: RiskScoreResult
    topology: TopologyInferenceResult


class NetworkTopologyGraph(BaseModel):
    """Inferred network topology graph nodes & edges for visual representation."""

    nodes: List[Dict[str, Any]] = Field(default_factory=list, description="List of node objects with metadata")
    edges: List[Dict[str, Any]] = Field(default_factory=list, description="List of edge relationships (source, target)")


class NetworkAIAnalysisData(BaseModel):
    """Overall intelligence analysis output for the network."""

    devices_analyzed: int = 0
    anomalous_device_count: int = 0
    risk_distribution: Dict[str, int] = Field(default_factory=dict, description="Counts per risk tier (LOW, MEDIUM, HIGH, CRITICAL)")
    device_type_counts: Dict[str, int] = Field(default_factory=dict, description="Counts per device type")
    device_results: List[SingleDeviceAIAnalysis] = Field(default_factory=list)
    topology_graph: NetworkTopologyGraph = Field(default_factory=NetworkTopologyGraph)
    nl_summary: str = Field("", description="LLM-generated natural language executive intelligence summary")


# =============================================================================
# API Request / Response Wrappers
# =============================================================================

class AIAnalysisRequest(BaseModel):
    """Inbound request payload for Module 06 AI Engine."""

    target_ip: str = Field(..., description="Primary target IP of scan")
    devices: List[DeviceTelemetry] = Field(..., description="List of device telemetry objects discovered by Modules 1-5")
    use_llm: bool = Field(True, description="Whether to run natural language summary through LLM")


class AIAnalysisResponse(BaseModel):
    """Outbound FastAPI response wrapper for Module 06."""

    success: bool = True
    message: str = "AI/ML classification and anomaly detection completed."
    data: Optional[NetworkAIAnalysisData] = None
