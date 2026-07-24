"""
modules/recon/models.py

Pydantic V2 data models for Module 2 — Network Reconnaissance Engine.

Layer responsibilities:
  - Internal structured data for every recon stage.
  - API response serialisation models.
  - Module 3 input contract (ReconReport / ReconSummary).

Naming conventions:
  - *Session   — per-scan lifecycle tracking
  - *Data      — internal pipeline payload
  - *Response  — API boundary model

All models use ``model_config`` for strict validation where appropriate.
"""

from __future__ import annotations

import datetime
import uuid
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator, model_validator


# =============================================================================
# Enumerations
# =============================================================================


class ReconStatus(str, Enum):
    """Lifecycle state of a recon session."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"        # completed with some stage failures
    FAILED = "failed"


class DeviceCategory(str, Enum):
    """Classified device category inferred from fingerprinting."""

    WINDOWS = "Windows"
    LINUX = "Linux"
    BSD = "BSD"
    ROUTER = "Router"
    SWITCH = "Switch"
    FIREWALL = "Firewall"
    NAS = "NAS"
    PRINTER = "Printer"
    CAMERA = "Camera"
    HYPERVISOR = "Hypervisor"
    DNS_SERVER = "DNS Server"
    MAIL_SERVER = "Mail Server"
    WEB_SERVER = "Web Server"
    PROXY = "Proxy"
    APP_SERVER = "Application Server"
    UNKNOWN = "Unknown"


class ScanProfile(str, Enum):
    """Configurable scan profiles for Module 2 pipeline execution."""

    QUICK = "quick"
    STANDARD = "standard"
    COMPREHENSIVE = "comprehensive"


class PortState(str, Enum):
    """TCP port state as determined by probe."""

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    OPEN_FILTERED = "open|filtered"


class NodeType(str, Enum):
    """Network topology node classification."""

    INTERNET = "internet"
    GATEWAY = "gateway"
    SUBNET = "subnet"
    HOST = "host"


class EvidenceType(str, Enum):
    """Evidence category for VLAN inference."""

    TTL_PATTERN = "ttl_pattern"
    HOP_COUNT = "hop_count"
    ROUTING_OBSERVATION = "routing_observation"
    CIDR_BOUNDARY = "cidr_boundary"


# =============================================================================
# Core recon models
# =============================================================================


class Subnet(BaseModel):
    """
    Represents a single network subnet derived from an ASN prefix.

    Produced by parser.py from raw CIDR strings in ASNData.
    """

    cidr: str = Field(description="Network CIDR notation, e.g. '192.168.1.0/24'.")
    network_address: str = Field(description="Network address (first address).")
    broadcast_address: Optional[str] = Field(
        None,
        description="Broadcast address (IPv4 only; None for IPv6).",
    )
    prefix_len: int = Field(description="Prefix length, e.g. 24.")
    ip_version: int = Field(description="IP version: 4 or 6.")
    num_addresses: int = Field(description="Total address count including network/broadcast.")
    usable_hosts: int = Field(description="Estimated usable host count.")
    is_private: bool = Field(
        False,
        description="True if subnet belongs to RFC-1918 / private space.",
    )

    @field_validator("ip_version")
    @classmethod
    def validate_ip_version(cls, v: int) -> int:
        """Ensure ip_version is either 4 or 6."""
        if v not in (4, 6):
            raise ValueError(f"ip_version must be 4 or 6, got {v}")
        return v


class Host(BaseModel):
    """
    Represents a discovered network host within an authorised target range.

    Produced by discovery.py after ICMP / TCP probing.
    """

    ip: str = Field(description="Host IPv4 or IPv6 address.")
    hostname: Optional[str] = Field(None, description="Resolved DNS hostname.")
    mac_address: Optional[str] = Field(
        None,
        description="MAC address (available for hosts on local LAN segments via ARP).",
    )
    vendor: Optional[str] = Field(None, description="NIC vendor derived from MAC OUI.")
    latency_ms: Optional[float] = Field(
        None,
        description="Round-trip latency to this host in milliseconds.",
    )
    is_reachable: bool = Field(
        False,
        description="True if the host responded to at least one probe.",
    )
    discovered_at: str = Field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z",
        description="ISO 8601 UTC timestamp of discovery.",
    )
    subnet_cidr: str = Field(description="CIDR of the subnet this host belongs to.")
    discovery_method: Optional[str] = Field(
        None,
        description="Method used to confirm reachability: 'icmp', 'tcp', 'arp', or 'dns'.",
    )
    # v1.1 Host Enrichment Fields
    geo: Optional[Dict[str, Any]] = Field(None, description="Geographic location details (city, region, country, lat, lon).")
    asn: Optional[str] = Field(None, description="Autonomous System Number associated with this host.")
    organization: Optional[str] = Field(None, description="Organisation or ISP operating the network.")
    reverse_dns: Optional[str] = Field(None, description="Reverse DNS hostname.")
    risk_placeholder: Dict[str, Any] = Field(
        default_factory=lambda: {"risk_score": 0.0, "risk_level": "LOW", "vulnerabilities_count": 0},
        description="Module 6/7 risk assessment placeholder.",
    )


class OperatingSystem(BaseModel):
    """
    Inferred operating system for a discovered host.

    Populated by fingerprint.py using TTL analysis, banner grabbing,
    and optionally nmap OS detection.
    """

    name: Optional[str] = Field(None, description="Full OS name, e.g. 'Ubuntu 22.04'.")
    family: Optional[str] = Field(None, description="OS family: Linux, Windows, BSD, etc.")
    version: Optional[str] = Field(None, description="OS version string if determinable.")
    confidence: float = Field(
        0.0,
        ge=0.0,
        le=1.0,
        description="Confidence score 0.0–1.0 for this OS determination.",
    )
    detection_method: Optional[str] = Field(
        None,
        description="Method: 'ttl', 'banner', 'nmap', or 'combined'.",
    )
    raw_ttl: Optional[int] = Field(
        None,
        description="Observed TTL value that informed OS inference.",
    )


class Device(BaseModel):
    """
    Full device profile produced by fingerprint.py.

    Aggregates OS information, device category, TCP stack characteristics,
    and banner data for a single discovered host.
    """

    ip: str = Field(description="Host IP address.")
    category: DeviceCategory = Field(
        DeviceCategory.UNKNOWN,
        description="Classified device category.",
    )
    operating_system: Optional[OperatingSystem] = Field(
        None,
        description="Inferred OS information.",
    )
    vendor: Optional[str] = Field(None, description="Device vendor or manufacturer.")
    hostname: Optional[str] = Field(None, description="DNS hostname.")
    raw_ttl: Optional[int] = Field(None, description="Observed TTL from probe response.")
    tcp_window_size: Optional[int] = Field(
        None,
        description="TCP window size from SYN-ACK (if captured).",
    )
    banner_snippets: Dict[str, str] = Field(
        default_factory=dict,
        description="Short banner text keyed by port number string, e.g. {'22': 'SSH-2.0-...'}.",
    )
    fingerprint_confidence: float = Field(
        0.0,
        ge=0.0,
        le=1.0,
        description="Overall fingerprinting confidence 0.0–1.0.",
    )
    evidence: List[str] = Field(
        default_factory=list,
        description="List of observable signals used to infer category/vendor/OS.",
    )
    fingerprinted_at: str = Field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z",
        description="ISO 8601 UTC timestamp of fingerprinting.",
    )


class Port(BaseModel):
    """
    Represents the state of a single TCP port on a host.

    Produced by client.py port scanning.
    """

    port_number: int = Field(ge=1, le=65535, description="TCP port number.")
    state: PortState = Field(description="Port state from probe result.")
    protocol: str = Field("tcp", description="Protocol: 'tcp' (UDP not currently implemented).")
    discovered_at: str = Field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z",
        description="ISO 8601 UTC timestamp when this port was probed.",
    )


class Service(BaseModel):
    """
    Service running on an open port, inferred from banner and heuristics.

    Produced by fingerprint.py service analysis.
    """

    port_number: int = Field(ge=1, le=65535, description="TCP port number.")
    name: Optional[str] = Field(None, description="Service name, e.g. 'ssh', 'http'.")
    version: Optional[str] = Field(None, description="Service version string if determinable.")
    banner: Optional[str] = Field(None, description="Raw banner text (truncated to config limit).")
    confidence: float = Field(
        0.0,
        ge=0.0,
        le=1.0,
        description="Confidence in the service identification.",
    )
    host_ip: str = Field(description="IP address of the host this service runs on.")


# =============================================================================
# VLAN / Segmentation models
# =============================================================================


class VLANInference(BaseModel):
    """
    Inferred VLAN or logical segment derived from passive routing observations.

    ANISAS does not perform active VLAN enumeration. Segmentation is inferred
    from TTL decay patterns, hop count differences, and CIDR boundary analysis
    observed during host discovery probes.
    """

    inferred_vlan_id: Optional[int] = Field(
        None,
        description="Heuristically inferred VLAN ID (0–4094). None if ID cannot be determined.",
    )
    confidence: float = Field(
        0.0,
        ge=0.0,
        le=1.0,
        description="Confidence score for this VLAN inference.",
    )
    evidence_type: EvidenceType = Field(description="Category of evidence used for inference.")
    evidence_description: str = Field(description="Human-readable explanation of the evidence.")
    subnet_cidr: str = Field(description="Subnet associated with this inference.")
    latency_ms: Optional[float] = Field(None, description="Observed latency in milliseconds.")
    ttl: Optional[int] = Field(None, description="Observed TTL value.")
    hop_count: Optional[int] = Field(None, description="Inferred hop count (e.g. 64 - TTL).")
    reasoning: Optional[str] = Field(None, description="Detailed reasoning explaining inference logic.")
    ttl_range: Optional[str] = Field(
        None,
        description="Observed TTL range, e.g. '60-64', used as VLAN boundary signal.",
    )
    observed_hop_counts: List[int] = Field(
        default_factory=list,
        description="Hop counts observed from probe responses for hosts in this segment.",
    )


class SubnetGroup(BaseModel):
    """
    Logical grouping of subnets that appear to share a VLAN boundary.

    Produced by the VLAN inference stage of service.py.
    """

    group_id: str = Field(description="Unique identifier for this subnet group.")
    subnets: List[str] = Field(description="CIDR strings of subnets in this group.")
    inferred_vlan: Optional[VLANInference] = Field(
        None,
        description="Associated VLAN inference, if available.",
    )
    average_latency_ms: Optional[float] = Field(
        None,
        description="Average host latency observed across all subnets in this group.",
    )


# =============================================================================
# Topology models
# =============================================================================


class TopologyNode(BaseModel):
    """
    A single node in the network topology graph.

    Node types:
    - ``internet`` — represents the public internet (root node).
    - ``gateway`` — inferred or observed default gateway.
    - ``subnet`` — a CIDR network block.
    - ``host`` — a discovered individual host.
    """

    node_id: str = Field(description="Unique node identifier.")
    node_type: NodeType = Field(description="Classification of this node.")
    label: str = Field(description="Human-readable display label.")
    ip: Optional[str] = Field(None, description="IP address (for host/gateway nodes).")
    cidr: Optional[str] = Field(None, description="CIDR (for subnet nodes).")
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Additional node properties (OS, vendor, latency, etc.).",
    )


class TopologyEdge(BaseModel):
    """
    A directed edge in the network topology graph.

    Represents a routing or containment relationship between two nodes.
    """

    source_id: str = Field(description="Source node identifier.")
    target_id: str = Field(description="Target node identifier.")
    relationship: str = Field(
        description="Edge type: 'routes_to', 'contains', 'connects_to'.",
    )
    weight: float = Field(
        1.0,
        ge=0.0,
        description="Edge weight (latency in ms, or 1.0 for structural edges).",
    )


class TopologyGraph(BaseModel):
    """
    Serialisable network topology graph.

    Represents the full Internet→Gateway→Subnet→Host hierarchy.
    Suitable for JSON export and future GUI rendering.

    This model is the primary topology output consumed by Module 3.
    """

    nodes: List[TopologyNode] = Field(default_factory=list)
    edges: List[TopologyEdge] = Field(default_factory=list)
    total_nodes: int = Field(0, description="Total node count.")
    total_edges: int = Field(0, description="Total edge count.")
    generated_at: str = Field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z",
        description="ISO 8601 UTC generation timestamp.",
    )

    @model_validator(mode="after")
    def compute_totals(self) -> "TopologyGraph":
        """Auto-populate total_nodes and total_edges from list lengths."""
        self.total_nodes = len(self.nodes)
        self.total_edges = len(self.edges)
        return self


# =============================================================================
# Session and statistics models
# =============================================================================


class ReconSession(BaseModel):
    """
    Lifecycle tracking record for a single recon session.

    Created when a session starts and updated as each stage completes.
    """

    session_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique session identifier (UUID4).",
    )
    target_ip: str = Field(description="IP address that was looked up via Module 1.")
    asn: Optional[str] = Field(None, description="ASN from Module 1 output.")
    organization: Optional[str] = Field(None, description="Organisation name from Module 1.")
    status: ReconStatus = Field(ReconStatus.PENDING, description="Current pipeline state.")
    started_at: str = Field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z",
        description="ISO 8601 UTC start timestamp.",
    )
    completed_at: Optional[str] = Field(None, description="ISO 8601 UTC completion timestamp.")
    stages_completed: List[str] = Field(
        default_factory=list,
        description="Names of pipeline stages that completed successfully.",
    )
    stages_failed: List[str] = Field(
        default_factory=list,
        description="Names of pipeline stages that encountered errors.",
    )
    error_summary: Optional[str] = Field(
        None,
        description="High-level error description when status is FAILED.",
    )


class ReconStatistics(BaseModel):
    """
    Aggregate statistics for a completed recon session.

    Produced by report.py from all stage outputs.
    """

    total_subnets: int = Field(0, description="Number of subnets enumerated.")
    total_hosts_probed: int = Field(0, description="Total host addresses probed.")
    reachable_hosts: int = Field(0, description="Hosts that responded to probes.")
    unreachable_hosts: int = Field(0, description="Hosts that did not respond.")
    total_open_ports: int = Field(0, description="Total open ports across all hosts.")
    total_services_identified: int = Field(0, description="Services identified by name.")
    fingerprinted_devices: int = Field(0, description="Devices with OS/category determined.")
    private_subnets: int = Field(0, description="Subnets in RFC-1918 / private space.")
    public_subnets: int = Field(0, description="Subnets in public address space.")
    scan_duration_s: float = Field(0.0, description="Total scan wall-clock duration (seconds).")
    discovery_duration_s: float = Field(0.0, description="Host discovery stage duration (seconds).")
    fingerprint_duration_s: float = Field(0.0, description="Fingerprinting & port scanning duration (seconds).")
    avg_latency_ms: float = Field(0.0, description="Average host latency across reachable hosts.")
    min_latency_ms: float = Field(0.0, description="Minimum observed host latency.")
    max_latency_ms: float = Field(0.0, description="Maximum observed host latency.")
    avg_open_ports_per_host: float = Field(0.0, description="Average open ports per reachable host.")
    avg_services_per_host: float = Field(0.0, description="Average services identified per host.")
    subnets_skipped: int = Field(
        0,
        description="Subnets skipped due to size limits or validation errors.",
    )


class InventoryEntry(BaseModel):
    """
    Compact inventory record for a single discovered host.

    Designed for tabular display and Module 3 consumption.
    """

    ip: str = Field(description="Host IP address.")
    hostname: Optional[str] = Field(None, description="DNS hostname.")
    device_category: DeviceCategory = Field(DeviceCategory.UNKNOWN)
    os_family: Optional[str] = Field(None, description="OS family (Linux, Windows, etc.).")
    os_name: Optional[str] = Field(None, description="Full OS name if available.")
    vendor: Optional[str] = Field(None, description="Device vendor.")
    open_ports: List[int] = Field(default_factory=list, description="List of open port numbers.")
    services: List[str] = Field(
        default_factory=list,
        description="Service names on open ports, e.g. ['ssh', 'http'].",
    )
    latency_ms: Optional[float] = Field(None, description="Round-trip latency in milliseconds.")
    subnet_cidr: str = Field(description="Parent subnet CIDR.")
    is_private: bool = Field(False, description="True if IP is in private address space.")


class ReconSummary(BaseModel):
    """
    High-level summary of a completed recon session.

    Designed as a quick-read overview — Module 3 uses this for triage
    without needing to parse the full report.
    """

    session_id: str = Field(description="Recon session identifier.")
    target_ip: str = Field(description="Original target IP from Module 1.")
    asn: Optional[str] = Field(None, description="ASN from Module 1.")
    organization: Optional[str] = Field(None, description="Organisation from Module 1.")
    statistics: ReconStatistics = Field(default_factory=ReconStatistics)
    top_open_ports: List[int] = Field(
        default_factory=list,
        description="Top 10 most common open ports across all hosts.",
    )
    top_services: List[str] = Field(
        default_factory=list,
        description="Top 10 most common services identified.",
    )
    device_category_counts: Dict[str, int] = Field(
        default_factory=dict,
        description="Count of devices per DeviceCategory.",
    )
    os_family_counts: Dict[str, int] = Field(
        default_factory=dict,
        description="Count of hosts per OS family.",
    )
    vendor_counts: Dict[str, int] = Field(
        default_factory=dict,
        description="Count of hosts per detected Vendor.",
    )
    service_counts: Dict[str, int] = Field(
        default_factory=dict,
        description="Count of identified services by name.",
    )
    inferred_vlans: int = Field(0, description="Number of VLAN boundaries inferred.")
    generated_at: str = Field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z",
    )


class ReconReport(BaseModel):
    """
    Complete output document for a recon session.

    This is the primary Module 2 output and the primary Module 3 input.
    Every field is serialisable to JSON without custom encoders.
    """

    session: ReconSession = Field(description="Session lifecycle record.")
    subnets: List[Subnet] = Field(default_factory=list, description="Enumerated subnets.")
    hosts: List[Host] = Field(default_factory=list, description="Discovered hosts.")
    devices: List[Device] = Field(default_factory=list, description="Fingerprinted devices.")
    ports: Dict[str, List[Port]] = Field(
        default_factory=dict,
        description="Open/closed ports keyed by host IP address.",
    )
    services: Dict[str, List[Service]] = Field(
        default_factory=dict,
        description="Identified services keyed by host IP address.",
    )
    vlans: List[VLANInference] = Field(
        default_factory=list,
        description="VLAN inference results.",
    )
    subnet_groups: List[SubnetGroup] = Field(
        default_factory=list,
        description="Logical subnet groupings from VLAN analysis.",
    )
    topology: Optional[TopologyGraph] = Field(
        None,
        description="Network topology graph.",
    )
    summary: ReconSummary = Field(description="High-level session summary.")
    report_version: str = Field("2.0", description="Report schema version.")
    generated_at: str = Field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z",
        description="ISO 8601 UTC generation timestamp.",
    )


# =============================================================================
# API boundary models
# =============================================================================


class ReconStartRequest(BaseModel):
    """
    Request body for POST /recon/start.

    Accepts the full ASNData JSON from a prior Module 1 lookup.
    ``asn_data`` is typed as ``Dict[str, Any]`` to decouple the recon
    API from the ASN model directly — the service layer parses it.
    """

    target_ip: str = Field(description="IP address used for the Module 1 lookup.")
    asn_data: Dict[str, Any] = Field(
        description="Full ASNData JSON object from Module 1 output.",
    )
    profile: ScanProfile = Field(
        ScanProfile.STANDARD,
        description="Scanning profile: quick, standard, or comprehensive.",
    )

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "target_ip": "8.8.8.8",
                    "asn_data": {
                        "ip": "8.8.8.8",
                        "asn": "AS15169",
                        "organization": "Google LLC",
                        "ipv4_prefixes": ["8.8.8.0/24", "8.8.4.0/24"],
                        "ipv6_prefixes": [],
                        "cidr_prefixes": ["8.8.8.0/24"],
                    },
                }
            ]
        }
    }


class ReconStartResponse(BaseModel):
    """Response for POST /recon/start."""

    success: bool
    message: str
    session_id: Optional[str] = None
    status: Optional[str] = None
    error: Optional[str] = None


class ReconStatusResponse(BaseModel):
    """Response for GET /recon/status/{session_id}."""

    success: bool
    message: str
    session: Optional[ReconSession] = None
    error: Optional[str] = None


class ReconResultsResponse(BaseModel):
    """Response for GET /recon/results/{session_id}."""

    success: bool
    message: str
    report: Optional[ReconReport] = None
    error: Optional[str] = None


class ReconTopologyResponse(BaseModel):
    """Response for GET /recon/topology/{session_id}."""

    success: bool
    message: str
    topology: Optional[TopologyGraph] = None
    error: Optional[str] = None
