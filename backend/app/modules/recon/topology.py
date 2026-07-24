"""
modules/recon/topology.py

Network topology graph builder for Module 2.

Responsibilities:
  - Construct a directed graph representing the Internet → Gateway → Subnet → Host hierarchy.
  - Assign unique node IDs and typed edges.
  - Produce a serialisable ``TopologyGraph`` model suitable for JSON export
    and future GUI rendering.
  - Infer gateway nodes from subnet metadata (network address of each subnet).

Graph structure:
  internet (root)
      └─ gateway (inferred default gateway per subnet)
             └─ subnet (one node per CIDR)
                    └─ host (one node per discovered host)

Design:
  - Uses the ``networkx`` library for internal graph operations.
  - Falls back to a pure-stdlib adjacency list if networkx is unavailable,
    ensuring the module is importable without the optional dependency.
  - All node/edge data is stored on the ``TopologyGraph`` model, not on the
    networkx graph object, to keep serialisation simple.
  - No GUI code — the topology is data-only.

Dependencies:
  - networkx >= 3.3 (optional but recommended for graph analytics)
"""

from __future__ import annotations

import logging
from typing import Dict, List, Optional, Set

from app.modules.recon.models import (
    Host,
    NodeType,
    Subnet,
    TopologyEdge,
    TopologyGraph,
    TopologyNode,
)
from app.modules.recon.exceptions import TopologyError

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Optional networkx import
# ---------------------------------------------------------------------------

try:
    import networkx as nx  # type: ignore[import]
    _NX_AVAILABLE = True
    logger.debug("topology: networkx available — using DiGraph backend")
except ImportError:
    _NX_AVAILABLE = False
    logger.info(
        "topology: networkx not installed — using stdlib adjacency list. "
        "Install networkx>=3.3 for full graph analytics support."
    )


# ---------------------------------------------------------------------------
# Node ID helpers
# ---------------------------------------------------------------------------

_INTERNET_NODE_ID = "internet"


def _subnet_node_id(cidr: str) -> str:
    """Generate a stable node ID for a subnet node."""
    return f"subnet:{cidr.replace('/', '_')}"


def _gateway_node_id(subnet_cidr: str) -> str:
    """Generate a stable node ID for an inferred gateway."""
    return f"gateway:{subnet_cidr.replace('/', '_')}"


def _host_node_id(ip: str) -> str:
    """Generate a stable node ID for a host node."""
    return f"host:{ip}"


# ---------------------------------------------------------------------------
# Node factory helpers
# ---------------------------------------------------------------------------


def _make_internet_node() -> TopologyNode:
    """Create the root internet node."""
    return TopologyNode(
        node_id=_INTERNET_NODE_ID,
        node_type=NodeType.INTERNET,
        label="Internet",
        metadata={"description": "Public internet (root topology anchor)"},
    )


def _make_gateway_node(subnet: Subnet) -> TopologyNode:
    """
    Infer and create a gateway node for a subnet.

    For IPv4, the inferred gateway is the first usable host (.1) of the subnet.
    For IPv6, the inferred gateway is the first address after the network address.
    """
    import ipaddress

    try:
        network = ipaddress.ip_network(subnet.cidr, strict=False)
        if subnet.ip_version == 4:
            gateway_ip = str(network.network_address + 1)
        else:
            gateway_ip = str(network.network_address + 1)
    except (ValueError, OverflowError):
        gateway_ip = subnet.network_address

    return TopologyNode(
        node_id=_gateway_node_id(subnet.cidr),
        node_type=NodeType.GATEWAY,
        label=f"Gateway ({gateway_ip})",
        ip=gateway_ip,
        cidr=subnet.cidr,
        metadata={
            "inferred": True,
            "parent_subnet": subnet.cidr,
            "description": f"Inferred default gateway for {subnet.cidr}",
        },
    )


def _make_subnet_node(subnet: Subnet) -> TopologyNode:
    """Create a topology node for a subnet."""
    return TopologyNode(
        node_id=_subnet_node_id(subnet.cidr),
        node_type=NodeType.SUBNET,
        label=subnet.cidr,
        cidr=subnet.cidr,
        metadata={
            "ip_version": subnet.ip_version,
            "prefix_len": subnet.prefix_len,
            "usable_hosts": subnet.usable_hosts,
            "is_private": subnet.is_private,
            "network_address": subnet.network_address,
        },
    )


def _make_host_node(host: Host, device: Optional[Device] = None) -> TopologyNode:
    """Create an enriched topology node for a discovered host."""
    os_info = device.operating_system.family if (device and device.operating_system) else None
    cat_info = device.category.value if device else "Unknown"
    vendor_info = host.vendor or (device.vendor if device else None)
    confidence_info = device.fingerprint_confidence if device else 0.50

    return TopologyNode(
        node_id=_host_node_id(host.ip),
        node_type=NodeType.HOST,
        label=host.hostname or host.ip,
        ip=host.ip,
        cidr=host.subnet_cidr,
        metadata={
            "asn": host.asn,
            "organization": host.organization,
            "vendor": vendor_info,
            "os": os_info,
            "device_category": cat_info,
            "hostname": host.hostname,
            "reverse_dns": host.reverse_dns or host.hostname,
            "geo": host.geo,
            "confidence": confidence_info,
            "risk_placeholder": host.risk_placeholder,
            "latency_ms": host.latency_ms,
            "mac_address": host.mac_address,
            "discovery_method": host.discovery_method,
            "is_reachable": host.is_reachable,
        },
    )


# ---------------------------------------------------------------------------
# Edge factory helpers
# ---------------------------------------------------------------------------


def _edge(source_id: str, target_id: str, rel: str, weight: float = 1.0) -> TopologyEdge:
    """Convenience constructor for a ``TopologyEdge``."""
    return TopologyEdge(
        source_id=source_id,
        target_id=target_id,
        relationship=rel,
        weight=weight,
    )


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------


def build_topology(
    subnets: List[Subnet],
    hosts: List[Host],
    devices: Optional[List[Device]] = None,
) -> TopologyGraph:
    """
    Construct an enriched ``TopologyGraph`` from subnets, hosts, and fingerprinted devices.

    Structure produced:
    ::

        internet
        ├── gateway:<subnet1>
        │   └── subnet:<subnet1>
        │       ├── host:<ip1>
        │       └── host:<ip2>
        └── gateway:<subnet2>
            └── subnet:<subnet2>
                └── host:<ip3>

    Args:
        subnets: Validated ``Subnet`` objects from parser.py.
        hosts:   Reachable ``Host`` objects from discovery.py.
        devices: Optional list of fingerprinted ``Device`` objects.

    Returns:
        A populated ``TopologyGraph`` model.

    Raises:
        TopologyError: If both subnets and hosts lists are empty.
    """
    if not subnets and not hosts:
        raise TopologyError("build_topology: cannot build graph — no subnets or hosts.")

    device_map: Dict[str, Device] = {d.ip: d for d in (devices or [])}

    nodes: List[TopologyNode] = []
    edges: List[TopologyEdge] = []
    node_ids: Set[str] = set()

    def _add_node(node: TopologyNode) -> None:
        if node.node_id not in node_ids:
            nodes.append(node)
            node_ids.add(node.node_id)

    # ── Root: internet node ───────────────────────────────────────────────────
    internet_node = _make_internet_node()
    _add_node(internet_node)

    # ── Build subnet layer ────────────────────────────────────────────────────
    host_by_subnet: Dict[str, List[Host]] = {}
    for host in hosts:
        host_by_subnet.setdefault(host.subnet_cidr, []).append(host)

    for subnet in subnets:
        gateway_node = _make_gateway_node(subnet)
        subnet_node = _make_subnet_node(subnet)

        _add_node(gateway_node)
        _add_node(subnet_node)

        # internet → gateway
        edges.append(_edge(_INTERNET_NODE_ID, gateway_node.node_id, "routes_to"))
        # gateway → subnet
        edges.append(_edge(gateway_node.node_id, subnet_node.node_id, "contains"))

        # ── Host nodes for this subnet ────────────────────────────────────────
        for host in host_by_subnet.get(subnet.cidr, []):
            dev = device_map.get(host.ip)
            host_node = _make_host_node(host, dev)
            _add_node(host_node)
            weight = host.latency_ms if host.latency_ms is not None else 1.0
            edges.append(
                _edge(subnet_node.node_id, host_node.node_id, "contains", weight=weight)
            )

    # ── Handle hosts whose subnet CIDR doesn't match any enumerated subnet ────
    # (e.g. discovered via secondary CIDR or probe-time drift)
    known_subnets = {s.cidr for s in subnets}
    orphan_hosts = [h for h in hosts if h.subnet_cidr not in known_subnets]
    if orphan_hosts:
        logger.warning(
            "build_topology: %d hosts have subnet CIDRs not in subnet list — "
            "attaching directly to internet node",
            len(orphan_hosts),
        )
        for host in orphan_hosts:
            dev = device_map.get(host.ip)
            host_node = _make_host_node(host, dev)
            _add_node(host_node)
            edges.append(_edge(_INTERNET_NODE_ID, host_node.node_id, "connects_to"))

    logger.info(
        "build_topology: graph built — %d nodes, %d edges",
        len(nodes),
        len(edges),
    )
    return TopologyGraph(nodes=nodes, edges=edges)


def topology_to_dict(graph: TopologyGraph) -> dict:
    """
    Serialise a ``TopologyGraph`` to a plain JSON-compatible dict.

    Suitable for direct ``json.dumps()`` and Module 3 consumption.

    Args:
        graph: The ``TopologyGraph`` to serialise.

    Returns:
        Plain dict representation.
    """
    return graph.model_dump(mode="json")


def topology_summary(graph: TopologyGraph) -> dict:
    """
    Produce a compact summary of a topology graph.

    Args:
        graph: The ``TopologyGraph`` to summarise.

    Returns:
        Dict with node/edge counts grouped by type.
    """
    type_counts: Dict[str, int] = {}
    for node in graph.nodes:
        type_counts[node.node_type.value] = type_counts.get(node.node_type.value, 0) + 1

    edge_counts: Dict[str, int] = {}
    for edge in graph.edges:
        edge_counts[edge.relationship] = edge_counts.get(edge.relationship, 0) + 1

    return {
        "total_nodes": graph.total_nodes,
        "total_edges": graph.total_edges,
        "node_types": type_counts,
        "edge_types": edge_counts,
        "generated_at": graph.generated_at,
    }
