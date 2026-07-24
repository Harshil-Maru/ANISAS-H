"""
modules/ai/inference/topology_infer.py

Graph-Based Topology Inference Engine for Module 06 — AI/ML Engine.
Uses NetworkX to build network topology graphs, infer subnets, gateways, and routing hops.
"""

import ipaddress
from typing import List, Dict, Tuple, Any
import networkx as nx

from app.modules.ai.models import (
    DeviceTelemetry,
    DeviceClassificationResult,
    TopologyInferenceResult,
    NetworkTopologyGraph,
)
from app.core.logger import get_logger

logger = get_logger(__name__)


class TopologyInferencer:
    """Infer network graph structure, gateways, and subnet boundaries using NetworkX."""

    def _infer_subnet_from_ip(self, ip_str: str) -> str:
        """Infer default /24 CIDR subnet boundary for private IP addresses."""
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.version == 4:
                octets = ip_str.split(".")
                return f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"
        except ValueError:
            pass
        return "192.168.1.0/24"

    def infer(
        self,
        telemetry_list: List[DeviceTelemetry],
        classifications: List[DeviceClassificationResult],
    ) -> Tuple[List[TopologyInferenceResult], NetworkTopologyGraph]:
        """
        Build NetworkX Graph and compute node depths, gateway flags, and peer relationships.
        Returns per-device topology inference and complete graph payload for UI visualization.
        """
        G = nx.Graph()
        subnets_map: Dict[str, List[str]] = {}
        gateways: List[str] = []

        # ── 1. Add Nodes & Identify Subnets/Gateways ────────────────────────
        for t, c in zip(telemetry_list, classifications):
            ip = t.ip
            subnet = t.subnet or self._infer_subnet_from_ip(ip)

            # Check if IP ends in .1 or .254, or is classified as router
            is_gateway = (
                ip.endswith(".1")
                or ip.endswith(".254")
                or "Router" in c.predicted_type
                or t.ttl == 255
            )

            if is_gateway:
                gateways.append(ip)

            G.add_node(
                ip,
                device_type=c.predicted_type,
                is_gateway=is_gateway,
                subnet=subnet,
                is_surveillance=c.is_surveillance,
            )

            if subnet not in subnets_map:
                subnets_map[subnet] = []
            subnets_map[subnet].append(ip)

        # ── 2. Add Edges between Nodes in same Subnet / Gateway ─────────────
        for subnet, ip_list in subnets_map.items():
            gw = next((ip for ip in ip_list if G.nodes[ip]["is_gateway"]), ip_list[0])
            for ip in ip_list:
                if ip != gw:
                    G.add_edge(gw, ip, type="subnet_link", subnet=subnet)

        # Connect gateways if multiple subnets exist
        for i in range(len(gateways) - 1):
            G.add_edge(gateways[i], gateways[i + 1], type="inter_gateway_link")

        # ── 3. Build Per-Device Topology Results ────────────────────────────
        root_gw = gateways[0] if gateways else (telemetry_list[0].ip if telemetry_list else "127.0.0.1")
        device_topo_results: List[TopologyInferenceResult] = []

        for t, c in zip(telemetry_list, classifications):
            ip = t.ip
            subnet = G.nodes[ip]["subnet"]
            is_gw = G.nodes[ip]["is_gateway"]
            neighbors = list(G.neighbors(ip))

            try:
                depth = nx.shortest_path_length(G, source=root_gw, target=ip)
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                depth = 1 if not is_gw else 0

            device_topo_results.append(
                TopologyInferenceResult(
                    inferred_subnet=subnet,
                    network_depth=depth,
                    is_gateway_candidate=is_gw,
                    connected_peers=neighbors,
                )
            )

        # ── 4. Format Graph for Frontend (D3 / Vis.js compatible) ────────────
        nodes_payload: List[Dict[str, Any]] = []
        edges_payload: List[Dict[str, Any]] = []

        for n, data in G.nodes(data=True):
            nodes_payload.append(
                {
                    "id": n,
                    "label": n,
                    "device_type": data.get("device_type", "Unknown"),
                    "is_gateway": data.get("is_gateway", False),
                    "is_surveillance": data.get("is_surveillance", False),
                    "subnet": data.get("subnet", ""),
                }
            )

        for u, v, data in G.edges(data=True):
            edges_payload.append(
                {
                    "source": u,
                    "target": v,
                    "link_type": data.get("type", "link"),
                }
            )

        graph_payload = NetworkTopologyGraph(nodes=nodes_payload, edges=edges_payload)

        return device_topo_results, graph_payload
