"""
modules/ai/service.py

Orchestration Service for Module 06 — AI/ML Classification & Anomaly Engine.
Executes device classification, OS fingerprinting, topology inference, anomaly detection, risk scoring, and report generation.
"""

from typing import List, Dict
from app.modules.ai.models import (
    DeviceTelemetry,
    SingleDeviceAIAnalysis,
    NetworkAIAnalysisData,
    AIAnalysisRequest,
)
from app.modules.ai.classifiers.device_classifier import DeviceTypeClassifier
from app.modules.ai.classifiers.os_fingerprinter import OSFingerprinter
from app.modules.ai.classifiers.anomaly_detector import AnomalyDetector
from app.modules.ai.classifiers.risk_engine import RiskEngine
from app.modules.ai.inference.topology_infer import TopologyInferencer
from app.modules.ai.llm.report_generator import NLReportGenerator
from app.core.logger import get_logger

logger = get_logger(__name__)


def run_ai_analysis(request: AIAnalysisRequest) -> NetworkAIAnalysisData:
    """
    Run full Module 06 AI/ML pipeline over input device telemetry.
    """
    logger.info("AI Engine: Analyzing %d devices for target IP %s", len(request.devices), request.target_ip)

    # Instantiate AI components
    device_classifier = DeviceTypeClassifier()
    os_fingerprinter = OSFingerprinter()
    anomaly_detector = AnomalyDetector()
    risk_engine = RiskEngine()
    topology_inferencer = TopologyInferencer()
    report_generator = NLReportGenerator()

    # Step 1: Run Device Classification & OS Fingerprinting for each device
    classifications = [device_classifier.classify(dev) for dev in request.devices]
    os_fingerprints = [os_fingerprinter.fingerprint(dev) for dev in request.devices]

    # Step 2: Run Unsupervised Anomaly Detection across devices
    anomalies = anomaly_detector.detect_anomalies(request.devices, classifications)

    # Step 3: Run Graph Topology Inference
    topo_results, graph_payload = topology_inferencer.infer(request.devices, classifications)

    # Step 4: Run Risk Engine & assemble SingleDeviceAIAnalysis list
    single_device_results: List[SingleDeviceAIAnalysis] = []
    risk_distribution: Dict[str, int] = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    device_type_counts: Dict[str, int] = {}
    anomalous_count = 0

    for dev, class_res, os_res, anom_res, topo_res in zip(
        request.devices, classifications, os_fingerprints, anomalies, topo_results
    ):
        risk_res = risk_engine.calculate_risk(dev, class_res, anom_res)

        # Aggregate counts
        risk_distribution[risk_res.risk_level] = risk_distribution.get(risk_res.risk_level, 0) + 1
        device_type_counts[class_res.predicted_type] = device_type_counts.get(class_res.predicted_type, 0) + 1
        if anom_res.is_anomaly:
            anomalous_count += 1

        single_device_results.append(
            SingleDeviceAIAnalysis(
                ip=dev.ip,
                classification=class_res,
                os_fingerprint=os_res,
                anomaly=anom_res,
                risk=risk_res,
                topology=topo_res,
            )
        )

    # Step 5: Generate Natural Language Executive Report
    nl_summary = report_generator.generate_summary(
        target_ip=request.target_ip,
        device_results=single_device_results,
        risk_counts=risk_distribution,
        use_llm=request.use_llm,
    )

    logger.info("AI Engine: Analysis completed successfully.")

    return NetworkAIAnalysisData(
        devices_analyzed=len(request.devices),
        anomalous_device_count=anomalous_count,
        risk_distribution=risk_distribution,
        device_type_counts=device_type_counts,
        device_results=single_device_results,
        topology_graph=graph_payload,
        nl_summary=nl_summary,
    )
