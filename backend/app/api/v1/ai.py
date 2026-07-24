"""
api/v1/ai.py

FastAPI router for Module 06 — AI/ML Classification & Anomaly Detection Engine.

Route: POST /api/v1/ai/analyze
Route: POST /api/v1/ai/classify-device
"""

from fastapi import APIRouter, HTTPException, status
from app.core.logger import get_logger
from app.modules.ai.models import (
    AIAnalysisRequest,
    AIAnalysisResponse,
    DeviceTelemetry,
    SingleDeviceAIAnalysis,
)
from app.modules.ai.service import run_ai_analysis
from app.modules.ai.classifiers.device_classifier import DeviceTypeClassifier
from app.modules.ai.classifiers.os_fingerprinter import OSFingerprinter
from app.modules.ai.classifiers.anomaly_detector import AnomalyDetector
from app.modules.ai.classifiers.risk_engine import RiskEngine
from app.modules.ai.inference.topology_infer import TopologyInferencer

logger = get_logger(__name__)

router = APIRouter(
    prefix="/ai",
    tags=["Module 6 — AI/ML Classification & Anomaly Engine"],
)


@router.post(
    "/analyze",
    response_model=AIAnalysisResponse,
    summary="AI/ML Full Network Telemetry Analysis",
    description=(
        "Consumes scan telemetry from Modules 1-5 to perform automated device classification, "
        "TCP/IP stack OS fingerprinting, unsupervised anomaly detection (Isolation Forest), "
        "graph topology inference (NetworkX), dynamic CVSS composite risk scoring (0-10), "
        "and LLM/template natural language report generation."
    ),
    responses={
        200: {"description": "AI analysis completed successfully."},
        422: {"description": "Invalid input format."},
        500: {"description": "Internal server error."},
    },
)
def analyze_network(request: AIAnalysisRequest) -> AIAnalysisResponse:
    """Full AI/ML Network Telemetry Analysis endpoint."""
    logger.info("API: POST /ai/analyze — target_ip=%s, devices=%d", request.target_ip, len(request.devices))

    try:
        data = run_ai_analysis(request)
        return AIAnalysisResponse(
            success=True,
            message=f"AI/ML intelligence analysis completed for target {request.target_ip} ({len(request.devices)} devices analyzed).",
            data=data,
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("API: unhandled error during AI analysis — %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "success": False,
                "message": "AI analysis failed due to an internal server error.",
                "error": str(exc),
            },
        ) from exc


@router.post(
    "/classify-device",
    response_model=SingleDeviceAIAnalysis,
    summary="Single Host Device & OS AI Classification",
    description="Run instant device classification, OS fingerprinting, and risk scoring on a single host.",
)
def classify_single_device(telemetry: DeviceTelemetry) -> SingleDeviceAIAnalysis:
    """Single host classification endpoint."""
    logger.info("API: POST /ai/classify-device — ip=%s", telemetry.ip)

    try:
        classifier = DeviceTypeClassifier()
        fingerprinter = OSFingerprinter()
        anomaly_detector = AnomalyDetector()
        risk_engine = RiskEngine()
        topo_inferencer = TopologyInferencer()

        class_res = classifier.classify(telemetry)
        os_res = fingerprinter.fingerprint(telemetry)
        anom_res = anomaly_detector.detect_anomalies([telemetry], [class_res])[0]
        topo_res, _ = topo_inferencer.infer([telemetry], [class_res])
        risk_res = risk_engine.calculate_risk(telemetry, class_res, anom_res)

        return SingleDeviceAIAnalysis(
            ip=telemetry.ip,
            classification=class_res,
            os_fingerprint=os_res,
            anomaly=anom_res,
            risk=risk_res,
            topology=topo_res[0],
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("API: unhandled error during single device classification — %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": str(exc)},
        ) from exc
