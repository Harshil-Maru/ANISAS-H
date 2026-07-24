"""
api/v1/scan.py

FastAPI router for the unified ANISAS Scanning Pipeline.
Route: POST /api/v1/scan/run
"""

from fastapi import APIRouter, HTTPException, status
from typing import Optional
from app.core.logger import get_logger
from app.modules.scan.models import ScanRequest, UnifiedScanReport
from app.modules.scan.pipeline import ScanPipeline
from pydantic import BaseModel

logger = get_logger(__name__)

router = APIRouter(
    prefix="/scan",
    tags=["Unified Scanning Pipeline"],
)


class ScanResponse(BaseModel):
    """Outbound FastAPI response wrapper for the scanning pipeline."""

    success: bool = True
    message: str = "Unified scanning pipeline completed."
    data: Optional[UnifiedScanReport] = None


@router.post(
    "/run",
    response_model=ScanResponse,
    summary="Run End-to-End Scanning Pipeline",
    description=(
        "Executes Modules 1, 2, and 6 sequentially against a target IP address. "
        "Performs ASN lookup, subnet & host discovery, port scanning, OS fingerprinting, "
        "AI classification, and anomaly detection, yielding a unified report document."
    ),
    responses={
        200: {
            "description": "Scan pipeline executed successfully. Partial results/errors may be listed in metadata."
        },
        422: {"description": "Invalid input formatting."},
        500: {"description": "Internal server error during scan orchestration."},
    },
)
def run_pipeline(request: ScanRequest) -> ScanResponse:
    """FastAPI endpoint to execute the full scanning pipeline."""
    logger.info(
        "API: POST /scan/run — target_ip=%s, profile=%s",
        request.target_ip,
        request.profile.value,
    )

    try:
        pipeline = ScanPipeline()
        report = pipeline.run(request)

        # Check if there are errors and update response message
        message = "Unified scan completed successfully."
        if report.errors:
            failed_stages = ", ".join(report.errors.keys())
            message = f"Unified scan completed with errors in stages: {failed_stages}"
            logger.warning("API: Scan completed with partial errors: %s", report.errors)

        return ScanResponse(
            success=True,
            message=message,
            data=report,
        )

    except Exception as exc:
        logger.error(
            "API: unhandled error during scan pipeline execution — %s",
            exc,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "success": False,
                "message": "Scan execution failed due to an internal server error.",
                "error": str(exc),
            },
        ) from exc
