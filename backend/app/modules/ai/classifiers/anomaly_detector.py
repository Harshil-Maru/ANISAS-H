"""
modules/ai/classifiers/anomaly_detector.py

Unsupervised Anomaly Detection Engine for Module 06 — AI/ML Engine.
Uses Isolation Forest clustering and subnet profile baseline analysis.
"""

from typing import List, Dict
import numpy as np
from sklearn.ensemble import IsolationForest

from app.modules.ai.models import DeviceTelemetry, DeviceClassificationResult, AnomalyDetectionResult
from app.core.logger import get_logger

logger = get_logger(__name__)


class AnomalyDetector:
    """Detects anomalous hosts and rogue hardware relative to subnet baseline."""

    def _extract_anomaly_vector(
        self, telemetry: DeviceTelemetry, classification: DeviceClassificationResult
    ) -> np.ndarray:
        """Construct numeric feature vector for unsupervised anomaly detection."""
        num_ports = len(telemetry.open_ports)
        has_telnet = 1.0 if 23 in telemetry.open_ports else 0.0
        has_smb = 1.0 if 445 in telemetry.open_ports else 0.0
        has_rtsp = 1.0 if 554 in telemetry.open_ports else 0.0
        ttl_val = float(telemetry.ttl or 64)
        is_surv = 1.0 if classification.is_surveillance else 0.0
        cvss_max = float(telemetry.cve_max_cvss or 0.0)

        return np.array(
            [num_ports, has_telnet, has_smb, has_rtsp, ttl_val, is_surv, cvss_max],
            dtype=np.float32,
        )

    def detect_anomalies(
        self,
        telemetry_list: List[DeviceTelemetry],
        classifications: List[DeviceClassificationResult],
    ) -> List[AnomalyDetectionResult]:
        """
        Run unsupervised anomaly detection over a batch of devices.
        Uses IsolationForest when sample size >= 3, with deterministic rule overlays.
        """
        n = len(telemetry_list)
        results: List[AnomalyDetectionResult] = []

        if n == 0:
            return results

        vectors = np.array(
            [
                self._extract_anomaly_vector(t, c)
                for t, c in zip(telemetry_list, classifications)
            ]
        )

        # Run IsolationForest if enough samples exist
        if n >= 3:
            iso = IsolationForest(contamination=0.15, random_state=42)
            iso.fit(vectors)
            scores = -iso.score_samples(vectors)  # Higher = more anomalous
            # Normalize scores to range [0.0, 1.0]
            min_s, max_s = scores.min(), scores.max()
            if max_s > min_s:
                norm_scores = (scores - min_s) / (max_s - min_s)
            else:
                norm_scores = np.zeros(n)
        else:
            norm_scores = np.zeros(n)

        # Process each device
        for idx, (t, c) in enumerate(zip(telemetry_list, classifications)):
            score = float(norm_scores[idx])
            reasons: List[str] = []
            is_anomaly = False

            # Rule 1: High-risk obsolete protocol (Telnet)
            if 23 in t.open_ports:
                reasons.append("Legacy unencrypted protocol (Telnet port 23) active")
                score = max(score, 0.75)

            # Rule 2: Unauthenticated / Exposed RTSP Surveillance stream
            if 554 in t.open_ports and c.predicted_type != "Surveillance Device (CCTV/NVR/DVR)":
                reasons.append("Unusual RTSP port 554 active on non-surveillance asset")
                score = max(score, 0.85)

            # Rule 3: Isolation Forest anomaly score threshold
            if score >= 0.65:
                is_anomaly = True
                if not reasons:
                    reasons.append("Device behavior vector deviates significantly from subnet baseline")
            elif reasons:
                is_anomaly = True

            reason_str = " | ".join(reasons) if is_anomaly else "Normal subnet profile"

            results.append(
                AnomalyDetectionResult(
                    is_anomaly=is_anomaly,
                    anomaly_score=round(score, 2),
                    reason=reason_str,
                )
            )

        return results
