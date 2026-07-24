"""
modules/ai/llm/report_generator.py

Natural Language Executive Report Generator for Module 06 — AI/ML Engine.
Generates structured executive intelligence summaries using OpenAI/Anthropic or template fallback.
"""

import os
from typing import List, Dict
import requests

from app.modules.ai.models import SingleDeviceAIAnalysis
from app.core.config import settings
from app.core.logger import get_logger

logger = get_logger(__name__)


class NLReportGenerator:
    """Generates natural language executive security summaries for scan reports."""

    def generate_summary(
        self,
        target_ip: str,
        device_results: List[SingleDeviceAIAnalysis],
        risk_counts: Dict[str, int],
        use_llm: bool = True,
    ) -> str:
        """
        Generate NL executive report. Attempts LLM API if key exists, else uses rule template.
        """
        total_devices = len(device_results)
        anomalies = [d for d in device_results if d.anomaly.is_anomaly]
        surveillance_count = sum(1 for d in device_results if d.classification.is_surveillance)
        critical_high_count = risk_counts.get("CRITICAL", 0) + risk_counts.get("HIGH", 0)

        # Attempt LLM call if requested and API key present (Groq / OpenAI compatible)
        llm_key = settings.GROQ_API_KEY or settings.OPENAI_API_KEY or os.getenv("GROQ_API_KEY") or os.getenv("OPENAI_API_KEY")
        if use_llm and llm_key:
            try:
                return self._call_openai_llm(
                    llm_key, target_ip, total_devices, risk_counts, anomalies, surveillance_count
                )
            except Exception as exc:
                logger.warning("LLM API call failed — falling back to template generator: %s", exc)

        # High-quality fallback summary
        return self._generate_template_summary(
            target_ip, total_devices, risk_counts, anomalies, surveillance_count, critical_high_count
        )

    def _call_openai_llm(
        self,
        api_key: str,
        target_ip: str,
        total_devices: int,
        risk_counts: Dict[str, int],
        anomalies: List[SingleDeviceAIAnalysis],
        surveillance_count: int,
    ) -> str:
        """Call Groq / OpenAI compatible API endpoint to produce NL executive summary."""
        url = settings.LLM_BASE_URL
        model_name = settings.LLM_MODEL

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        prompt = (
            f"You are the AI Intelligence Core of ANISAS (Autonomous Network Intelligence & Security Assessment System).\n"
            f"Generate a concise 3-paragraph executive security intelligence summary for target IP {target_ip}.\n\n"
            f"Scan Telemetry Findings:\n"
            f"- Total Assets Discovered: {total_devices}\n"
            f"- Risk Breakdown: {risk_counts}\n"
            f"- Surveillance / CCTV / NVR Hardware Discovered: {surveillance_count}\n"
            f"- Anomalous Devices Identified: {len(anomalies)}\n"
            f"Provide an Executive Summary, Key Vulnerability Drivers, and Actionable Remediation Steps."
        )

        payload = {
            "model": model_name,
            "messages": [
                {"role": "system", "content": "You are a cyber security intelligence report assistant."},
                {"role": "user", "content": prompt},
            ],
            "max_tokens": 400,
            "temperature": 0.3,
        }

        resp = requests.post(url, headers=headers, json=payload, timeout=15)
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"].strip()

    def _generate_template_summary(
        self,
        target_ip: str,
        total_devices: int,
        risk_counts: Dict[str, int],
        anomalies: List[SingleDeviceAIAnalysis],
        surveillance_count: int,
        critical_high_count: int,
    ) -> str:
        """Rule-based natural language template summary generator."""
        lines = [
            f"EXECUTIVE SECURITY INTELLIGENCE SUMMARY — TARGET IP {target_ip}",
            "=" * 65,
            f"ANISAS completed autonomous network recon and intelligence analysis across {total_devices} active hosts.",
            f"Risk Posture Assessment: {risk_counts.get('CRITICAL', 0)} Critical, {risk_counts.get('HIGH', 0)} High, {risk_counts.get('MEDIUM', 0)} Medium, and {risk_counts.get('LOW', 0)} Low risk assets.",
            "",
            "KEY FINDINGS & THREAT PROFILE:",
        ]

        if surveillance_count > 0:
            lines.append(f"• Identified {surveillance_count} surveillance / CCTV / NVR device(s) active on the network.")

        if len(anomalies) > 0:
            lines.append(f"• Flagged {len(anomalies)} anomalous device(s) deviating from baseline subnet behavior.")
            for a in anomalies:
                lines.append(f"  - Host {a.ip}: {a.anomaly.reason}")
        else:
            lines.append("• No anomalous rogue devices detected relative to baseline subnet rules.")

        if critical_high_count > 0:
            lines.append("• Elevated risk detected due to unencrypted management protocols (Telnet/RTSP) or critical CVSS exposure.")

        lines.extend([
            "",
            "RECOMMENDED REMEDIATION ACTIONS:",
            "1. Isolate and review permissions for all exposed surveillance RTSP (port 554) video streams.",
            "2. Disable unencrypted Telnet (port 23) in favor of SSH across all network hardware.",
            "3. Enforce strict VLAN isolation between IoT/surveillance hardware and core corporate subnets.",
        ])

        return "\n".join(lines)
