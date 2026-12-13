"""Explainability Service.

Provides evidence-grounded risk explainability and remediation synthesis.
Combines deterministic structured analysis with optional LLM narrative generation.

CRITICAL ARCHITECTURE INVARIANT:
The LLM/AI NEVER determines risk scores, severities, or policy decisions.
It only produces descriptive explanations based on deterministic evidence.
"""
import logging
from typing import Optional

from app.core.config import settings
from app.engine.ai.providers import NVIDIANIMProvider

logger = logging.getLogger(__name__)


class ExplainabilityService:
    """Service generating explainability narratives for scans."""

    @staticmethod
    def generate_explanation(scan_report: dict) -> dict:
        """Synthesize explainability from canonical scan report data.

        Always produces deterministic explanation. Enriches with NVIDIA NIM if configured and reachable.
        """
        summary = scan_report.get("summary", {})
        findings = scan_report.get("findings", [])
        metrics = scan_report.get("metrics_breakdown", {})
        policy = scan_report.get("policy_decision", "ALLOW")

        score = summary.get("overall_score", 0.0)
        level = summary.get("risk_level", "LOW")
        confidence = summary.get("confidence", 0.5)
        quality = summary.get("data_quality", "UNKNOWN")

        # 1. Deterministic evidence analysis
        top_category = max(metrics.items(), key=lambda kv: kv[1])[0] if metrics else "none"
        critical_count = sum(1 for f in findings if f.get("severity") == "CRITICAL")
        high_count = sum(1 for f in findings if f.get("severity") == "HIGH")

        # Build grounded narrative
        lines = []
        lines.append(f"Scan evaluated an overall risk score of {score}/100 resulting in a {level} risk classification.")
        if critical_count > 0 or high_count > 0:
            lines.append(f"Identified {critical_count} critical and {high_count} high-severity risk factors primarily driven by {top_category.capitalize()} signals.")
        else:
            lines.append(f"No critical or high severity vulnerabilities detected across ingested components.")

        if policy == "BLOCK":
            lines.append("Deployment blocked by organizational security policy due to exceeding acceptable risk thresholds.")
        elif policy == "REVIEW":
            lines.append("Security team manual review requested before promoting to production.")
        else:
            lines.append("Security policy evaluation resulted in ALLOW.")

        deterministic_summary = " ".join(lines)

        # 2. Key recommended actions
        recommendations = []
        for f in findings[:3]:
            rem = f.get("remediation", {})
            action = rem.get("recommended_action") or rem.get("action")
            if action:
                recommendations.append(f"{f.get('component_name', 'Component')}: {action}")

        result = {
            "deterministic_summary": deterministic_summary,
            "primary_risk_driver": top_category,
            "confidence_assessment": f"{int(confidence * 100)}% confidence ({quality} data quality)",
            "policy_impact": f"Policy decision: {policy}",
            "recommendations": recommendations,
            "llm_summary": None,
            "llm_status": "disabled" if not settings.ENABLE_LLM else "offline",
        }

        # 3. Optional NVIDIA NIM narrative (strictly non-authoritative)
        provider = NVIDIANIMProvider()
        result["llm_provider"] = provider.name if provider.is_available() else "deterministic-security-analyst"
        if settings.ENABLE_LLM or provider.is_available():
            if not provider.is_available():
                logger.warning("SCS_NVIDIA_NIM_API_KEY is not configured. Using deterministic explanation.")
                result["llm_status"] = "offline"
                return result

            system_prompt = "You are a concise application security explainability assistant."
            prompt = (
                f"Summarize this deterministic security evidence in 2 sentences. "
                f"DO NOT invent facts or change numbers. "
                f"Score: {score}/100 ({level}). Primary driver: {top_category}. Policy: {policy}. Critical issues: {critical_count}."
            )
            llm_resp = provider.generate(prompt=prompt, system_prompt=system_prompt, expect_json=False)
            if llm_resp:
                result["llm_summary"] = llm_resp
                result["llm_status"] = "online"
            else:
                result["llm_status"] = "unavailable"

        return result
