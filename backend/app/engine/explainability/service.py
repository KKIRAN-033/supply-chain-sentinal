"""Explainability Service.

Provides evidence-grounded risk explainability and remediation synthesis.
Combines deterministic structured analysis with optional LLM narrative generation.

CRITICAL ARCHITECTURE INVARIANT:
The LLM/AI NEVER determines risk scores, severities, or policy decisions.
It only produces descriptive explanations based on deterministic evidence.
"""
import html
import logging
import re
from typing import Optional

from app.core.config import settings
from app.engine.ai.providers import NVIDIANIMProvider

logger = logging.getLogger(__name__)


def _sanitize_llm_text(text: str, max_len: int = 1200) -> str:
    """Strip HTML/script tags, control chars, and bound untrusted LLM text output (ISS-31)."""
    clean = html.unescape(str(text or ""))
    clean = re.sub(r"(?is)<script.*?>.*?</script>", "", clean)
    clean = re.sub(r"(?is)<[^>]+>", "", clean)
    clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", clean)
    return clean.strip()[:max_len]


class ExplainabilityService:
    """Service generating explainability narratives for scans."""

    @staticmethod
    def generate_explanation(scan_report: dict, *, allow_llm: bool = False) -> dict:
        """Synthesize explainability from canonical scan report data.

        Always produces deterministic explanation. Enriches with NVIDIA NIM ONLY when
        explicitly permitted (allow_llm=True), ENABLE_LLM is True, and a provider is configured (ISS-31).
        """
        summary = scan_report.get("summary", {})
        findings = scan_report.get("findings", [])
        metrics = scan_report.get("metrics_breakdown", {})
        policy = scan_report.get("policy_decision", "ALLOW")

        score = summary.get("overall_score", 0.0)
        level = summary.get("risk_level", "LOW")
        raw_conf = summary.get("confidence")
        confidence = float(raw_conf) if raw_conf is not None else None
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

        conf_label = f"{int(confidence * 100)}% confidence" if confidence is not None else "Unknown confidence"
        result = {
            "deterministic_summary": deterministic_summary,
            "primary_risk_driver": top_category,
            "confidence_assessment": f"{conf_label} ({quality} data quality)",
            "policy_impact": f"Policy decision: {policy}",
            "recommendations": recommendations,
            "llm_summary": None,
            "llm_status": "disabled" if not settings.ENABLE_LLM else "deferred",
        }

        # 3. Optional NVIDIA NIM narrative (strictly non-authoritative, gated on ENABLE_LLM AND allow_llm — ISS-31)
        provider = NVIDIANIMProvider()
        llm_enabled = bool(settings.ENABLE_LLM) and provider.is_available()
        result["llm_provider"] = provider.name if llm_enabled else "deterministic-security-analyst"
        if not settings.ENABLE_LLM:
            result["llm_status"] = "disabled"
            return result
        if not allow_llm:
            return result
        if not provider.is_available():
            logger.warning("SCS_NVIDIA_NIM_API_KEY is not configured. Using deterministic explanation.")
            result["llm_status"] = "offline"
            return result

        system_prompt = "You are a concise application security explainability assistant."
        prompt = (
            "Summarize this deterministic security evidence in 2 sentences. "
            "DO NOT invent facts or change numbers.\n"
            f"<<<EVIDENCE>>>\nScore: {score}/100 ({level}). Primary driver: {top_category}. "
            f"Policy: {policy}. Critical issues: {critical_count}.\n<<<END_EVIDENCE>>>"
        )
        llm_resp = provider.generate(prompt=prompt, system_prompt=system_prompt, expect_json=False)
        if llm_resp:
            result["llm_summary"] = _sanitize_llm_text(llm_resp)
            result["llm_status"] = "online"
        else:
            result["llm_status"] = "unavailable"

        return result
