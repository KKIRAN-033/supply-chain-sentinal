"""Deterministic risk engine.

The authoritative security decision core.
Combines weighted signals from all analysis engines with threat-dominance
floors so confirmed critical vulnerabilities and malicious packages cannot
be diluted into LOW or MEDIUM risk.

CRITICAL: LLM/AI never determines the final score.
"""
import logging
from collections import defaultdict
from typing import Optional

from app.core.constants import DataQuality, score_to_risk_level

logger = logging.getLogger(__name__)

# Category weights for baseline score composition
CATEGORY_WEIGHTS = {
    "VULNERABILITY": 0.40,
    "BEHAVIORAL": 0.20,
    "TYPOSQUATTING": 0.20,
    "REPUTATION": 0.10,
    "DEPENDENCY_HEALTH": 0.10,
}

# Threat categories whose confirmed severity must never be diluted by zeros elsewhere
_THREAT_CATEGORIES = {"VULNERABILITY", "BEHAVIORAL", "TYPOSQUATTING", "REPUTATION"}
_VERIFIED_VULN_SOURCES = {"local", "osv", "ghsa", "nvd", "cisa_kev", "cve_cna"}
_VERIFIED_MALICIOUS_SOURCES = {"reputation_db", "osv", "ghsa"}
_CONFIRMED_CONFIDENCE_THRESHOLD = 0.75
_VERIFIED_HEURISTIC_CONFIDENCE_THRESHOLD = 0.85


def _extract_confidence(finding: dict, evidence: dict) -> float:
    raw = finding.get("confidence", evidence.get("confidence", 0.5))
    try:
        return max(0.0, min(1.0, float(raw)))
    except (TypeError, ValueError):
        return 0.5


def _compute_threat_floor(findings: list[dict]) -> float:
    """Compute a deterministic minimum risk score ONLY from verified high-impact threats.

    Low-confidence findings or unverified heuristics (such as unconfirmed
    behavioral or typosquatting alerts) do not enforce dominance floors and
    contribute strictly through weighted category scoring.
    """
    floor = 0.0
    for f in findings:
        category = (f.get("category") or "").upper()
        severity = (f.get("severity") or "").upper()
        evidence = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        source = str(evidence.get("source") or "").strip().lower()
        rep_status = str(evidence.get("status") or "").strip().lower()
        cve_id = str(f.get("cve_id") or evidence.get("cve_id") or "").strip()
        explicitly_verified = evidence.get("verified")
        conf = _extract_confidence(f, evidence)

        if explicitly_verified is False:
            continue

        is_kev = bool(evidence.get("is_kev") or f.get("is_kev"))
        src_tokens = {s.strip() for s in source.split(",") if s.strip()}
        is_confirmed_malicious = (
            category == "REPUTATION"
            and rep_status == "malicious"
            and (bool(src_tokens & _VERIFIED_MALICIOUS_SOURCES) or explicitly_verified is True)
            and conf >= _CONFIRMED_CONFIDENCE_THRESHOLD
        )
        is_verified_kev = (
            is_kev
            and (bool(src_tokens & _VERIFIED_VULN_SOURCES) or bool(cve_id) or explicitly_verified is True)
            and conf >= _CONFIRMED_CONFIDENCE_THRESHOLD
        )

        if is_confirmed_malicious or is_verified_kev:
            floor = max(floor, 90.0)
            continue

        if category == "VULNERABILITY":
            has_advisory_proof = bool(cve_id) or bool(src_tokens & _VERIFIED_VULN_SOURCES) or explicitly_verified is True
            if not (has_advisory_proof and conf >= _CONFIRMED_CONFIDENCE_THRESHOLD):
                continue
        elif category in ("BEHAVIORAL", "TYPOSQUATTING"):
            if not (explicitly_verified is True and conf >= _VERIFIED_HEURISTIC_CONFIDENCE_THRESHOLD):
                continue
        else:
            continue

        if severity == "CRITICAL":
            floor = max(floor, 82.0)
        elif severity == "HIGH":
            floor = max(floor, 62.0)
        elif severity == "MEDIUM":
            floor = max(floor, 32.0)

    return floor


def calculate_risk(
    findings: list[dict],
    blast_radius: dict = None,
    provider_status: Optional[dict] = None,
) -> dict:
    """Calculate deterministic risk score from processed findings.

    Args:
        findings: Processed security findings.
        blast_radius: Optional blast radius summary from DependencyGraph.
        provider_status: Optional intelligence provider health summary.
    """
    # Exclude suppressed findings from active scoring, counts, and confidence (ISS-43)
    active_findings = [f for f in (findings or []) if not f.get("is_suppressed")]
    if not active_findings:
        if provider_status and provider_status.get("all_succeeded") is True:
            quality = DataQuality.COMPLETE.value
            confidence = 0.85
        elif provider_status and provider_status.get("any_failed"):
            quality = DataQuality.PARTIAL.value
            confidence = 0.5
        else:
            quality = DataQuality.MINIMAL.value
            confidence = 0.5

        return {
            "risk_score": 0.0,
            "risk_level": "LOW",
            "confidence": confidence,
            "data_quality": quality,
            "risk_factors": [],
            "metrics_breakdown": {cat: 0 for cat in CATEGORY_WEIGHTS},
            "vulnerable_count": 0,
            "suspicious_count": 0,
            "outdated_count": 0,
        }

    # Group findings by category
    by_category: dict[str, list[dict]] = defaultdict(list)
    for f in active_findings:
        by_category[(f.get("category") or "UNKNOWN").upper()].append(f)

    # Calculate per-category scores
    category_scores = {}
    for category in CATEGORY_WEIGHTS:
        cat_findings = by_category.get(category, [])
        if cat_findings:
            max_score = max(float(f.get("score") or 0.0) for f in cat_findings)
            count_factor = min(len(cat_findings) * 5, 20)
            category_scores[category] = min(max_score + count_factor, 100.0)
        else:
            category_scores[category] = 0.0

    # Calculate weighted baseline score
    weighted_score = sum(
        category_scores.get(cat, 0.0) * weight
        for cat, weight in CATEGORY_WEIGHTS.items()
    )

    # Apply blast radius boost
    if blast_radius and blast_radius.get("total_affected_components", 0) > 3:
        blast_boost = min(blast_radius["total_affected_components"] * 2, 15)
        weighted_score = min(weighted_score + blast_boost, 100.0)

    # Enforce deterministic threat-dominance floor
    threat_floor = _compute_threat_floor(active_findings)
    risk_score = min(round(max(weighted_score, threat_floor), 1), 100.0)

    # Confidence calculation: weight threat findings higher than hygiene findings so health rules cannot mask low-confidence vulns
    weighted_conf_num = 0.0
    weighted_conf_den = 0.0
    for f in active_findings:
        c_val = _extract_confidence(f, f.get("evidence") if isinstance(f.get("evidence"), dict) else {})
        cat_w = 0.2 if (f.get("category") or "").upper() == "DEPENDENCY_HEALTH" else 1.0
        weighted_conf_num += c_val * cat_w
        weighted_conf_den += cat_w
    avg_confidence = (weighted_conf_num / weighted_conf_den) if weighted_conf_den > 0 else 0.5

    # Data quality assessment: split comma-joined multi-source strings into distinct canonical tokens (ISS-43)
    sources: set[str] = set()
    for f in active_findings:
        ev = f.get("evidence")
        if isinstance(ev, dict) and ev.get("source"):
            for tok in str(ev["source"]).split(","):
                clean_tok = tok.strip().lower()
                if clean_tok:
                    sources.add(clean_tok)
    has_provider_failures = bool(provider_status and provider_status.get("any_failed"))

    if has_provider_failures:
        data_quality = DataQuality.PARTIAL.value
    elif len(sources) >= 2 and avg_confidence > 0.7:
        data_quality = DataQuality.COMPLETE.value
    elif len(sources) >= 1 and avg_confidence > 0.5:
        data_quality = DataQuality.PARTIAL.value
    else:
        data_quality = DataQuality.MINIMAL.value

    # Top 5 contributing findings
    risk_factors = []
    for f in sorted(active_findings, key=lambda x: float(x.get("score") or 0.0), reverse=True)[:5]:
        risk_factors.append(
            {
                "category": f.get("category"),
                "component": f.get("component_name"),
                "severity": f.get("severity"),
                "score_contribution": f.get("score", 0),
                "title": f.get("title"),
            }
        )

    vuln_count = len(by_category.get("VULNERABILITY", []))
    suspicious_count = (
        len(by_category.get("BEHAVIORAL", []))
        + len(by_category.get("TYPOSQUATTING", []))
        + len(by_category.get("REPUTATION", []))
    )
    outdated_count = len(by_category.get("DEPENDENCY_HEALTH", []))

    return {
        "risk_score": risk_score,
        "risk_level": score_to_risk_level(risk_score).value,
        "confidence": round(avg_confidence, 2),
        "data_quality": data_quality,
        "risk_factors": risk_factors,
        "metrics_breakdown": {
            "vulnerability": category_scores.get("VULNERABILITY", 0.0),
            "behavioral": category_scores.get("BEHAVIORAL", 0.0),
            "typosquatting": category_scores.get("TYPOSQUATTING", 0.0),
            "reputation": category_scores.get("REPUTATION", 0.0),
            "health": category_scores.get("DEPENDENCY_HEALTH", 0.0),
        },
        "vulnerable_count": vuln_count,
        "suspicious_count": suspicious_count,
        "outdated_count": outdated_count,
    }
