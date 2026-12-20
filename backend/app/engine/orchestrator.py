"""Scan orchestrator — the core scan pipeline.

This function is the single entry point for scan execution.
It is deliberately decoupled from FastAPI so it can be moved to
Celery/Redis workers in the future.
"""
import logging
import traceback
from datetime import datetime, timezone
from typing import Callable, Optional

from sqlalchemy.orm import Session

from app.core.constants import ScanStatus
from app.core.security import utc_now
from app.db import repositories as repo
from app.engine.parser import detect_format, parse, extract_provenance
from app.engine.normalizer import normalize
from app.engine.dependency_graph import DependencyGraph
from app.engine.intelligence.sync_service import enrich_scan_with_intelligence
from app.engine.rules.behavioral import analyze_behavioral
from app.engine.rules.typosquatting import analyze_typosquatting
from app.engine.rules.reputation import analyze_reputation
from app.engine.rules.health import analyze_health
from app.engine.signal_processor import process_signals
from app.engine.context_engine import apply_context
from app.engine.blast_radius import analyze_blast_radius
from app.engine.scoring.risk_engine import calculate_risk
from app.engine.policy.policy_engine import evaluate_policy
from app.engine.remediation.remediation_engine import generate_remediation

logger = logging.getLogger(__name__)


def _ensure_not_aborted(should_abort: Optional[Callable[[], bool]], scan_id: str, stage: str) -> None:
    if should_abort and should_abort():
        raise repo.StaleLeaseError(f"Aborted scan {scan_id} before {stage}: worker lease no longer held")


def run_scan(
    scan_id: str,
    raw_content: str,
    db: Session,
    should_abort: Optional[Callable[[], bool]] = None,
    lease: Optional[repo.ScanLease] = None,
):
    """Execute the full scan pipeline.
    
    This function is portable — it only needs a scan_id, raw content,
    and a DB session. It does not import FastAPI.
    """
    try:
        scan = repo.get_scan(db, scan_id)
        if not scan:
            logger.error(f"Scan {scan_id} not found")
            return
        _ensure_not_aborted(should_abort, scan_id, "PARSING")

        project = repo.get_project(db, scan.project_id)
        environment = project.environment if project else "production"
        criticality = project.criticality if project else "medium"

        # ── STAGE 1: Parsing ──
        _update_status(db, scan_id, ScanStatus.PARSING, lease=lease)
        fmt = detect_format(raw_content, scan.input_format or "auto")
        if fmt.value in ("unknown", "unknown_json"):
            _fail_scan(db, scan_id, "UNSUPPORTED_FORMAT", "Unsupported input format: schema not recognized", lease=lease)
            return
        if fmt.value == "malformed_json":
            _fail_scan(db, scan_id, "INVALID_SBOM", "Malformed JSON syntax in input file", lease=lease)
            return

        try:
            components = parse(raw_content, fmt)
        except Exception as e:
            _fail_scan(db, scan_id, "INVALID_SBOM", f"Parse error: {str(e)}", lease=lease)
            return

        if not components:
            _fail_scan(db, scan_id, "INVALID_SBOM", "No components found in input", lease=lease)
            return

        provenance = extract_provenance(raw_content, fmt)
        existing_prov = scan.provenance if isinstance(scan.provenance, dict) else {}
        for prov_key in ("manifest_path", "commit_sha", "repository"):
            if existing_prov.get(prov_key):
                provenance[prov_key] = existing_prov[prov_key]
        _ensure_not_aborted(should_abort, scan_id, "NORMALIZING")
        repo.update_scan(
            db, scan_id,
            lease=lease,
            input_format=fmt.value,
            spec_version=provenance.get("spec_version"),
            serial_number=provenance.get("serial_number"),
            provenance=provenance,
        )

        # ── STAGE 2: Normalization ──
        _update_status(db, scan_id, ScanStatus.NORMALIZING, lease=lease)
        components = normalize(components, scan.input_ecosystem or "")

        # Persist components idempotently inside lease-fenced transaction
        _ensure_not_aborted(should_abort, scan_id, "SAVE_COMPONENTS")
        repo.save_components(db, scan_id, [c.to_db_dict() for c in components], lease=lease)
        repo.update_scan(db, scan_id, lease=lease, total_components=len(components))

        # ── STAGE 3: Dependency Graph ──
        _ensure_not_aborted(should_abort, scan_id, "BUILDING_GRAPH")
        _update_status(db, scan_id, ScanStatus.BUILDING_GRAPH, lease=lease)
        dep_graph = DependencyGraph()
        dep_graph.build_from_components(components)
        edges = dep_graph.get_all_edges()
        # Always replace dependency edges (including empty graph) so retries leave no partial edges
        repo.save_dependencies(db, scan_id, edges or [], lease=lease)

        # ── STAGE 4 & 5: Intelligence Enrichment & Security Analysis ──
        _ensure_not_aborted(should_abort, scan_id, "ENRICHING")
        _update_status(db, scan_id, ScanStatus.ENRICHING, lease=lease)
        vuln_findings, intel_provenance = enrich_scan_with_intelligence(db, components)

        _ensure_not_aborted(should_abort, scan_id, "ANALYZING")
        _update_status(db, scan_id, ScanStatus.ANALYZING, lease=lease)
        all_findings = list(vuln_findings)

        # Behavioral engine
        behavioral_findings = analyze_behavioral(components)
        all_findings.extend(behavioral_findings)

        # Typosquatting engine
        typo_findings = analyze_typosquatting(components)
        all_findings.extend(typo_findings)

        # Reputation engine
        rep_findings = analyze_reputation(components)
        all_findings.extend(rep_findings)

        # Health engine
        health_findings = analyze_health(components)
        all_findings.extend(health_findings)

        # ── STAGE 6: Signal Processing ──
        processed_findings = process_signals(all_findings)

        # ── STAGE 7: Context ──
        contextual_findings = apply_context(processed_findings, environment, criticality)

        # ── STAGE 8: Blast Radius ──
        blast_radius = analyze_blast_radius(contextual_findings, dep_graph)

        # ── STAGE 9: Remediation ──
        contextual_findings = generate_remediation(
            contextual_findings,
            manifest_path=provenance.get("manifest_path"),
            input_format=fmt.value,
        )

        # ── STAGE 10: Risk Scoring ──
        _ensure_not_aborted(should_abort, scan_id, "SCORING")
        _update_status(db, scan_id, ScanStatus.SCORING, lease=lease)
        provider_status = _derive_provider_status(intel_provenance)
        risk_result = calculate_risk(contextual_findings, blast_radius, provider_status=provider_status)

        # ── STAGE 11: Policy ──
        _ensure_not_aborted(should_abort, scan_id, "APPLYING_POLICY")
        _update_status(db, scan_id, ScanStatus.APPLYING_POLICY, lease=lease)
        policies = repo.get_policies(db, scan.project_id)
        active_env_policies = [
            p
            for p in (policies or [])
            if getattr(p, "is_active", True)
            and (not getattr(p, "environment", None) or p.environment.lower() == environment.lower())
        ]
        decision_rank = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}
        if active_env_policies:
            evaluated = [
                evaluate_policy(
                    risk_result["risk_level"],
                    risk_result["risk_score"],
                    environment,
                    p.rules,
                )
                for p in active_env_policies
            ]
            policy_result = max(
                evaluated,
                key=lambda r: decision_rank.get(str(r.get("decision") or "ALLOW").upper(), 0),
            )
        else:
            policy_result = evaluate_policy(
                risk_result["risk_level"],
                risk_result["risk_score"],
                environment,
                None,
            )

        # ── STAGE 12: Persist Results ──
        _ensure_not_aborted(should_abort, scan_id, "PERSIST")

        repo.save_findings(db, scan_id, contextual_findings, lease=lease)

        repo.update_scan(
            db, scan_id,
            lease=lease,
            status=ScanStatus.COMPLETED.value,
            overall_score=risk_result["risk_score"],
            risk_level=risk_result["risk_level"],
            confidence=risk_result["confidence"],
            data_quality=risk_result["data_quality"],
            policy_decision=policy_result["decision"],
            vulnerable_count=risk_result["vulnerable_count"],
            suspicious_count=risk_result["suspicious_count"],
            outdated_count=risk_result["outdated_count"],
            metrics_breakdown=risk_result["metrics_breakdown"],
            intelligence_provenance=intel_provenance,
            completed_at=utc_now(),
        )

        # Save risk history idempotently & fenced
        severity_counts = _count_severities(contextual_findings)
        repo.save_risk_history(
            db, scan.project_id, scan_id,
            score=risk_result["risk_score"],
            risk_level=risk_result["risk_level"],
            confidence=risk_result["confidence"],
            total_findings=len(contextual_findings),
            critical_count=severity_counts.get("CRITICAL", 0),
            high_count=severity_counts.get("HIGH", 0),
            medium_count=severity_counts.get("MEDIUM", 0),
            low_count=severity_counts.get("LOW", 0),
            lease=lease,
        )

        # Audit log (scoped strictly to owning organization & initiating user — ISS-25)
        repo.save_audit_event(
            db, "scan_completed", "scan", scan_id,
            {
                "project_id": scan.project_id,
                "risk_score": risk_result["risk_score"],
                "risk_level": risk_result["risk_level"],
                "findings_count": len(contextual_findings),
                "policy_decision": policy_result["decision"],
            },
            org_id=project.organization_id if project else None,
            user_id=getattr(scan, "created_by", None),
            lease=lease,
        )

        logger.info(
            f"Scan {scan_id} completed: score={risk_result['risk_score']}, "
            f"level={risk_result['risk_level']}, "
            f"decision={policy_result['decision']}, "
            f"findings={len(contextual_findings)}"
        )

    except repo.StaleLeaseError:
        db.rollback()
        logger.warning(f"Scan {scan_id} halted: stale lease rejected at transaction boundary")
        raise
    except Exception as e:
        logger.error("Scan %s failed (%s)", scan_id, type(e).__name__, exc_info=True)
        safe_msg = f"Scan execution failed ({type(e).__name__})."
        try:
            _fail_scan(db, scan_id, "SCAN_ERROR", safe_msg, lease=lease)
        except repo.StaleLeaseError:
            db.rollback()
            logger.warning(f"Scan {scan_id} error persistence aborted: stale lease")
            raise


def _derive_provider_status(intel_provenance: Optional[dict]) -> Optional[dict]:
    """Derive provider health status for risk engine from scan intelligence provenance (ISS-03 / ISS-30)."""
    if not isinstance(intel_provenance, dict):
        return None
    sources = intel_provenance.get("sources")
    if not isinstance(sources, dict) or not sources:
        return None
    failed_sources = [
        name
        for name, info in sources.items()
        if isinstance(info, dict)
        and (
            str(info.get("status") or "").upper() in ("UNAVAILABLE", "DEGRADED", "ERROR")
            or bool(info.get("last_error"))
        )
    ]
    live_osv_err = bool(intel_provenance.get("live_osv_error"))
    incomplete = int(intel_provenance.get("incomplete_coverage_count") or 0) > 0
    any_failed = bool(failed_sources or live_osv_err or incomplete)
    all_succeeded = not any_failed and all(
        isinstance(info, dict) and str(info.get("status") or "").upper() in ("FRESH", "OK", "SYNCED")
        for info in sources.values()
    )
    return {
        "any_failed": any_failed,
        "all_succeeded": all_succeeded,
        "failed_sources": failed_sources,
        "live_osv_error": live_osv_err,
        "incomplete_coverage": incomplete,
    }


def _update_status(db: Session, scan_id: str, status: ScanStatus, lease: Optional[repo.ScanLease] = None):
    """Update scan status within optional active lease."""
    repo.update_scan(db, scan_id, lease=lease, status=status.value)
    logger.info(f"Scan {scan_id} -> {status.value}")


def _fail_scan(
    db: Session,
    scan_id: str,
    error_code: str,
    message: str,
    lease: Optional[repo.ScanLease] = None,
):
    """Mark scan as failed cleanly while cleaning partial scan artifacts."""
    repo.cleanup_partial_scan_artifacts(db, scan_id, lease=lease)
    repo.update_scan(
        db, scan_id,
        lease=lease,
        status=ScanStatus.FAILED.value,
        error_code=error_code,
        error_message=message,
        completed_at=utc_now(),
    )
    scan_obj = repo.get_scan(db, scan_id)
    proj_obj = repo.get_project(db, scan_obj.project_id) if scan_obj else None
    repo.save_audit_event(
        db, "scan_failed", "scan", scan_id,
        {
            "project_id": scan_obj.project_id if scan_obj else None,
            "error_code": error_code,
            "error_message": message,
        },
        org_id=proj_obj.organization_id if proj_obj else None,
        user_id=getattr(scan_obj, "created_by", None) if scan_obj else None,
        lease=lease,
    )
    logger.error(f"Scan {scan_id} FAILED: [{error_code}] {message}")


def _count_severities(findings: list[dict]) -> dict:
    """Count findings by severity."""
    counts = {}
    for f in findings:
        sev = f.get("severity", "UNKNOWN")
        counts[sev] = counts.get(sev, 0) + 1
    return counts
