"""Scan API endpoints with RBAC, organization isolation, upload validation, and durable job queuing."""
import os
import re
from typing import Optional

import networkx as nx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.constants import SCAN_MESSAGES, SCAN_PROGRESS, ScanStatus
from app.core.security import (
    assert_org_access,
    compute_sha256,
    get_authorized_active_project,
    get_authorized_project,
    get_authorized_scan,
    get_current_principal,
    require_roles,
    sanitize_filename,
)
from app.db import repositories as repo
from app.db.base import get_db
from app.engine.ai.context import clean_fixed_versions, infer_component_ecosystem
from app.engine.blast_radius import analyze_blast_radius
from app.engine.comparator import compare_scans
from app.engine.dependency_graph import DependencyGraph
from app.engine.explainability.service import ExplainabilityService
from app.engine.intelligence.sync_service import get_intelligence_freshness_report
from app.engine.intelligence.versioning import is_target_version_safe
from app.engine.scoring.risk_engine import calculate_risk
from app.engine.worker import execute_scan_job, scan_worker
from app.schemas.components import CanonicalComponent
from app.schemas.scans import ScanCreateRequest

_SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
    "NONE": 0,
}

router = APIRouter(tags=["scans"])

_MANIFEST_PATH_RE = re.compile(r"^[A-Za-z0-9@._/\-]+$")


def _sanitize_manifest_path(raw: Optional[str]) -> Optional[str]:
    """Validate optional manifest_path against traversal/control characters while preserving directory paths."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().replace("\\", "/").lstrip("/")
    if not cleaned:
        return None
    if ".." in cleaned.split("/") or len(cleaned) > 300 or not _MANIFEST_PATH_RE.fullmatch(cleaned):
        raise HTTPException(
            status_code=422,
            detail={"code": "INVALID_MANIFEST_PATH", "message": "Invalid manifest_path format"},
        )
    return cleaned


@router.post("/projects/{project_id}/scans", status_code=202)
def create_scan(
    project_id: str,
    req: ScanCreateRequest,
    background_tasks: BackgroundTasks,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Create and enqueue a durable scan job. Returns 202 immediately."""
    project = get_authorized_active_project(db, project_id, principal)

    if not req.raw_content or not req.raw_content.strip():
        raise HTTPException(
            status_code=400,
            detail={"code": "INVALID_SBOM", "message": "raw_content is required"},
        )

    if "\x00" in req.raw_content:
        raise HTTPException(
            status_code=400,
            detail={"code": "INVALID_SBOM", "message": "raw_content contains invalid null bytes"},
        )

    try:
        content_bytes = req.raw_content.encode("utf-8")
    except UnicodeEncodeError:
        raise HTTPException(
            status_code=400,
            detail={"code": "INVALID_SBOM", "message": "raw_content must be valid UTF-8 text"},
        )

    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    if len(content_bytes) > max_bytes:
        raise HTTPException(
            status_code=400,
            detail={
                "code": "UPLOAD_TOO_LARGE",
                "message": f"Content exceeds {settings.MAX_UPLOAD_SIZE_MB}MB limit",
            },
        )

    sbom_hash = compute_sha256(content_bytes)
    safe_manifest_path = _sanitize_manifest_path(getattr(req, "manifest_path", None))
    initial_provenance = {"manifest_path": safe_manifest_path} if safe_manifest_path else None

    scan = repo.create_scan(
        db,
        project_id,
        input_format=req.input_type if req.input_type != "auto" else None,
        ecosystem=req.ecosystem,
        source=req.source,
        sbom_hash=sbom_hash,
        created_by=principal["id"],
        provenance=initial_provenance,
    )

    repo.create_scan_job(
        db,
        scan_id=scan.id,
        project_id=project_id,
        raw_content=req.raw_content,
        max_attempts=settings.SCAN_JOB_MAX_ATTEMPTS,
    )

    repo.save_audit_event(
        db,
        "scan_started",
        "scan",
        scan.id,
        {
            "project_id": project_id,
            "input_type": req.input_type,
            "sbom_hash": sbom_hash,
        },
        org_id=project.organization_id,
        user_id=principal["id"],
    )

    background_tasks.add_task(execute_scan_job, scan.id)
    scan_worker.notify()

    return {
        "scan_id": scan.id,
        "status": "PENDING",
        "created_at": str(scan.created_at),
    }


@router.get("/scans/{scan_id}/status")
def get_scan_status(
    scan_id: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    scan, _ = get_authorized_scan(db, scan_id, principal)

    status = scan.status or "PENDING"
    try:
        progress = SCAN_PROGRESS.get(ScanStatus(status), 0)
        message = SCAN_MESSAGES.get(ScanStatus(status), "")
    except ValueError:
        progress = 0
        message = status

    result = {
        "scan_id": scan.id,
        "status": status,
        "progress": progress,
        "message": message,
        "created_at": str(scan.created_at),
    }

    if status == "FAILED":
        result["error"] = {
            "code": scan.error_code,
            "message": scan.error_message,
        }

    if status == "COMPLETED":
        result["overall_score"] = scan.overall_score
        result["risk_level"] = scan.risk_level
        result["policy_decision"] = scan.policy_decision

    return result


@router.get("/scans/{scan_id}/report")
def get_scan_report(
    scan_id: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    scan, _ = get_authorized_scan(db, scan_id, principal)

    if scan.status != "COMPLETED":
        raise HTTPException(
            status_code=400,
            detail={"code": "SCAN_NOT_COMPLETE", "message": f"Scan is still {scan.status}"},
        )

    findings = repo.get_findings(db, scan_id)
    components = repo.get_components(db, scan_id)
    deps = repo.get_dependencies(db, scan_id)

    report_dict = {
        "scan_id": scan.id,
        "project_id": scan.project_id,
        "summary": {
            "overall_score": scan.overall_score,
            "risk_level": scan.risk_level,
            "confidence": scan.confidence,
            "data_quality": scan.data_quality,
            "total_dependencies": scan.total_components,
            "vulnerable_count": scan.vulnerable_count,
            "suspicious_count": scan.suspicious_count,
            "outdated_count": scan.outdated_count,
        },
        "metrics_breakdown": scan.metrics_breakdown or {},
        "policy_decision": scan.policy_decision,
        "provenance": getattr(scan, "provenance", None)
        or {
            "format": scan.input_format,
            "sbom_hash": scan.sbom_hash,
            "spec_version": getattr(scan, "spec_version", None),
            "serial_number": getattr(scan, "serial_number", None),
        },
        "intelligence_provenance": getattr(scan, "intelligence_provenance", None),
        "findings": [_finding_response(f) for f in findings],
        "components": [_component_response(c) for c in components],
        "dependencies": [{"parent": d.parent_purl, "child": d.child_purl} for d in deps],
    }
    report_dict["explainability"] = ExplainabilityService.generate_explanation(report_dict)
    return report_dict


@router.get("/scans/{scan_id}/findings")
def get_scan_findings(
    scan_id: str,
    category: str = None,
    severity: str = None,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    get_authorized_scan(db, scan_id, principal)
    findings = repo.get_findings(db, scan_id, category=category, severity=severity)
    return [_finding_response(f) for f in findings]


@router.get("/projects/{project_id}/risk-history")
def get_risk_history(
    project_id: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    get_authorized_project(db, project_id, principal)
    history = repo.get_risk_history(db, project_id)
    return [
        {
            "scan_id": h.scan_id,
            "score": h.score,
            "risk_level": h.risk_level,
            "confidence": h.confidence,
            "total_findings": h.total_findings,
            "critical_count": h.critical_count,
            "high_count": h.high_count,
            "medium_count": h.medium_count,
            "low_count": h.low_count,
            "created_at": str(h.created_at),
        }
        for h in history
    ]


@router.get("/projects/{project_id}/dependencies")
def get_project_dependencies(
    project_id: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    get_authorized_project(db, project_id, principal)
    scans = repo.list_scans(db, project_id)
    if not scans:
        return {"nodes": [], "edges": [], "components": []}
    completed_scans = [s for s in scans if s.status == "COMPLETED"]
    latest = completed_scans[0] if completed_scans else scans[0]
    components = repo.get_components(db, latest.id)
    deps = repo.get_dependencies(db, latest.id)
    findings = repo.get_findings(db, latest.id)

    vuln_map = {}
    for f in findings:
        purl = f.component_purl
        sev = (f.severity or "UNKNOWN").upper()
        if purl not in vuln_map or _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(vuln_map[purl], 0):
            vuln_map[purl] = sev

    nodes = []
    for c in components:
        nodes.append(
            {
                "data": {
                    "id": c.purl,
                    "label": f"{c.name}@{c.version}" if c.version else c.name,
                    "name": c.name,
                    "version": c.version,
                    "ecosystem": c.ecosystem,
                    "is_direct": c.is_direct,
                    "scope": c.scope,
                    "severity": vuln_map.get(c.purl),
                }
            }
        )

    edges = []
    for i, d in enumerate(deps):
        edges.append(
            {
                "data": {
                    "id": f"e{i}",
                    "source": d.parent_purl,
                    "target": d.child_purl,
                }
            }
        )

    return {
        "nodes": nodes,
        "edges": edges,
        "edge_count": len(deps),
        "relationship_evidence": "AVAILABLE" if deps else "UNAVAILABLE",
    }


def _finding_response(f) -> dict:
    return {
        "id": f.id,
        "component_purl": f.component_purl,
        "component_name": f.component_name,
        "category": f.category,
        "severity": f.severity,
        "score": f.score,
        "confidence": f.confidence,
        "title": f.title,
        "description": f.description,
        "cve_id": f.cve_id,
        "evidence": f.evidence,
        "remediation": f.remediation,
        "is_suppressed": f.is_suppressed,
    }


def _component_response(c) -> dict:
    return {
        "purl": c.purl,
        "name": c.name,
        "version": c.version,
        "ecosystem": c.ecosystem,
        "scope": c.scope,
        "is_direct": c.is_direct,
        "is_pinned": c.is_pinned,
    }


@router.get("/scans/{scan_id}/explain")
def get_scan_explanation(
    scan_id: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Fetch structured explainability for a completed scan."""
    report = get_scan_report(scan_id, principal=principal, db=db)
    return ExplainabilityService.generate_explanation(report)


@router.get("/scans/{scan_id}/compare/{base_scan_id}")
def compare_scan_pair(
    scan_id: str,
    base_scan_id: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Compare scan with a specific base scan (both must belong to the same project and organization)."""
    target_scan, _ = get_authorized_scan(db, scan_id, principal)
    base_scan, _ = get_authorized_scan(db, base_scan_id, principal)
    if base_scan.project_id != target_scan.project_id:
        raise HTTPException(
            status_code=400,
            detail={
                "code": "CROSS_PROJECT_COMPARISON",
                "message": "Cannot compare scans from different projects.",
            },
        )
    try:
        return compare_scans(db, base_scan_id, scan_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail={"code": "SCAN_NOT_FOUND", "message": str(e)})


@router.get("/scans/{scan_id}/diff")
def get_scan_diff(
    scan_id: str,
    base_scan_id: str = None,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Compute fix verification diff against previous scan or specified base scan."""
    scan, _ = get_authorized_scan(db, scan_id, principal)
    if base_scan_id:
        base_scan, _ = get_authorized_scan(db, base_scan_id, principal)
        if base_scan.project_id != scan.project_id:
            raise HTTPException(
                status_code=400,
                detail={
                    "code": "CROSS_PROJECT_COMPARISON",
                    "message": "Cannot diff scans from different projects.",
                },
            )

    if not base_scan_id:
        target_comps = repo.get_components(db, scan_id)
        target_ecosystems = {c.ecosystem.lower() for c in target_comps if c.ecosystem and c.scope != "root"}

        all_scans = repo.list_scans(db, scan.project_id)
        prev_scans = [
            s for s in all_scans if s.id != scan_id and s.status == "COMPLETED" and s.created_at <= scan.created_at
        ]

        for prev in prev_scans:
            prev_comps = repo.get_components(db, prev.id)
            prev_ecosystems = {c.ecosystem.lower() for c in prev_comps if c.ecosystem and c.scope != "root"}
            if target_ecosystems and prev_ecosystems and (target_ecosystems & prev_ecosystems):
                base_scan_id = prev.id
                break

    if not base_scan_id:
        findings = repo.get_findings(db, scan_id)
        return {
            "base_scan_id": None,
            "target_scan_id": scan_id,
            "base_score": 0.0,
            "target_score": scan.overall_score or 0.0,
            "risk_delta": 0.0,
            "counts": {
                "resolved": 0,
                "new": 0,
                "still_open": 0,
                "base_total": 0,
                "target_total": len(findings),
            },
            "resolved_findings": [],
            "new_findings": [],
            "still_open_findings": [],
        }

    try:
        return compare_scans(db, base_scan_id, scan_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail={"code": "SCAN_NOT_FOUND", "message": str(e)})


@router.get("/scans/{scan_id}/raw")
def get_scan_raw(
    scan_id: str,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Fetch raw SBOM content if retained (restricted to admin/analyst of owning org)."""
    get_authorized_scan(db, scan_id, principal)

    job = repo.get_scan_job_by_scan_id(db, scan_id)
    if job and job.raw_content:
        return {"raw_content": job.raw_content}

    if settings.RETAIN_RAW_SBOM:
        safe_id = sanitize_filename(scan_id)
        sbom_dir = os.path.realpath(os.path.join(settings.JSON_FALLBACK_DIR, "sboms"))
        path = os.path.realpath(os.path.join(sbom_dir, f"{safe_id}.txt"))
        if os.path.commonpath([sbom_dir, path]) == sbom_dir and os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return {"raw_content": f.read()}

    raise HTTPException(
        status_code=404,
        detail={"code": "CONTENT_NOT_FOUND", "message": "Raw SBOM content is not retained or unavailable"},
    )


# ==============================================================================
# AUDIT LOGS, WHAT-IF SIMULATOR, ATTACK PATHS & MONITORING ENDPOINTS
# ==============================================================================


class SimulateActionItem(BaseModel):
    action: str  # upgrade, remove, replace
    component_purl: str
    target_version: Optional[str] = None


class SimulateRequest(BaseModel):
    action: Optional[str] = None  # upgrade, remove, replace (single-action mode)
    component_purl: Optional[str] = None
    target_version: Optional[str] = None
    actions: Optional[list[SimulateActionItem]] = None  # optional batch mode


@router.get("/audit-logs")
def list_audit_logs(
    org_id: Optional[str] = None,
    project_id: Optional[str] = None,
    limit: int = 100,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Fetch structured audit evidence logs scoped strictly to the caller's organization."""
    if org_id:
        assert_org_access(principal, org_id)
    if project_id:
        get_authorized_project(db, project_id, principal)

    safe_limit = min(max(limit, 1), 500)
    logs = repo.get_audit_logs(
        db,
        org_id=principal["organization_id"],
        project_id=project_id,
        limit=safe_limit,
    )
    return [
        {
            "id": l.id,
            "organization_id": l.organization_id or "org_default",
            "user_id": l.user_id or "system",
            "action": l.action,
            "resource_type": l.resource_type,
            "resource_id": l.resource_id,
            "details": l.details,
            "created_at": str(l.created_at),
        }
        for l in logs
    ]


@router.post("/scans/{scan_id}/simulate")
def simulate_remediation(
    scan_id: str,
    req: SimulateRequest,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Hypothetical What-If simulator: preserves dominance floors, confidence, and blast radius without mutating DB."""
    scan, _ = get_authorized_scan(db, scan_id, principal)
    if scan.status != ScanStatus.COMPLETED.value:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "SCAN_NOT_COMPLETED",
                "message": "What-If simulation requires a completed scan.",
            },
        )

    findings = repo.get_findings(db, scan_id)
    components = repo.get_components(db, scan_id)
    deps = repo.get_dependencies(db, scan_id)
    comp_by_purl = {c.purl: c for c in components if c.purl}
    comp_by_name = {c.name.lower(): c for c in components if c.name}
    orig_score = scan.overall_score or 0.0

    # Normalize into a list of actions so single-action and batch simulation share one deterministic engine
    if req.actions and len(req.actions) > 0:
        action_list = list(req.actions)
    elif req.action and req.component_purl:
        action_list = [
            SimulateActionItem(
                action=req.action,
                component_purl=req.component_purl,
                target_version=req.target_version,
            )
        ]
    else:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "INVALID_SIMULATION_REQUEST",
                "message": "Provide either (action + component_purl) or a non-empty actions list.",
            },
        )

    # Batch mode: apply multiple hypothetical actions together over the same scan snapshot
    if len(action_list) > 1 or (req.actions and len(req.actions) > 0):
        from app.engine.policy.policy_engine import evaluate_policy

        remaining_batch = list(findings)
        mitigated_batch = []
        unmitigated_batch = []
        batch_warnings: list[dict] = []
        dep_graph_batch = DependencyGraph()
        children_by_parent_b: dict[str, list[str]] = {}
        for d in deps:
            children_by_parent_b.setdefault(d.parent_purl, []).append(d.child_purl)
        canon_b = [
            CanonicalComponent(
                component_id=c.purl,
                name=c.name,
                version=c.version or "",
                ecosystem=c.ecosystem or "",
                purl=c.purl,
                scope=c.scope or "runtime",
                is_direct=bool(c.is_direct),
                is_pinned=c.is_pinned,
                dependencies=children_by_parent_b.get(c.purl, []),
            )
            for c in components
            if c.purl
        ]
        if canon_b:
            dep_graph_batch.build_from_components(canon_b)
        sim_graph_batch = dep_graph_batch
        removed_purls_all: set[str] = set()

        for item in action_list:
            tq = (item.component_purl or "").strip()
            act = (item.action or "").strip().lower()
            if act not in ("upgrade", "remove", "replace"):
                raise HTTPException(
                    status_code=422,
                    detail={"code": "INVALID_SIMULATION_ACTION", "message": "Action must be one of: upgrade, remove, replace"},
                )
            if tq in comp_by_purl or tq.startswith("pkg:"):
                matched_f = [f for f in remaining_batch if f.component_purl == tq]
            else:
                matched_p = {c.purl for c in components if c.name and c.name.lower() == tq.lower()}
                matched_f = [
                    f for f in remaining_batch
                    if f.component_purl in matched_p or (f.component_name and f.component_name.lower() == tq.lower())
                ]
            matched_ids = {f.id for f in matched_f}
            if act == "remove":
                tp = {f.component_purl for f in matched_f if f.component_purl}
                if tq in comp_by_purl:
                    tp.add(tq)
                removed_purls_all.update(tp)
                mitigated_batch.extend(matched_f)
                remaining_batch = [f for f in remaining_batch if f.id not in matched_ids]
                batch_warnings.append(
                    {
                        "severity": "WARNING",
                        "code": "REMOVAL_IMPACT_UNKNOWN",
                        "message": f"Removing {tq} may break imports or runtime behavior in dependent modules.",
                    }
                )
            elif act == "replace":
                mitigated_batch.extend(matched_f)
                remaining_batch = [f for f in remaining_batch if f.id not in matched_ids]
                batch_warnings.append(
                    {
                        "severity": "WARNING",
                        "code": "REMOVAL_IMPACT_UNKNOWN",
                        "message": f"Replacing {tq} may require code changes and compatibility testing.",
                    }
                )
            else:  # upgrade
                tver = (item.target_version or "").strip()
                if tver:
                    tc = comp_by_purl.get(tq) or comp_by_name.get(tq.lower())
                    cver = (tc.version or "").strip().lstrip("vV") if tc else ""
                    tclean = tver.lstrip("vV")
                    if cver and tclean:
                        cm, tm = cver.split(".")[0], tclean.split(".")[0]
                        if cm.isdigit() and tm.isdigit() and int(tm) > int(cm):
                            batch_warnings.append(
                                {
                                    "severity": "WARNING",
                                    "code": "MAJOR_VERSION_JUMP",
                                    "message": f"{tq}: Major version jump ({cver} → {tclean}). Breaking changes may occur.",
                                }
                            )
                next_remaining = [f for f in remaining_batch if f.id not in matched_ids]
                for f in matched_f:
                    if not tver:
                        next_remaining.append(f)
                        unmitigated_batch.append(
                            {
                                "finding_id": f.id,
                                "title": f.title,
                                "cve_id": f.cve_id,
                                "reason": "No target version specified for upgrade.",
                            }
                        )
                        continue
                    ev = f.evidence if isinstance(f.evidence, dict) else {}
                    comp_obj = comp_by_purl.get(f.component_purl) or (
                        comp_by_name.get(f.component_name.lower()) if f.component_name else None
                    )
                    eco = infer_component_ecosystem(
                        f.component_purl or (comp_obj.purl if comp_obj else None),
                        (comp_obj.ecosystem if comp_obj else None) or ev.get("ecosystem"),
                        scan.input_format,
                    )
                    safe, reason = is_target_version_safe(
                        tver,
                        ev.get("affected_versions") or [],
                        clean_fixed_versions(ev.get("fixed_versions") or []),
                        eco,
                    )
                    if safe:
                        mitigated_batch.append(f)
                    else:
                        next_remaining.append(f)
                        unmitigated_batch.append(
                            {"finding_id": f.id, "title": f.title, "cve_id": f.cve_id, "reason": reason}
                        )
                remaining_batch = next_remaining

        if removed_purls_all and canon_b:
            kept_b = [c for c in canon_b if c.purl not in removed_purls_all]
            sim_graph_batch = DependencyGraph()
            if kept_b:
                sim_graph_batch.build_from_components(kept_b)

        remaining_dicts_b = [
            {
                "category": f.category,
                "severity": f.severity,
                "score": f.score,
                "confidence": f.confidence if f.confidence is not None else (f.evidence or {}).get("confidence", 0.5) if isinstance(f.evidence, dict) else 0.5,
                "cve_id": f.cve_id,
                "is_kev": bool((f.evidence or {}).get("is_kev")) if isinstance(f.evidence, dict) else False,
                "evidence": dict(f.evidence) if isinstance(f.evidence, dict) else {},
                "component_purl": f.component_purl,
                "component_name": f.component_name,
                "title": f.title,
                "is_suppressed": bool(getattr(f, "is_suppressed", False)),
            }
            for f in remaining_batch
            if not getattr(f, "is_suppressed", False)
        ]
        sim_br_b = analyze_blast_radius(remaining_dicts_b, sim_graph_batch) if remaining_dicts_b else None
        sim_ps_b = _derive_provider_status_from_provenance(scan.intelligence_provenance)
        sim_res_b = calculate_risk(remaining_dicts_b, blast_radius=sim_br_b, provider_status=sim_ps_b)
        proj_score_b = sim_res_b["risk_score"]
        delta_b = round(proj_score_b - orig_score, 1)
        proj_obj_b = repo.get_project(db, scan.project_id)
        project_env_b = (proj_obj_b.environment if proj_obj_b and proj_obj_b.environment else "production").lower()
        orig_policy_b = getattr(scan, "policy_decision", None) or evaluate_policy(
            getattr(scan, "risk_level", "LOW") or "LOW", orig_score, environment=project_env_b
        )["decision"]
        proj_policy_b = evaluate_policy(sim_res_b["risk_level"], proj_score_b, environment=project_env_b)
        blockers_b = [
            {
                "component_name": d.get("component_name"),
                "component_purl": d.get("component_purl"),
                "title": d.get("title"),
                "severity": d.get("severity"),
                "score": d.get("score"),
                "category": d.get("category"),
            }
            for d in sorted(remaining_dicts_b, key=lambda x: float(x.get("score") or 0.0), reverse=True)[:5]
        ]
        if any(a.action.strip().lower() == "upgrade" for a in action_list):
            batch_warnings.append(
                {
                    "severity": "INFO",
                    "code": "TRANSITIVE_COMPATIBILITY_UNKNOWN",
                    "message": "Full transitive dependency resolution and peer-dependency compatibility are UNKNOWN without re-resolving the lockfile and running tests.",
                }
            )
        return {
            "scan_id": scan_id,
            "is_hypothetical": True,
            "is_batch": True,
            "actions_applied": [a.model_dump() for a in action_list],
            "simulation_notice": (
                "HYPOTHETICAL BATCH SIMULATION ONLY: Persisted scan findings and dependencies were NOT modified. "
                "Re-scan updated manifests to verify actual remediation."
            ),
            "action": "batch",
            "component_purl": f"{len(action_list)} action(s)",
            "target_version": None,
            "original_score": orig_score,
            "projected_score": proj_score_b,
            "risk_delta": delta_b,
            "original_policy_decision": str(orig_policy_b),
            "projected_policy_decision": str(proj_policy_b["decision"]),
            "projected_policy_reason": proj_policy_b.get("reason"),
            "compatibility_warnings": batch_warnings,
            "compatibility_status": "UNKNOWN",
            "score_blockers": blockers_b,
            "mitigated_count": len(mitigated_batch),
            "mitigated_findings": [f.title for f in mitigated_batch],
            "unmitigated_count": len(unmitigated_batch),
            "unmitigated_findings": unmitigated_batch,
            "remaining_count": len(remaining_batch),
            "projected_risk_level": sim_res_b["risk_level"],
            "projected_confidence": sim_res_b["confidence"],
            "projected_data_quality": sim_res_b["data_quality"],
            "projected_blast_radius": sim_br_b,
            "projected_metrics": sim_res_b["metrics_breakdown"],
            "explanation": (
                f"Batch simulation of {len(action_list)} action(s) mitigates {len(mitigated_batch)} finding(s), "
                f"projecting risk score from {orig_score} to {proj_score_b} ({delta_b:+0.1f} pts) "
                f"and policy from {orig_policy_b} to {proj_policy_b['decision']}."
            ),
        }

    # Prefer strict PURL match; fall back to name match ONLY when unique and not a PURL query
    target_query = (req.component_purl or "").strip()
    if target_query in comp_by_purl or target_query.startswith("pkg:"):
        comp_findings = [f for f in findings if f.component_purl == target_query]
    else:
        matched_purls = {c.purl for c in components if c.name and c.name.lower() == target_query.lower()}
        if len(matched_purls) > 1:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "AMBIGUOUS_COMPONENT",
                    "message": "Multiple components share that name across ecosystems/versions; specify exact PURL.",
                },
            )
        comp_findings = [
            f
            for f in findings
            if f.component_purl in matched_purls
            or (f.component_name and f.component_name.lower() == target_query.lower())
        ]

    mitigated = []
    unmitigated_details = []
    remaining = []
    action_norm = (req.action or "").strip().lower()
    target_purls = {f.component_purl for f in comp_findings if f.component_purl}
    if target_query in comp_by_purl:
        target_purls.add(target_query)

    # Build persisted dependency graph for both removal orphan analysis and blast-radius recalculation
    dep_graph = DependencyGraph()
    children_by_parent: dict[str, list[str]] = {}
    for d in deps:
        children_by_parent.setdefault(d.parent_purl, []).append(d.child_purl)

    canonical_components = [
        CanonicalComponent(
            component_id=c.purl,
            name=c.name,
            version=c.version or "",
            ecosystem=c.ecosystem or "",
            purl=c.purl,
            scope=c.scope or "runtime",
            is_direct=bool(c.is_direct),
            is_pinned=c.is_pinned,
            dependencies=children_by_parent.get(c.purl, []),
        )
        for c in components
        if c.purl
    ]
    if canonical_components:
        dep_graph.build_from_components(canonical_components)

    if action_norm == "remove":
        # Remove target component(s) and any transitive descendants no longer reachable from remaining roots
        remaining_comp_purls = {c.purl for c in components if c.purl and c.purl not in target_purls}
        # Only prune transitive orphans when edge data exists and target is non-root
        if deps and target_purls:
            parents_of: dict[str, set[str]] = {}
            for d in deps:
                parents_of.setdefault(d.child_purl, set()).add(d.parent_purl)
            roots = {
                c.purl
                for c in components
                if c.purl in remaining_comp_purls and (c.scope == "root" or (c.is_direct and not parents_of.get(c.purl)))
            }
            if roots:
                reachable = set(roots)
                queue = list(roots)
                while queue:
                    curr = queue.pop(0)
                    for child in children_by_parent.get(curr, []):
                        if child in remaining_comp_purls and child not in reachable:
                            reachable.add(child)
                            queue.append(child)
                effective_removed = {c.purl for c in components if c.purl} - reachable
            else:
                effective_removed = set(target_purls)
        else:
            effective_removed = set(target_purls)

        for f in findings:
            if f in comp_findings or f.component_purl in effective_removed:
                mitigated.append(f)
            else:
                remaining.append(f)
        # Exclude removed nodes when recomputing hypothetical blast radius
        remaining_comp_list = [c for c in canonical_components if c.purl not in effective_removed]
        sim_graph = DependencyGraph()
        if remaining_comp_list:
            pruned_comps = [
                c.model_copy(update={"dependencies": [ch for ch in c.dependencies if ch not in effective_removed]})
                for c in remaining_comp_list
            ]
            sim_graph.build_from_components(pruned_comps)
        else:
            sim_graph = dep_graph
    elif action_norm in ("upgrade", "replace"):
        sim_graph = dep_graph
        target_ver = (req.target_version or "").strip() if req.target_version else None
        for f in findings:
            if f not in comp_findings:
                remaining.append(f)
                continue

            if action_norm == "replace":
                # Do not validate replacement package against the OLD component's CVE ranges
                reason = (
                    "Replacement requires re-scanning the new package manifest; "
                    "cannot verify the replacement package against the removed component's advisories."
                )
                remaining.append(f)
                unmitigated_details.append(
                    {
                        "finding_id": f.id,
                        "title": f.title,
                        "cve_id": f.cve_id,
                        "reason": reason,
                    }
                )
                continue

            if not target_ver:
                reason = "Target version is required to verify whether an upgrade mitigates this finding."
                remaining.append(f)
                unmitigated_details.append(
                    {
                        "finding_id": f.id,
                        "title": f.title,
                        "cve_id": f.cve_id,
                        "reason": reason,
                    }
                )
                continue

            ev = f.evidence if isinstance(f.evidence, dict) else {}
            comp_obj = comp_by_purl.get(f.component_purl) or (
                comp_by_name.get(f.component_name.lower()) if f.component_name else None
            )
            eco = infer_component_ecosystem(
                f.component_purl or (comp_obj.purl if comp_obj else None),
                (comp_obj.ecosystem if comp_obj else None) or ev.get("ecosystem"),
                scan.input_format,
            )
            affected_ranges = ev.get("affected_versions") or []
            fixed_versions = clean_fixed_versions(ev.get("fixed_versions") or [])
            safe, reason = is_target_version_safe(target_ver, affected_ranges, fixed_versions, eco)
            if safe:
                mitigated.append(f)
            else:
                remaining.append(f)
                unmitigated_details.append(
                    {
                        "finding_id": f.id,
                        "title": f.title,
                        "cve_id": f.cve_id,
                        "reason": reason,
                    }
                )
    else:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "INVALID_SIMULATION_ACTION",
                "message": "Action must be one of: upgrade, remove, replace",
            },
        )

    remaining_dicts = []
    for f in remaining:
        if getattr(f, "is_suppressed", False):
            continue
        ev = dict(f.evidence) if isinstance(f.evidence, dict) else {}
        f_dict = {
            "category": f.category,
            "severity": f.severity,
            "score": f.score,
            "confidence": f.confidence if f.confidence is not None else ev.get("confidence", 0.5),
            "cve_id": f.cve_id or ev.get("cve_id"),
            "is_kev": bool(ev.get("is_kev")),
            "evidence": ev,
            "component_purl": f.component_purl,
            "component_name": f.component_name,
            "title": f.title,
            "is_suppressed": bool(getattr(f, "is_suppressed", False)),
        }
        remaining_dicts.append(f_dict)

    # Recompute blast radius over the hypothetical dependency graph (ISS-07)
    sim_blast_radius = analyze_blast_radius(remaining_dicts, sim_graph) if remaining_dicts else None
    sim_provider_status = _derive_provider_status_from_provenance(scan.intelligence_provenance)
    sim_result = calculate_risk(
        remaining_dicts,
        blast_radius=sim_blast_radius,
        provider_status=sim_provider_status,
    )
    proj_score = sim_result["risk_score"]
    delta = round(proj_score - orig_score, 1)

    # Evaluate projected policy decision deterministically using the same policy engine
    from app.engine.policy.policy_engine import evaluate_policy

    proj_obj = repo.get_project(db, scan.project_id)
    project_env = (proj_obj.environment if proj_obj and proj_obj.environment else "production").lower()
    orig_policy = getattr(scan, "policy_decision", None) or evaluate_policy(
        getattr(scan, "risk_level", "LOW") or "LOW",
        orig_score,
        environment=project_env,
    )["decision"]
    projected_policy_info = evaluate_policy(
        sim_result["risk_level"],
        proj_score,
        environment=project_env,
    )

    # Honest compatibility & breaking-change warnings (never fabricate compatibility proof)
    compatibility_warnings: list[dict] = []
    if action_norm == "upgrade" and req.target_version:
        target_clean = req.target_version.strip().lstrip("vV")
        target_comp = comp_by_purl.get(target_query) or comp_by_name.get(target_query.lower())
        cur_ver = (target_comp.version or "").strip().lstrip("vV") if target_comp else ""
        if cur_ver and target_clean:
            cur_major = cur_ver.split(".")[0]
            tgt_major = target_clean.split(".")[0]
            if cur_major.isdigit() and tgt_major.isdigit() and int(tgt_major) > int(cur_major):
                compatibility_warnings.append(
                    {
                        "severity": "WARNING",
                        "code": "MAJOR_VERSION_JUMP",
                        "message": (
                            f"Major version jump detected ({cur_ver} → {target_clean}). "
                            "Breaking API changes may occur; run unit/integration tests before merging."
                        ),
                    }
                )
        compatibility_warnings.append(
            {
                "severity": "INFO",
                "code": "TRANSITIVE_COMPATIBILITY_UNKNOWN",
                "message": (
                    "Full transitive dependency resolution and peer-dependency compatibility are UNKNOWN "
                    "without re-resolving the lockfile and running your test suite."
                ),
            }
        )
    elif action_norm in ("remove", "replace"):
        compatibility_warnings.append(
            {
                "severity": "WARNING",
                "code": "REMOVAL_IMPACT_UNKNOWN",
                "message": (
                    f"Action '{action_norm}' may break imports or runtime behavior in dependent modules. "
                    "Verify dependent code and run regression tests."
                ),
            }
        )

    return {
        "scan_id": scan_id,
        "is_hypothetical": True,
        "simulation_notice": (
            "HYPOTHETICAL SIMULATION ONLY: Persisted scan findings and dependencies were NOT modified. "
            "Re-scan updated manifests to verify actual remediation."
        ),
        "action": action_norm,
        "component_purl": req.component_purl,
        "target_version": req.target_version,
        "original_score": orig_score,
        "projected_score": proj_score,
        "risk_delta": delta,
        "original_policy_decision": str(orig_policy),
        "projected_policy_decision": str(projected_policy_info["decision"]),
        "projected_policy_reason": projected_policy_info.get("reason"),
        "compatibility_warnings": compatibility_warnings,
        "compatibility_status": "UNKNOWN",
        "score_blockers": [
            {
                "component_name": d.get("component_name"),
                "component_purl": d.get("component_purl"),
                "title": d.get("title"),
                "severity": d.get("severity"),
                "score": d.get("score"),
                "category": d.get("category"),
            }
            for d in sorted(remaining_dicts, key=lambda x: float(x.get("score") or 0.0), reverse=True)[:5]
        ],
        "mitigated_count": len(mitigated),
        "mitigated_findings": [f.title for f in mitigated],
        "unmitigated_count": len(unmitigated_details),
        "unmitigated_findings": unmitigated_details,
        "remaining_count": len(remaining),
        "projected_risk_level": sim_result["risk_level"],
        "projected_confidence": sim_result["confidence"],
        "projected_data_quality": sim_result["data_quality"],
        "projected_blast_radius": sim_blast_radius,
        "projected_metrics": sim_result["metrics_breakdown"],
        "explanation": (
            f"Hypothetical {action_norm} on {req.component_purl}"
            + (f" to {req.target_version}" if req.target_version else "")
            + f" mitigates {len(mitigated)} finding(s) and leaves {len(unmitigated_details)} component finding(s) unresolved, "
            f"projecting risk score from {orig_score} to {proj_score} ({delta:+0.1f} pts) "
            f"and policy from {orig_policy} to {projected_policy_info['decision']}."
        ),
    }


def _derive_provider_status_from_provenance(intel_provenance: Optional[dict]) -> Optional[dict]:
    """Derive calculate_risk() provider_status summary from persisted intelligence_provenance."""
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


@router.get("/scans/{scan_id}/attack-paths")
def get_attack_paths(
    scan_id: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Compute deterministic graph attack paths from verified dependency edges."""
    get_authorized_scan(db, scan_id, principal)

    components = repo.get_components(db, scan_id)
    dependencies = repo.get_dependencies(db, scan_id)
    findings = repo.get_findings(db, scan_id)

    if not components or not findings:
        return {
            "paths": [],
            "total_paths": 0,
            "edge_count": len(dependencies),
            "relationship_evidence": "AVAILABLE" if dependencies else "UNAVAILABLE",
        }

    if not dependencies:
        return {
            "paths": [],
            "total_paths": 0,
            "edge_count": 0,
            "relationship_evidence": "UNAVAILABLE",
            "message": (
                "Dependency relationship edges are unavailable in this scan; "
                "root-to-leaf attack paths cannot be verified."
            ),
        }

    G = nx.DiGraph()
    comp_map = {c.purl: c for c in components}

    for c in components:
        G.add_node(c.purl, name=c.name, version=c.version, is_direct=c.is_direct, scope=c.scope)

    for d in dependencies:
        if d.parent_purl in comp_map and d.child_purl in comp_map:
            G.add_edge(d.parent_purl, d.child_purl)

    roots = [
        c.purl
        for c in components
        if (c.scope == "root" or c.is_direct or G.out_degree(c.purl) > 0) and G.in_degree(c.purl) == 0
    ]
    if not roots:
        roots = [c.purl for c in components if c.is_direct]

    paths = []
    path_id = 1

    for f in findings:
        target = f.component_purl
        if target not in G:
            continue

        best_chain = None
        for root in roots:
            if root == target:
                c = comp_map.get(target)
                best_chain = [
                    {
                        "purl": target,
                        "name": c.name if c else target,
                        "version": c.version if c else "",
                        "is_direct": bool(c.is_direct) if c else False,
                    }
                ]
                break
            elif nx.has_path(G, root, target):
                p_nodes = nx.shortest_path(G, root, target)
                chain = []
                for node in p_nodes:
                    c = comp_map.get(node)
                    chain.append(
                        {
                            "purl": node,
                            "name": c.name if c else node,
                            "version": c.version if c else "",
                            "is_direct": bool(c.is_direct) if c else False,
                        }
                    )
                if best_chain is None or len(chain) < len(best_chain):
                    best_chain = chain

        if best_chain:
            paths.append(
                {
                    "id": f"path_{path_id}",
                    "target_component": comp_map[target].name if target in comp_map else target,
                    "target_purl": target,
                    "severity": f.severity,
                    "cve_id": f.cve_id or f.title,
                    "title": f.title,
                    "score": f.score,
                    "length": len(best_chain),
                    "chain": best_chain,
                }
            )
            path_id += 1

    paths.sort(key=lambda p: p["score"], reverse=True)
    return {
        "paths": paths,
        "total_paths": len(paths),
        "edge_count": len(dependencies),
        "relationship_evidence": "AVAILABLE" if paths else "UNAVAILABLE",
    }


@router.get("/monitoring/{project_id}/status")
def get_monitoring_status(
    project_id: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Retrieve continuous monitoring health (worker heartbeat + intelligence freshness) for a project."""
    project = get_authorized_project(db, project_id, principal)

    scans = repo.list_scans(db, project_id)
    policies = repo.get_policies(db, project_id)
    audit_logs = repo.get_audit_logs(db, org_id=principal["organization_id"], project_id=project_id, limit=25)
    worker_status = scan_worker.get_status()
    intelligence_status = get_intelligence_freshness_report(db)

    worker_alive = bool(worker_status.get("worker_alive", False) or worker_status.get("active", False))
    has_scan_history = len(scans) > 0
    sync_degraded = bool(worker_status.get("last_error")) or any(
        s.get("freshness") in ("DEGRADED", "UNAVAILABLE")
        for s in (intelligence_status.get("sources") or [])
    )

    if worker_alive and sync_degraded:
        status_label = "Worker Active (Intelligence Degraded)"
    elif worker_alive:
        status_label = "Continuous Monitoring Worker Active"
    elif has_scan_history:
        status_label = "Historical Scans Only (Background Worker Inactive)"
    else:
        status_label = "Monitoring Worker Inactive (No Scan History)"

    recent_events = [
        {
            "id": a.id,
            "action": a.action,
            "resource_type": a.resource_type,
            "created_at": str(a.created_at),
            "details": a.details,
        }
        for a in audit_logs
    ]

    return {
        "project_id": project_id,
        "project_name": project.name,
        "is_active": worker_alive,
        "worker_alive": worker_alive,
        "has_scan_history": has_scan_history,
        "historical_scans_count": len(scans),
        "status_label": status_label,
        "last_scan_at": str(scans[0].created_at) if scans else None,
        "total_scans": len(scans),
        "active_policies": len([p for p in policies if p.is_active]),
        "monitored_ecosystems": list({s.input_format for s in scans if s.input_format}),
        "worker_status": worker_status,
        "intelligence_status": intelligence_status,
        "recent_events": recent_events,
    }
