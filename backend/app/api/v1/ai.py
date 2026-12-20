"""AI Security Analyst API endpoints with RBAC & organization isolation."""
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.security import get_authorized_project, get_authorized_scan, get_current_principal, require_roles
from app.db import repositories as repo
from app.db.base import get_db
from app.engine.ai.analyst import AISecurityAnalyst
from app.engine.ai.context import build_security_context
from app.engine.ai.providers import get_ai_runtime_status

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/ai", tags=["ai"])


class AIAnalyzeRequest(BaseModel):
    project_id: str
    scan_id: Optional[str] = None
    finding_id: Optional[str] = None
    component_purl: Optional[str] = None
    question: Optional[str] = Field(default=None, max_length=2000)
    mode: Optional[str] = Field(default="auto", max_length=32)
    deep_reasoning: bool = False
    use_cache: bool = True


@router.post("/analyze")
def analyze_security_context(
    req: AIAnalyzeRequest,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Unified AI Security Analyst endpoint grounded in authorized project/scan data."""
    project = get_authorized_project(db, req.project_id, principal)
    if req.scan_id:
        scan, _ = get_authorized_scan(db, req.scan_id, principal)
        if scan.project_id != project.id:
            raise HTTPException(
                status_code=403,
                detail={"code": "FORBIDDEN", "message": "Scan does not belong to specified project"},
            )

    try:
        context = build_security_context(
            db,
            project_id=req.project_id,
            scan_id=req.scan_id,
            finding_id=req.finding_id,
            component_purl=req.component_purl,
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail={"code": "PROJECT_NOT_FOUND", "message": str(e)})
    except Exception as e:
        logger.error("Error constructing security context (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail={"code": "CONTEXT_BUILD_ERROR", "message": "Failed to construct scan security context."},
        )

    analyst = AISecurityAnalyst()
    result = analyst.analyze(
        context,
        question=req.question,
        mode=req.mode or "auto",
        deep_reasoning=req.deep_reasoning,
        use_cache=req.use_cache,
    )

    try:
        repo.save_audit_event(
            db,
            action="ai_analyst_consulted",
            resource_type="finding" if req.finding_id else "project",
            resource_id=req.finding_id or req.project_id,
            details={
                "project_id": req.project_id,
                "finding_id": req.finding_id,
                "question": req.question or f"Mode: {req.mode}",
                "provider": result.get("provider"),
                "model": result.get("model"),
                "fallback_used": result.get("fallback_used"),
                "fallback_reason": result.get("fallback_reason"),
                "latency_ms": result.get("latency_ms"),
                "usage": result.get("usage"),
                "recommended_action": result.get("recommended_solution", {}).get("action"),
                "target_version": result.get("recommended_solution", {}).get("target_version"),
            },
            org_id=project.organization_id,
            user_id=principal["id"],
        )
    except Exception as e:
        logger.warning(f"Failed to record AI audit event: {e}")

    return result


@router.get("/status")
def get_ai_status(
    principal: dict = Depends(get_current_principal),
):
    """Return active AI provider, model, fallback state, traffic telemetry, and privacy notice (never secrets)."""
    return get_ai_runtime_status()


@router.get("/suggested-questions")
def get_suggested_questions(
    project_id: str,
    finding_id: Optional[str] = None,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Return contextual, evidence-grounded questions for an authorized project."""
    get_authorized_project(db, project_id, principal)

    if finding_id:
        return [
            {"id": "explain", "text": "Explain this finding simply.", "mode": "explain"},
            {"id": "solution", "text": "How do I fix this vulnerability?", "mode": "remediate"},
            {"id": "safe_upgrade", "text": "Can I safely upgrade this package?", "mode": "remediate"},
            {"id": "ignore", "text": "What happens if I ignore this finding?", "mode": "explain"},
            {"id": "exploitable", "text": "Is this vulnerability actually exploitable?", "mode": "explain"},
            {"id": "commands", "text": "What exact shell commands should I run?", "mode": "remediate"},
        ]

    return [
        {"id": "why_score", "text": "Why is the risk score this high?", "mode": "risk"},
        {"id": "what_first", "text": "Which finding should I fix first?", "mode": "prioritize"},
        {"id": "why_policy", "text": "Why was the policy set to this decision?", "mode": "policy"},
        {"id": "blast_radius", "text": "Which dependency has the largest blast radius?", "mode": "risk"},
        {"id": "diff", "text": "What changed between the previous scan and current scan?", "mode": "diff"},
        {"id": "next_action", "text": "What should I do next?", "mode": "auto"},
    ]
