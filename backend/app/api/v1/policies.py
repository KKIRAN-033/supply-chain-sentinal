"""Policy API endpoints with RBAC, organization isolation, and validated policy specs."""
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.security import (
    get_authorized_active_project,
    get_authorized_project,
    get_current_principal,
    require_roles,
)
from app.db import repositories as repo
from app.db.base import get_db
from app.engine.policy.ai_policy_generator import generate_ai_policy_for_project
from app.schemas.policies import PolicyCreateRequest

logger = logging.getLogger(__name__)

router = APIRouter(tags=["policies"])

_VALID_DECISIONS = {"ALLOW", "REVIEW", "BLOCK"}
_VALID_LEVELS = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


class AIPolicyGenerateRequest(BaseModel):
    environment: Optional[str] = None
    criticality: Optional[str] = None


def _detect_project_ecosystems(db: Session, project) -> list[str]:
    """Detect ecosystems associated with the project from its scans or repo metadata."""
    ecosystems = set()

    try:
        scans = repo.list_scans(db, project.id)
        for s in scans:
            if s.input_ecosystem:
                ecosystems.add(s.input_ecosystem.lower())
            elif s.input_format == "package_json" or s.input_format == "package_lock_json":
                ecosystems.add("npm")
            elif s.input_format in ("requirements_txt", "poetry_lock"):
                ecosystems.add("pypi")
    except Exception:
        pass

    if project.repo_url:
        repo_lower = project.repo_url.lower()
        if "python" in repo_lower:
            ecosystems.add("pypi")
        if "node" in repo_lower or "react" in repo_lower or "vue" in repo_lower:
            ecosystems.add("npm")

    if not ecosystems:
        ecosystems = {"pypi", "npm"}

    return list(ecosystems)


def _validate_policy_rules(rules: dict) -> dict:
    if not isinstance(rules, dict):
        raise HTTPException(status_code=422, detail={"code": "INVALID_POLICY", "message": "rules must be an object"})
    cleaned = dict(rules)
    for k, v in rules.items():
        if k.upper() in _VALID_LEVELS:
            if not isinstance(v, str) or v.upper() not in _VALID_DECISIONS:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "INVALID_POLICY_DECISION",
                        "message": f"Decision for {k} must be ALLOW, REVIEW, or BLOCK",
                    },
                )
            cleaned[k.upper()] = v.upper()
    return cleaned


@router.get("/projects/{project_id}/policies")
def get_policies(
    project_id: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Retrieve active policies for an authorized project (strictly read-only)."""
    get_authorized_project(db, project_id, principal)
    policies = repo.get_policies(db, project_id)
    return [
        {
            "id": p.id,
            "project_id": p.project_id,
            "name": p.name,
            "environment": p.environment,
            "rules": p.rules,
            "is_active": p.is_active,
        }
        for p in policies
    ]


@router.post("/projects/{project_id}/policies/ai-generate", status_code=201)
def generate_ai_policy(
    project_id: str,
    req: AIPolicyGenerateRequest = None,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Generate and apply a tailored security policy for the authorized active project."""
    project = get_authorized_active_project(db, project_id, principal)

    env = (req.environment if req and req.environment else project.environment) or "production"
    crit = (req.criticality if req and req.criticality else project.criticality) or "medium"
    ecosystems = _detect_project_ecosystems(db, project)

    ai_spec = generate_ai_policy_for_project(
        project_name=project.name,
        environment=env,
        criticality=crit,
        repo_url=project.repo_url,
        detected_ecosystems=ecosystems,
    )

    policy = repo.create_policy(
        db,
        project_id=project.id,
        name=ai_spec["name"],
        environment=ai_spec["environment"],
        rules=ai_spec["rules"],
    )

    repo.save_audit_event(
        db,
        "policy_ai_generated",
        "policy",
        policy.id,
        {"project_id": project.id, "environment": policy.environment},
        org_id=project.organization_id,
        user_id=principal["id"],
    )

    return {
        "id": policy.id,
        "project_id": policy.project_id,
        "name": policy.name,
        "environment": policy.environment,
        "rules": policy.rules,
        "is_active": policy.is_active,
    }


@router.post("/projects/{project_id}/policies", status_code=201)
def create_policy(
    project_id: str,
    req: PolicyCreateRequest,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Create a manual policy for an authorized active project."""
    project = get_authorized_active_project(db, project_id, principal)
    cleaned_rules = _validate_policy_rules(req.rules)
    policy = repo.create_policy(db, project_id, req.name.strip(), req.environment.strip().lower(), cleaned_rules)

    repo.save_audit_event(
        db,
        "policy_created",
        "policy",
        policy.id,
        {"project_id": project.id, "environment": policy.environment},
        org_id=project.organization_id,
        user_id=principal["id"],
    )

    return {
        "id": policy.id,
        "project_id": policy.project_id,
        "name": policy.name,
        "environment": policy.environment,
        "rules": policy.rules,
        "is_active": policy.is_active,
    }


@router.delete("/projects/{project_id}/policies/{policy_id}")
def delete_policy(
    project_id: str,
    policy_id: str,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Delete a policy belonging strictly to the authorized active project."""
    project = get_authorized_active_project(db, project_id, principal)
    success = repo.delete_policy(db, policy_id, project_id=project_id)
    if not success:
        raise HTTPException(status_code=404, detail={"code": "POLICY_NOT_FOUND", "message": "Policy not found"})

    repo.save_audit_event(
        db,
        "policy_deleted",
        "policy",
        policy_id,
        {"project_id": project.id},
        org_id=project.organization_id,
        user_id=principal["id"],
    )
    return {"status": "deleted", "policy_id": policy_id}
