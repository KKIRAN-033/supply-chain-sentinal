"""GitHub Webhook API Endpoint with fail-closed HMAC-SHA256 verification."""
import hashlib
import hmac
import json
import logging

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.v1.projects import _fetch_manifest_content_for_repo_url, _fetch_manifests_for_repo_url
from app.core.config import settings
from app.core.security import assert_project_active
from app.db import repositories as repo
from app.db.base import get_db
from app.engine.monitoring.service import MonitoringService

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/webhooks", tags=["webhooks"])


def _verify_github_signature(payload_bytes: bytes, signature_header: str | None) -> bool:
    """Fail-closed HMAC SHA-256 signature verification for GitHub webhooks."""
    webhook_secret = (settings.WEBHOOK_SECRET or "").strip()
    if not webhook_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "WEBHOOK_SECRET_NOT_CONFIGURED",
                "message": "Webhook receiver disabled until SCS_WEBHOOK_SECRET is configured.",
            },
        )
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = hmac.new(
        webhook_secret.encode("utf-8"),
        payload_bytes,
        hashlib.sha256,
    ).hexdigest()
    provided = signature_header.split("sha256=")[-1].strip()
    return hmac.compare_digest(expected, provided)


@router.post("/github", status_code=202)
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_hub_signature_256: str | None = Header(None),
    x_sentinel_project_id: str | None = Header(None),
    db: Session = Depends(get_db),
):
    """Handle incoming GitHub webhook push event after strict signature verification."""
    body_bytes = await request.body()

    if not _verify_github_signature(body_bytes, x_hub_signature_256):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "INVALID_SIGNATURE", "message": "Webhook signature mismatch"},
        )

    try:
        payload = json.loads(body_bytes)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "INVALID_PAYLOAD", "message": "Expected JSON payload"},
        )

    project = None
    if x_sentinel_project_id:
        project = repo.get_project(db, x_sentinel_project_id)
    else:
        repo_data = payload.get("repository", {})
        repo_url = (repo_data.get("clone_url") or repo_data.get("html_url") or "").strip().rstrip("/").lower()
        if repo_url:
            for candidate in repo.list_projects(db):
                if candidate.repo_url:
                    cand_norm = candidate.repo_url.strip().rstrip("/").lower()
                    if cand_norm == repo_url or cand_norm.removesuffix(".git") == repo_url.removesuffix(".git"):
                        project = candidate
                        break

    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NO_PROJECT", "message": "No matching project found for webhook repository"},
        )
    assert_project_active(project)

    commit_sha = str(payload.get("after", ""))
    manifest_content = ""
    input_format = "auto"

    if project.repo_url:
        try:
            manifests = _fetch_manifests_for_repo_url(project.repo_url)
            if manifests:
                content_res = _fetch_manifest_content_for_repo_url(project.repo_url, manifests[0]["path"])
                manifest_content = content_res.get("content", "")
                input_format = content_res.get("format", "auto")
        except Exception as e:
            logger.warning(f"Failed to fetch live manifest on webhook: {e}")

    if not manifest_content:
        manifest_content = json.dumps(
            {
                "name": payload.get("repository", {}).get("name", project.name),
                "version": "1.0.0",
                "dependencies": {},
            }
        )
        input_format = "package_json"

    result = MonitoringService.trigger_repo_change(
        project_id=project.id,
        commit_sha=commit_sha,
        raw_content=manifest_content,
        background_tasks=background_tasks,
        db=db,
        input_format=input_format,
    )

    return {
        "status": "ACCEPTED",
        "message": f"Webhook processed for project {project.id}",
        "scan_id": result["scan_id"],
        "commit": commit_sha[:8] if commit_sha else None,
    }
