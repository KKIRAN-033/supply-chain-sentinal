"""GitHub Webhook API Endpoint with fail-closed HMAC-SHA256 verification and strict manifest validation."""
import hashlib
import hmac
import json
import logging
import re
from typing import Any, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.api.v1.projects import (
    UpstreamManifestError,
    _detect_format_from_path,
    _fetch_manifest_content_for_repo_url,
    _fetch_manifests_for_repo_url,
    _validate_git_ref,
)
from app.core.config import settings
from app.core.constants import InputFormat
from app.core.security import assert_project_active
from app.db import repositories as repo
from app.db.base import get_db
from app.engine.monitoring.service import MonitoringService
from app.engine.parser import detect_format, parse

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/webhooks", tags=["webhooks"])

_SUPPORTED_MANIFEST_FORMATS = frozenset(
    {
        "cyclonedx",
        "cyclonedx_json",
        "spdx",
        "spdx_json",
        "package_lock",
        "package_lock_json",
        "poetry_lock",
        "go_mod",
        "cargo_toml",
        "package_json",
        "requirements_txt",
    }
)
_MANIFEST_PRIORITY = {
    "cyclonedx": 0,
    "cyclonedx_json": 0,
    "spdx": 1,
    "spdx_json": 1,
    "package_lock": 2,
    "package_lock_json": 2,
    "poetry_lock": 3,
    "go_mod": 3,
    "cargo_toml": 4,
    "package_json": 4,
    "requirements_txt": 5,
}
_GITHUB_URL_RE = re.compile(
    r"^(?:https?://github\.com/|git@github\.com:|ssh://git@github\.com/|https?://api\.github\.com/repos/)"
    r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$",
    re.IGNORECASE,
)
_GITHUB_SLUG_RE = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$")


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


def _normalize_repo_ref(raw: Optional[str], *, allow_slug: bool = False) -> tuple[Optional[tuple[str, str]], Optional[str]]:
    """Extract canonical GitHub (owner, repo) tuple and normalized URL without leaking credentials."""
    if not isinstance(raw, str):
        return None, None
    clean = raw.strip()
    if not clean:
        return None, None
    match = _GITHUB_URL_RE.match(clean)
    if match:
        owner, name = match.group(1).lower(), match.group(2).lower()
        return (owner, name), f"https://github.com/{owner}/{name}"
    if allow_slug:
        slug_match = _GITHUB_SLUG_RE.match(clean)
        if slug_match:
            owner, name = slug_match.group(1).lower(), slug_match.group(2).lower()
            return (owner, name), f"https://github.com/{owner}/{name}"
    norm = clean.rstrip("/").removesuffix(".git").lower()
    return None, norm


def _extract_payload_repo_identity(payload: dict) -> tuple[Optional[tuple[str, str]], Optional[str], bool]:
    """Extract canonical repository identity from GitHub webhook payload.

    Returns (owner_repo_tuple, canonical_slug_or_url, has_internal_conflict).
    """
    repo_data = payload.get("repository")
    if not isinstance(repo_data, dict):
        return None, None, False

    seen_pairs: set[tuple[str, str]] = set()
    seen_urls: set[str] = set()

    for field, is_slug in (
        ("clone_url", False),
        ("html_url", False),
        ("ssh_url", False),
        ("url", False),
        ("full_name", True),
    ):
        val = repo_data.get(field)
        pair, norm = _normalize_repo_ref(val, allow_slug=is_slug)
        if pair:
            seen_pairs.add(pair)
        if norm:
            seen_urls.add(norm)

    if len(seen_pairs) > 1 or (not seen_pairs and len(seen_urls) > 1):
        return None, None, True

    if seen_pairs:
        pair = next(iter(seen_pairs))
        return pair, f"{pair[0]}/{pair[1]}", False
    if seen_urls:
        return None, next(iter(seen_urls)), False
    return None, None, False


def _repos_match(
    project_repo_url: Optional[str],
    payload_pair: Optional[tuple[str, str]],
    payload_norm: Optional[str],
) -> bool:
    if not project_repo_url:
        return False
    proj_pair, proj_norm = _normalize_repo_ref(project_repo_url)
    if proj_pair and payload_pair:
        return proj_pair == payload_pair
    return bool(proj_norm and payload_norm and proj_norm == payload_norm)


def _record_webhook_rejection(
    db: Session,
    *,
    project: Any,
    reason_code: str,
    message: str,
    event_name: str,
    http_status: int,
    commit_sha: Optional[str] = None,
    target_ref: Optional[str] = None,
    payload_repo: Optional[str] = None,
    manifest_path: Optional[str] = None,
    extra: Optional[dict] = None,
) -> None:
    """Persist structured, credential-free audit evidence when a webhook cannot queue a valid scan."""
    _, proj_norm = _normalize_repo_ref(getattr(project, "repo_url", None))
    details: dict[str, Any] = {
        "project_id": project.id,
        "trigger": "github_webhook",
        "event": event_name,
        "reason_code": reason_code,
        "message": message,
        "http_status": http_status,
        "commit_sha": commit_sha[:40] if commit_sha else None,
        "ref": target_ref,
        "payload_repository": payload_repo,
        "project_repository": proj_norm or getattr(project, "repo_url", None),
        "manifest_path": manifest_path,
    }
    if extra:
        details.update(extra)
    try:
        repo.save_audit_event(
            db,
            action="webhook_scan_rejected",
            resource_type="project",
            resource_id=project.id,
            details=details,
            org_id=project.organization_id,
        )
    except Exception as exc:
        logger.warning("Failed to record webhook rejection audit event: %s", type(exc).__name__)


def _resolve_target_ref(payload: dict, event_name: str) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """Extract and validate commit SHA and exact git ref from webhook payload.

    Returns (commit_sha, target_ref, error_message).
    """
    if event_name == "pull_request":
        pr_data = payload.get("pull_request") if isinstance(payload.get("pull_request"), dict) else {}
        head_data = pr_data.get("head") if isinstance(pr_data.get("head"), dict) else {}
        commit_sha = str(head_data.get("sha") or "").strip()
        branch_ref = str(head_data.get("ref") or "").strip() or None
    else:
        commit_sha = str(payload.get("after") or "").strip()
        raw_ref = str(payload.get("ref") or "").strip()
        if raw_ref.startswith("refs/heads/"):
            branch_ref = raw_ref[len("refs/heads/"):]
        elif raw_ref.startswith("refs/tags/"):
            branch_ref = raw_ref[len("refs/tags/"):]
        else:
            branch_ref = raw_ref or None

        head_commit = payload.get("head_commit")
        if isinstance(head_commit, dict) and head_commit.get("id") and commit_sha:
            if str(head_commit["id"]).strip() != commit_sha:
                return None, None, "Webhook after commit SHA does not match head_commit.id"

    candidate_ref = commit_sha or branch_ref
    if candidate_ref:
        try:
            validated_ref = _validate_git_ref(candidate_ref)
        except HTTPException:
            return None, None, "Invalid git commit SHA or branch ref format in webhook payload"
        return (commit_sha or None), validated_ref, None

    return None, None, None


def _invoke_fetch_manifests(repo_url: str, ref: Optional[str]) -> list[dict]:
    return _fetch_manifests_for_repo_url(
        repo_url,
        ref=ref,
        raise_on_error=True,
    )


def _invoke_fetch_manifest_content(repo_url: str, path: str, ref: Optional[str]) -> dict:
    return _fetch_manifest_content_for_repo_url(
        repo_url,
        path,
        ref=ref,
        raise_on_error=True,
    )


def _select_supported_manifest(manifests: list[dict]) -> Optional[dict]:
    """Filter discovered manifests to parser-supported formats and choose highest-signal target."""
    if not isinstance(manifests, list):
        return None
    supported: list[tuple[int, int, str, dict]] = []
    for item in manifests:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "").strip()
        if not path:
            continue
        fmt = str(item.get("format") or _detect_format_from_path(path)).strip().lower()
        base = path.split("/")[-1].lower()
        is_json_sbom = fmt == "auto" and base.endswith(".json") and any(
            k in base for k in ("sbom", "cyclonedx", "spdx", "bom")
        )
        if fmt not in _SUPPORTED_MANIFEST_FORMATS and not is_json_sbom:
            continue
        priority = _MANIFEST_PRIORITY.get(fmt, 6)
        depth = path.count("/")
        supported.append((priority, depth, path.lower(), {**item, "path": path, "format": fmt}))

    if not supported:
        return None
    supported.sort(key=lambda row: (row[0], row[1], row[2]))
    return supported[0][3]


def _validate_fetched_manifest(
    raw_content: Any,
    format_hint: str,
    manifest_path: str,
) -> tuple[Optional[InputFormat], Optional[str], Optional[str]]:
    """Validate fetched manifest bytes/schema cleanly before queueing any scan job.

    Returns (InputFormat, error_code, safe_error_message).
    """
    if not isinstance(raw_content, str) or not raw_content.strip():
        return None, "EMPTY_MANIFEST", "Fetched manifest file is empty."

    if "\x00" in raw_content:
        return None, "MALFORMED_MANIFEST", "Fetched manifest contains invalid null bytes."

    try:
        raw_bytes = raw_content.encode("utf-8")
    except UnicodeEncodeError:
        return None, "MALFORMED_MANIFEST", "Fetched manifest must be valid UTF-8 text."

    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        return None, "MALFORMED_MANIFEST", f"Fetched manifest exceeds {settings.MAX_UPLOAD_SIZE_MB}MB size limit."

    hint_norm = (format_hint or "auto").strip().lower()
    path_lower = (manifest_path or "").lower()
    expects_json = path_lower.endswith(".json") or hint_norm in {
        "package_json",
        "package_lock",
        "package_lock_json",
        "cyclonedx",
        "cyclonedx_json",
        "spdx",
        "spdx_json",
    }

    if expects_json:
        try:
            parsed_obj = json.loads(raw_content)
        except (json.JSONDecodeError, RecursionError):
            return None, "MALFORMED_MANIFEST", "Fetched JSON manifest has invalid JSON syntax."
        if parsed_obj in ({}, []):
            return None, "EMPTY_MANIFEST", "Fetched JSON manifest is empty."
        if not isinstance(parsed_obj, dict):
            return None, "MALFORMED_MANIFEST", "Fetched JSON manifest must be a JSON object."

        detected = detect_format(raw_content, "auto")
        if detected in (InputFormat.UNKNOWN, InputFormat.UNKNOWN_JSON, InputFormat.MALFORMED_JSON):
            return None, "MALFORMED_MANIFEST", "Fetched JSON manifest does not match a recognized schema."

        expected_map = {
            "package_json": InputFormat.PACKAGE_JSON,
            "package_lock": InputFormat.PACKAGE_LOCK_JSON,
            "package_lock_json": InputFormat.PACKAGE_LOCK_JSON,
            "cyclonedx": InputFormat.CYCLONEDX_JSON,
            "cyclonedx_json": InputFormat.CYCLONEDX_JSON,
            "spdx": InputFormat.SPDX_JSON,
            "spdx_json": InputFormat.SPDX_JSON,
        }
        expected_fmt = expected_map.get(hint_norm)
        if expected_fmt and detected != expected_fmt:
            return None, "MALFORMED_MANIFEST", f"Manifest content does not match expected {expected_fmt.value} schema."

        if detected == InputFormat.PACKAGE_JSON:
            for dep_key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "scripts"):
                if dep_key in parsed_obj and not isinstance(parsed_obj[dep_key], dict):
                    return None, "MALFORMED_MANIFEST", f"Malformed package.json: '{dep_key}' must be an object."
        elif detected == InputFormat.PACKAGE_LOCK_JSON:
            for lock_key in ("packages", "dependencies"):
                if lock_key in parsed_obj and not isinstance(parsed_obj[lock_key], dict):
                    return None, "MALFORMED_MANIFEST", f"Malformed package-lock.json: '{lock_key}' must be an object."
        elif detected == InputFormat.CYCLONEDX_JSON:
            if "components" in parsed_obj and not isinstance(parsed_obj["components"], list):
                return None, "MALFORMED_MANIFEST", "Malformed CycloneDX SBOM: 'components' must be a list."
        elif detected == InputFormat.SPDX_JSON:
            if "packages" in parsed_obj and not isinstance(parsed_obj["packages"], list):
                return None, "MALFORMED_MANIFEST", "Malformed SPDX SBOM: 'packages' must be a list."
    else:
        if hint_norm == "requirements_txt":
            meaningful = [
                ln.strip()
                for ln in raw_content.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            if not meaningful:
                return None, "EMPTY_MANIFEST", "Fetched requirements file contains no dependency entries."
        detected = detect_format(raw_content, "auto")
        if detected in (InputFormat.UNKNOWN, InputFormat.UNKNOWN_JSON, InputFormat.MALFORMED_JSON):
            return None, "MALFORMED_MANIFEST", "Fetched manifest format is invalid or unrecognized."
        if hint_norm == "poetry_lock" and detected != InputFormat.POETRY_LOCK:
            return None, "MALFORMED_MANIFEST", "Fetched poetry.lock content does not match poetry.lock format."
        if hint_norm == "go_mod" and detected != InputFormat.GO_MOD:
            return None, "MALFORMED_MANIFEST", "Fetched go.mod content does not match go.mod format."
        if hint_norm == "cargo_toml" and detected != InputFormat.CARGO_TOML:
            return None, "MALFORMED_MANIFEST", "Fetched Cargo.toml content does not match Cargo.toml format."
        if hint_norm == "requirements_txt" and detected != InputFormat.REQUIREMENTS_TXT:
            return None, "MALFORMED_MANIFEST", "Fetched requirements file contains invalid dependency syntax."

    try:
        components = parse(raw_content, detected)
    except Exception:
        return None, "MALFORMED_MANIFEST", "Fetched manifest could not be parsed cleanly."

    if not components:
        return None, "EMPTY_MANIFEST", "Fetched manifest contains zero parseable components."

    return detected, None, None


_MAX_WEBHOOK_BODY_BYTES = 1024 * 1024  # 1 MiB ceiling before buffering/parsing (ISS-47)
_ALLOWED_PR_ACTIONS = frozenset({"opened", "synchronize", "reopened"})


@router.post("/github", status_code=202)
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_hub_signature_256: str | None = Header(None),
    x_github_event: str | None = Header(None),
    x_github_delivery: str | None = Header(None),
    x_sentinel_project_id: str | None = Header(None),
    x_sentinel_organization_id: str | None = Header(None),
    db: Session = Depends(get_db),
):
    """Handle incoming GitHub webhook push/PR events with bounded body, replay suppression, and threadpooled I/O."""
    cl_header = request.headers.get("content-length")
    if cl_header:
        try:
            if int(cl_header) > _MAX_WEBHOOK_BODY_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail={"code": "PAYLOAD_TOO_LARGE", "message": "Webhook payload exceeds 1 MiB limit"},
                )
        except ValueError:
            pass

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > _MAX_WEBHOOK_BODY_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail={"code": "PAYLOAD_TOO_LARGE", "message": "Webhook payload exceeds 1 MiB limit"},
            )
        chunks.append(chunk)
    body_bytes = b"".join(chunks)

    return await run_in_threadpool(
        _process_github_webhook_sync,
        body_bytes,
        background_tasks,
        x_hub_signature_256,
        x_github_event,
        x_github_delivery,
        x_sentinel_project_id,
        x_sentinel_organization_id,
        db,
    )


def _process_github_webhook_sync(
    body_bytes: bytes,
    background_tasks: BackgroundTasks,
    x_hub_signature_256: str | None,
    x_github_event: str | None,
    x_github_delivery: str | None,
    x_sentinel_project_id: str | None,
    x_sentinel_organization_id: str | None,
    db: Session,
):
    if not _verify_github_signature(body_bytes, x_hub_signature_256):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "INVALID_SIGNATURE", "message": "Webhook signature mismatch"},
        )

    try:
        payload = json.loads(body_bytes)
    except (json.JSONDecodeError, RecursionError, UnicodeDecodeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "INVALID_PAYLOAD", "message": "Expected valid JSON payload"},
        )

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "INVALID_PAYLOAD", "message": "Expected JSON object payload"},
        )

    event_name = (x_github_event or "push").strip().lower()
    if event_name == "ping":
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "PONG", "message": "Webhook ping verified"},
        )
    if event_name not in ("push", "pull_request", "workflow_dispatch", "repository_dispatch"):
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "IGNORED",
                "code": "UNSUPPORTED_EVENT",
                "message": f"Event '{event_name}' does not trigger dependency scans.",
            },
        )
    if event_name == "pull_request":
        pr_action = str(payload.get("action") or "").strip().lower()
        if pr_action and pr_action not in _ALLOWED_PR_ACTIONS:
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "IGNORED",
                    "code": "IGNORED_PR_ACTION",
                    "message": f"Pull request action '{pr_action}' does not trigger dependency scans.",
                },
            )

    # Atomic X-GitHub-Delivery replay/duplicate suppression (ISS-47)
    delivery_id = (x_github_delivery or "").strip()
    if delivery_id:
        from app.db.models import WebhookDelivery

        if len(delivery_id) > 128:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "INVALID_DELIVERY_ID", "message": "Invalid X-GitHub-Delivery header"},
            )
        existing_delivery = (
            db.query(WebhookDelivery)
            .filter(WebhookDelivery.delivery_id == delivery_id)
            .first()
        )
        if existing_delivery is not None:
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "IGNORED",
                    "code": "DUPLICATE_DELIVERY",
                    "message": "Duplicate webhook delivery already processed.",
                },
            )

    after_raw = str(payload.get("after") or "").strip()
    if payload.get("deleted") is True or (after_raw and after_raw == "0" * 40):
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "IGNORED",
                "code": "BRANCH_DELETED",
                "message": "Deleted branch event ignored; no commit to scan.",
            },
        )

    payload_pair, payload_slug, repo_payload_conflict = _extract_payload_repo_identity(payload)
    org_filter = x_sentinel_organization_id.strip() if (x_sentinel_organization_id and x_sentinel_organization_id.strip()) else None

    project = None
    if x_sentinel_project_id:
        project = repo.get_project(db, x_sentinel_project_id)
        if not project:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "NO_PROJECT", "message": "No matching project found for webhook repository"},
            )
        if org_filter and project.organization_id != org_filter:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "FORBIDDEN", "message": "Project does not belong to specified organization"},
            )
        assert_project_active(project)

        if repo_payload_conflict or not project.repo_url or not (payload_pair or payload_slug) or not _repos_match(
            project.repo_url, payload_pair, payload_slug
        ):
            _record_webhook_rejection(
                db,
                project=project,
                reason_code="REPOSITORY_PROJECT_MISMATCH",
                message="Webhook repository metadata does not match the target project's configured repository.",
                event_name=event_name,
                http_status=status.HTTP_409_CONFLICT,
                commit_sha=after_raw or None,
                payload_repo=payload_slug,
            )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "REPOSITORY_PROJECT_MISMATCH",
                    "message": "Webhook repository does not match the configured project repository.",
                },
            )
    else:
        if repo_payload_conflict:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "INVALID_PAYLOAD", "message": "Conflicting repository identifiers in webhook payload"},
            )
        if not (payload_pair or payload_slug):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "INVALID_PAYLOAD", "message": "Webhook payload is missing repository identification"},
            )

        active_matches = [
            c
            for c in repo.list_projects(db, org_id=org_filter, archived=False)
            if c.repo_url and _repos_match(c.repo_url, payload_pair, payload_slug)
        ]
        if len(active_matches) > 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "AMBIGUOUS_PROJECT",
                    "message": "Multiple projects match this repository; specify X-Sentinel-Project-Id.",
                },
            )
        if len(active_matches) == 1:
            project = active_matches[0]
        else:
            archived_matches = [
                c
                for c in repo.list_projects(db, org_id=org_filter, archived=True)
                if c.repo_url and _repos_match(c.repo_url, payload_pair, payload_slug)
            ]
            if len(archived_matches) == 1:
                assert_project_active(archived_matches[0])
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "NO_PROJECT", "message": "No matching project found for webhook repository"},
            )

    commit_sha, target_ref, ref_err = _resolve_target_ref(payload, event_name)
    if ref_err:
        _record_webhook_rejection(
            db,
            project=project,
            reason_code="INVALID_COMMIT_REF",
            message=ref_err,
            event_name=event_name,
            http_status=status.HTTP_400_BAD_REQUEST,
            commit_sha=after_raw or None,
            payload_repo=payload_slug,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "INVALID_COMMIT_REF", "message": ref_err},
        )

    try:
        discovered_manifests = _invoke_fetch_manifests(project.repo_url, target_ref)
    except UpstreamManifestError as exc:
        _record_webhook_rejection(
            db,
            project=project,
            reason_code=exc.code,
            message=exc.safe_message,
            event_name=event_name,
            http_status=exc.status_code,
            commit_sha=commit_sha,
            target_ref=target_ref,
            payload_repo=payload_slug,
        )
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.safe_message},
        )
    except HTTPException as exc:
        safe_msg = "Failed to fetch repository manifests from upstream GitHub."
        _record_webhook_rejection(
            db,
            project=project,
            reason_code="MANIFEST_FETCH_FAILED",
            message=safe_msg,
            event_name=event_name,
            http_status=status.HTTP_502_BAD_GATEWAY,
            commit_sha=commit_sha,
            target_ref=target_ref,
            payload_repo=payload_slug,
            extra={"upstream_status": exc.status_code},
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "MANIFEST_FETCH_FAILED", "message": safe_msg},
        )
    except Exception as exc:
        logger.warning("Unexpected manifest discovery failure (%s)", type(exc).__name__)
        safe_msg = "Failed to retrieve repository manifests from upstream GitHub."
        _record_webhook_rejection(
            db,
            project=project,
            reason_code="MANIFEST_FETCH_FAILED",
            message=safe_msg,
            event_name=event_name,
            http_status=status.HTTP_502_BAD_GATEWAY,
            commit_sha=commit_sha,
            target_ref=target_ref,
            payload_repo=payload_slug,
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "MANIFEST_FETCH_FAILED", "message": safe_msg},
        )

    selected_manifest = _select_supported_manifest(discovered_manifests)
    if not selected_manifest:
        discovered_count = len(discovered_manifests) if isinstance(discovered_manifests, list) else 0
        safe_msg = "Repository contains no supported dependency manifest or SBOM file."
        _record_webhook_rejection(
            db,
            project=project,
            reason_code="NO_SUPPORTED_MANIFEST",
            message=safe_msg,
            event_name=event_name,
            http_status=status.HTTP_422_UNPROCESSABLE_ENTITY,
            commit_sha=commit_sha,
            target_ref=target_ref,
            payload_repo=payload_slug,
            extra={"discovered_files_count": discovered_count},
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "NO_SUPPORTED_MANIFEST", "message": safe_msg},
        )

    manifest_path = selected_manifest["path"]
    manifest_format_hint = selected_manifest.get("format", "auto")

    try:
        content_res = _invoke_fetch_manifest_content(project.repo_url, manifest_path, target_ref)
    except UpstreamManifestError as exc:
        _record_webhook_rejection(
            db,
            project=project,
            reason_code=exc.code,
            message=exc.safe_message,
            event_name=event_name,
            http_status=exc.status_code,
            commit_sha=commit_sha,
            target_ref=target_ref,
            payload_repo=payload_slug,
            manifest_path=manifest_path,
        )
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.safe_message},
        )
    except HTTPException as exc:
        safe_msg = "Failed to fetch manifest file content from upstream GitHub."
        _record_webhook_rejection(
            db,
            project=project,
            reason_code="MANIFEST_FETCH_FAILED",
            message=safe_msg,
            event_name=event_name,
            http_status=status.HTTP_502_BAD_GATEWAY,
            commit_sha=commit_sha,
            target_ref=target_ref,
            payload_repo=payload_slug,
            manifest_path=manifest_path,
            extra={"upstream_status": exc.status_code},
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "MANIFEST_FETCH_FAILED", "message": safe_msg},
        )
    except Exception as exc:
        logger.warning("Unexpected manifest content retrieval failure (%s)", type(exc).__name__)
        safe_msg = "Failed to retrieve manifest content from upstream GitHub."
        _record_webhook_rejection(
            db,
            project=project,
            reason_code="MANIFEST_FETCH_FAILED",
            message=safe_msg,
            event_name=event_name,
            http_status=status.HTTP_502_BAD_GATEWAY,
            commit_sha=commit_sha,
            target_ref=target_ref,
            payload_repo=payload_slug,
            manifest_path=manifest_path,
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "MANIFEST_FETCH_FAILED", "message": safe_msg},
        )

    if not isinstance(content_res, dict):
        safe_msg = "Invalid manifest response returned by upstream fetcher."
        _record_webhook_rejection(
            db,
            project=project,
            reason_code="MANIFEST_FETCH_FAILED",
            message=safe_msg,
            event_name=event_name,
            http_status=status.HTTP_502_BAD_GATEWAY,
            commit_sha=commit_sha,
            target_ref=target_ref,
            payload_repo=payload_slug,
            manifest_path=manifest_path,
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "MANIFEST_FETCH_FAILED", "message": safe_msg},
        )

    raw_fetched_ref = content_res.get("ref")
    fetched_ref = raw_fetched_ref.strip() if isinstance(raw_fetched_ref, str) else ""
    if target_ref and (not fetched_ref or fetched_ref != target_ref):
        reason_code = "COMMIT_REF_MISMATCH" if fetched_ref else "MISSING_FETCHED_REF"
        safe_msg = (
            "Fetched manifest ref did not match the webhook commit ref."
            if fetched_ref
            else "Upstream fetcher did not confirm the fetched git ref for the webhook commit."
        )
        _record_webhook_rejection(
            db,
            project=project,
            reason_code=reason_code,
            message=safe_msg,
            event_name=event_name,
            http_status=status.HTTP_502_BAD_GATEWAY,
            commit_sha=commit_sha,
            target_ref=target_ref,
            payload_repo=payload_slug,
            manifest_path=manifest_path,
            extra={"fetched_ref": fetched_ref or None},
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "MANIFEST_FETCH_FAILED", "message": safe_msg},
        )

    manifest_content = content_res.get("content")
    effective_format = str(content_res.get("format") or manifest_format_hint or "auto")
    validated_fmt, val_err_code, val_err_msg = _validate_fetched_manifest(
        manifest_content,
        effective_format,
        manifest_path,
    )
    if val_err_code or validated_fmt is None:
        _record_webhook_rejection(
            db,
            project=project,
            reason_code=val_err_code or "MALFORMED_MANIFEST",
            message=val_err_msg or "Fetched manifest is empty or malformed.",
            event_name=event_name,
            http_status=status.HTTP_422_UNPROCESSABLE_ENTITY,
            commit_sha=commit_sha,
            target_ref=target_ref,
            payload_repo=payload_slug,
            manifest_path=manifest_path,
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": val_err_code or "MALFORMED_MANIFEST",
                "message": val_err_msg or "Fetched manifest is empty or malformed.",
            },
        )

    result = MonitoringService.trigger_repo_change(
        project_id=project.id,
        commit_sha=commit_sha or "",
        raw_content=manifest_content,
        background_tasks=background_tasks,
        db=db,
        input_format=validated_fmt.value,
        manifest_path=manifest_path,
        repository_slug=payload_slug,
    )

    # Record WebhookDelivery ONLY after manifest fetch, validation, and scan enqueue succeed (P0-02)
    if delivery_id:
        from app.db.models import WebhookDelivery

        try:
            db.add(WebhookDelivery(delivery_id=delivery_id, event_name=event_name))
            db.commit()
        except IntegrityError:
            db.rollback()

    return {
        "status": "ACCEPTED",
        "message": f"Webhook processed for project {project.id}",
        "scan_id": result["scan_id"],
        "commit": (commit_sha or target_ref or "")[:8] or None,
        "manifest_path": manifest_path,
        "input_format": validated_fmt.value,
    }
