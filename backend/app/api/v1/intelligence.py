"""Live Vulnerability Intelligence & Synchronization API endpoints."""
import logging
from typing import List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import get_current_principal, require_roles
from app.db import repositories as repo
from app.db.base import get_db
from app.engine.intelligence.sync_service import (
    ALLOWED_INTELLIGENCE_SOURCES,
    get_intelligence_freshness_report,
    sync_sources,
)
from app.engine.worker import scan_worker

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/intelligence", tags=["intelligence"])


class IntelligenceSyncRequest(BaseModel):
    sources: Optional[List[str]] = Field(
        default=None,
        description="Optional list of sources to sync: osv, ghsa, nvd, cisa_kev, cve_cna. Defaults to all enabled sources.",
    )


@router.get("/status")
def get_intelligence_status(
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Return aggregated vulnerability intelligence status, worker scheduler health, and source freshness."""
    repo.ensure_intelligence_source_states(db)
    freshness = get_intelligence_freshness_report(db)
    worker_status = scan_worker.get_status()
    return {
        **freshness,
        "worker_status": worker_status,
        "configured_sources": {
            "osv": bool(settings.ENABLE_OSV),
            "ghsa": bool(settings.ENABLE_GHSA),
            "nvd": bool(settings.ENABLE_NVD),
            "cisa_kev": bool(settings.ENABLE_CISA_KEV),
            "cve_cna": bool(settings.ENABLE_CVE_CNA),
        },
        "credentials_configured": {
            "nvd_api_key": bool(settings.NVD_API_KEY and settings.NVD_API_KEY.strip()),
            "github_token": bool(settings.GITHUB_TOKEN and settings.GITHUB_TOKEN.strip()),
        },
    }


@router.get("/sources")
def list_intelligence_sources(
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Return source-by-source synchronization metadata and freshness classification."""
    repo.ensure_intelligence_source_states(db)
    report = get_intelligence_freshness_report(db)
    return {
        "overall_status": report["overall_status"],
        "stale_warning": report["stale_warning"],
        "stale_sources": report["stale_sources"],
        "sources": report["sources"],
    }


@router.get("/freshness")
def get_intelligence_freshness(
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Return strict upstream publication vs application fetch timestamps and stale warnings."""
    repo.ensure_intelligence_source_states(db)
    return get_intelligence_freshness_report(db)


@router.get("/sync-history")
def get_intelligence_sync_history(
    source: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Return paginated synchronization history across all upstream intelligence providers."""
    clean_source = source.strip().lower() if isinstance(source, str) and source.strip() else None
    if clean_source and clean_source not in ALLOWED_INTELLIGENCE_SOURCES:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "INVALID_SOURCE",
                "message": f"Unsupported source '{clean_source}'. Allowed: {', '.join(ALLOWED_INTELLIGENCE_SOURCES)}",
            },
        )

    rows = repo.list_sync_history(db, source=clean_source, limit=limit, offset=offset)
    items = [
        {
            "id": r.id,
            "source": r.source,
            "trigger": r.trigger,
            "status": r.status,
            "started_at": r.started_at.isoformat() + "Z" if r.started_at else None,
            "completed_at": r.completed_at.isoformat() + "Z" if r.completed_at else None,
            "duration_ms": r.duration_ms,
            "records_fetched": r.records_fetched,
            "records_upserted": r.records_upserted,
            "source_updated_at": r.source_updated_at.isoformat() + "Z" if r.source_updated_at else None,
            "error_message": r.error_message,
            "details": r.details,
        }
        for r in rows
    ]
    return {
        "items": items,
        "limit": limit,
        "offset": offset,
        "count": len(items),
    }


@router.post("/sync")
def trigger_intelligence_sync(
    req: Optional[IntelligenceSyncRequest] = Body(default=None),
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Manually synchronize configured upstream vulnerability intelligence sources (admin/analyst only)."""
    requested = req.sources if (req and req.sources) else None
    if requested is not None:
        normalized = []
        for s in requested:
            clean = (s or "").strip().lower()
            if clean not in ALLOWED_INTELLIGENCE_SOURCES:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "INVALID_SOURCE",
                        "message": f"Unsupported source '{clean}'. Allowed: {', '.join(ALLOWED_INTELLIGENCE_SOURCES)}",
                    },
                )
            if clean not in normalized:
                normalized.append(clean)
        selected = normalized
    else:
        selected = [
            src
            for src, enabled in (
                ("osv", settings.ENABLE_OSV),
                ("ghsa", settings.ENABLE_GHSA),
                ("nvd", settings.ENABLE_NVD),
                ("cisa_kev", settings.ENABLE_CISA_KEV),
                ("cve_cna", settings.ENABLE_CVE_CNA),
            )
            if enabled
        ]

    if not selected:
        return {"triggered_by": principal["id"], "sources": [], "results": []}

    repo.ensure_intelligence_source_states(db)

    results = sync_sources(
        sources=selected,
        worker_id=f"manual-{principal['id']}",
        trigger="manual",
        triggered_by=principal["id"],
    )

    try:
        repo.save_audit_event(
            db,
            action="intelligence_sync_triggered",
            resource_type="intelligence",
            resource_id=",".join(selected),
            details={
                "sources": selected,
                "statuses": {r.get("source"): r.get("status") for r in results},
                "total_updated": sum(int(r.get("records_updated") or 0) for r in results),
            },
            org_id=principal["organization_id"],
            user_id=principal["id"],
        )
    except Exception as exc:
        logger.warning(f"Failed to record intelligence sync audit event: {exc}")

    if results and all(r.get("status") == "SKIPPED_LOCKED" for r in results):
        raise HTTPException(
            status_code=409,
            detail={
                "code": "SYNC_ALREADY_IN_PROGRESS",
                "message": "Requested intelligence source(s) are already being synchronized by another worker.",
            },
        )

    return {
        "triggered_by": principal["id"],
        "sources": selected,
        "results": results,
        "freshness": get_intelligence_freshness_report(db),
    }
