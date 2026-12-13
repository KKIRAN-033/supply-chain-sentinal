"""Continuous Monitoring Service.

Provides lightweight trigger abstraction for:
- Scheduled re-scans
- Repository change / commit events
- Advisory-change checks

Uses durable ScanJob persistence rather than volatile in-memory payloads.
"""
import logging
from fastapi import BackgroundTasks
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import compute_sha256
from app.db import repositories as repo
from app.engine.worker import execute_scan_job, scan_worker

logger = logging.getLogger(__name__)


class MonitoringService:
    """Orchestrates continuous monitoring triggers to the durable scan pipeline."""

    @staticmethod
    def trigger_scheduled_scan(project_id: str, background_tasks: BackgroundTasks, db: Session) -> dict:
        """Trigger a scheduled scan for a project using its latest available manifest."""
        project = repo.get_project(db, project_id)
        if not project:
            raise ValueError(f"Project {project_id} not found")
        if getattr(project, "archived_at", None) is not None:
            raise ValueError(f"Project {project_id} is archived")

        scans = repo.list_scans(db, project_id)
        if not scans:
            raise ValueError(f"No previous scans available to re-scan for project {project_id}")

        latest_scan = scans[0]
        components = repo.get_components(db, latest_scan.id)
        req_lines = [f"{c.name}=={c.version}" for c in components if c.name and c.version and c.scope != "root"]
        raw_content = "\n".join(req_lines) or "dependencies: []"

        new_scan = repo.create_scan(
            db,
            project_id,
            input_format=latest_scan.input_format,
            ecosystem=latest_scan.input_ecosystem,
            source="scheduled_monitoring",
            sbom_hash=compute_sha256(raw_content.encode("utf-8")),
        )

        scan_id = new_scan.id
        repo.create_scan_job(
            db,
            scan_id=scan_id,
            project_id=project_id,
            raw_content=raw_content,
            max_attempts=settings.SCAN_JOB_MAX_ATTEMPTS,
        )

        background_tasks.add_task(execute_scan_job, scan_id)
        scan_worker.notify()

        repo.save_audit_event(
            db,
            "monitoring_scheduled_scan_triggered",
            "scan",
            scan_id,
            {"project_id": project_id, "trigger": "schedule"},
            org_id=project.organization_id,
        )
        return {"scan_id": scan_id, "status": "PENDING", "trigger": "scheduled"}

    @staticmethod
    def trigger_repo_change(
        project_id: str,
        commit_sha: str,
        raw_content: str,
        background_tasks: BackgroundTasks,
        db: Session,
        input_format: str = "auto",
    ) -> dict:
        """Trigger durable scan upon receiving a repository commit/push event."""
        project = repo.get_project(db, project_id)
        if not project:
            raise ValueError(f"Project {project_id} not found")
        if getattr(project, "archived_at", None) is not None:
            raise ValueError(f"Project {project_id} is archived")

        scan = repo.create_scan(
            db,
            project_id,
            input_format=input_format if input_format != "auto" else None,
            source=f"repo_push_{commit_sha[:8]}" if commit_sha else "repo_push",
            sbom_hash=compute_sha256(raw_content.encode("utf-8")),
        )

        scan_id = scan.id
        repo.create_scan_job(
            db,
            scan_id=scan_id,
            project_id=project_id,
            raw_content=raw_content,
            max_attempts=settings.SCAN_JOB_MAX_ATTEMPTS,
        )

        background_tasks.add_task(execute_scan_job, scan_id)
        scan_worker.notify()

        repo.save_audit_event(
            db,
            "monitoring_repo_change_triggered",
            "scan",
            scan_id,
            {"project_id": project_id, "commit_sha": commit_sha, "trigger": "repository_change"},
            org_id=project.organization_id,
        )
        return {"scan_id": scan_id, "status": "PENDING", "commit_sha": commit_sha, "trigger": "repo_change"}
