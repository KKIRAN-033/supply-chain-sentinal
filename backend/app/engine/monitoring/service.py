"""Continuous Monitoring Service.

Provides:
- Scheduled re-scans preserving original manifest / ecosystem via CycloneDX reconstruction (ISS-04)
- Repository change / commit event ingestion
- Post-sync advisory matching against historical project scans with persistent deduplicated alerts (ISS-05 / ISS-19 / ISS-32)

Uses durable ScanJob persistence rather than volatile in-memory payloads.
"""
import hashlib
import json
import logging
from typing import Optional

from fastapi import BackgroundTasks
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import compute_sha256, generate_id, utc_now
from app.db import repositories as repo
from app.db.models import Alert, Component, NotificationSetting, Project, Scan, VulnerabilityAdvisory
from app.engine.intelligence.versioning import canonicalize_ecosystem, is_version_affected
from app.engine.monitoring.notifier import dispatch_alert_notification
from app.engine.worker import execute_scan_job, scan_worker

logger = logging.getLogger(__name__)


def _reconstruct_cyclonedx_sbom(project_name: str, components: list, deps: list) -> str:
    """Reconstruct a valid CycloneDX 1.5 JSON SBOM from persisted scan components & edges (ISS-04)."""
    cdx_components = []
    deps_by_parent: dict[str, list[str]] = {}
    for d in deps:
        if d.parent_purl and d.child_purl:
            deps_by_parent.setdefault(d.parent_purl, []).append(d.child_purl)

    root_comp = next((c for c in components if c.scope == "root"), None)
    for c in components:
        if root_comp is not None and c.purl == root_comp.purl:
            continue
        cdx_components.append(
            {
                "type": "library",
                "bom-ref": c.purl,
                "name": c.name,
                "version": c.version or "",
                "purl": c.purl,
                "scope": "optional" if c.scope == "development" else "required",
            }
        )

    bom: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": cdx_components,
        "dependencies": [
            {"ref": parent, "dependsOn": sorted(set(children))}
            for parent, children in sorted(deps_by_parent.items())
        ],
    }
    if root_comp is not None:
        bom["metadata"] = {
            "component": {
                "type": "application",
                "bom-ref": root_comp.purl,
                "name": root_comp.name or project_name,
                "version": root_comp.version or "1.0.0",
                "purl": root_comp.purl,
            }
        }
    return json.dumps(bom)


class MonitoringService:
    """Orchestrates continuous monitoring triggers and persistent alerting."""

    @staticmethod
    def match_advisories_against_projects(
        db: Session,
        advisories: Optional[list[VulnerabilityAdvisory]] = None,
        *,
        dispatch_notifications: bool = True,
        organization_id: Optional[str] = None,
    ) -> dict:
        """Match active advisories against latest COMPLETED scan components across active projects (ISS-05 / ISS-19 / ISS-32)."""
        active_advs = advisories
        is_full_match = advisories is None
        if active_advs is None:
            active_advs = (
                db.query(VulnerabilityAdvisory)
                .filter(VulnerabilityAdvisory.advisory_status == "ACTIVE")
                .all()
            )
        if not active_advs and not is_full_match:
            return {"matched": 0, "created": 0, "deduplicated": 0, "resolved": 0, "notifications": {}}

        # Index active advisories by (canonical_eco, lower_pkg) and by cve_id (for KEV / GLOBAL)
        by_pkg: dict[tuple[str, str], list[VulnerabilityAdvisory]] = {}
        for adv in active_advs:
            if (adv.advisory_status or "ACTIVE").upper() != "ACTIVE":
                continue
            eco = canonicalize_ecosystem(adv.ecosystem or "")
            pkg = (adv.package_name or "").strip().lower()
            if eco and pkg:
                by_pkg.setdefault((eco, pkg), []).append(adv)

        if not by_pkg and not is_full_match:
            return {"matched": 0, "created": 0, "deduplicated": 0, "resolved": 0, "notifications": {}}

        proj_query = db.query(Project).filter(Project.archived_at.is_(None))
        if organization_id:
            proj_query = proj_query.filter(Project.organization_id == organization_id)
        active_projects = proj_query.all()
        fix_notify_cache: dict[str, bool] = {}
        matched = 0
        created = 0
        deduplicated = 0
        resolved = 0
        notif_counts: dict[str, int] = {}
        is_full_match = advisories is None
        inactive_adv_ids = set()
        if is_full_match:
            inactive_rows = (
                db.query(VulnerabilityAdvisory.source_advisory_id)
                .filter(VulnerabilityAdvisory.advisory_status.in_(("WITHDRAWN", "REJECTED")))
                .all()
            )
            inactive_adv_ids = {r[0] for r in inactive_rows if r[0]}

        for proj in active_projects:
            if proj.organization_id not in fix_notify_cache:
                org_pref = (
                    db.query(NotificationSetting)
                    .filter(NotificationSetting.organization_id == proj.organization_id)
                    .first()
                )
                fix_notify_cache[proj.organization_id] = (
                    bool(org_pref.notify_fix_available) if org_pref is not None else True
                )
            notify_fix = fix_notify_cache[proj.organization_id]
            latest_scan = (
                db.query(Scan)
                .filter(Scan.project_id == proj.id, Scan.status == "COMPLETED")
                .order_by(Scan.completed_at.desc(), Scan.created_at.desc(), Scan.id.desc())
                .first()
            )
            if not latest_scan:
                continue
            comps = (
                db.query(Component)
                .filter(Component.scan_id == latest_scan.id, Component.scope != "root")
                .all()
            )
            current_purls = {c.purl for c in comps if c.purl}
            for comp in comps:
                eco = canonicalize_ecosystem(comp.ecosystem or "")
                pkg = (comp.name or "").strip().lower()
                if not eco or not pkg or not comp.version:
                    continue
                for adv in by_pkg.get((eco, pkg), []):
                    ranges = adv.affected_ranges if isinstance(adv.affected_ranges, list) else []
                    versions_list = adv.affected_versions if isinstance(adv.affected_versions, list) else []
                    affected = bool(
                        (ranges and is_version_affected(comp.version, ranges, eco))
                        or (not ranges and versions_list and is_version_affected(comp.version, versions_list, eco))
                    )
                    if not affected:
                        continue
                    matched += 1
                    adv_key = (adv.cve_id or adv.ghsa_id or adv.source_advisory_id or adv.id).upper()
                    fixed_list = [str(v).strip() for v in (adv.fixed_versions or []) if str(v).strip()]
                    fixed_summary = ", ".join(fixed_list[:3]) if fixed_list else "Not yet published"
                    recommended_action = (
                        f"Update {comp.name} from {comp.version} to {fixed_list[0]} and run a fresh security scan."
                        if fixed_list
                        else f"Monitor {adv_key} for an official patch or consider replacing {comp.name}."
                    )
                    rich_description = (
                        f"Project: {proj.name}\n"
                        f"Installed version: {comp.version}\n"
                        f"Fixed version: {fixed_summary}\n"
                        f"Recommended action: {recommended_action}\n\n"
                        f"{adv.summary or adv.title or f'Advisory matched existing component {comp.purl}.'}"
                    )
                    dedup_raw = f"{proj.id}|{adv_key}|{comp.purl}"
                    dedup_key = hashlib.sha256(dedup_raw.encode("utf-8")).hexdigest()
                    existing = db.query(Alert).filter(Alert.dedup_key == dedup_key).first()
                    if existing:
                        # Fix-available alert update: if an OPEN alert previously had no fixed version and one is now published
                        if (
                            existing.status == "OPEN"
                            and fixed_list
                            and "Fixed version: Not yet published" in (existing.description or "")
                        ):
                            existing.title = f"[Fix Available] {adv_key} in {comp.name}@{comp.version} → {fixed_list[0]}"
                            existing.description = rich_description
                            existing.updated_at = utc_now()
                            if notify_fix:
                                existing.notification_status = "PENDING"
                                existing.notification_attempts = 0
                                existing.notification_error = None
                            db.commit()
                            if dispatch_notifications and notify_fix:
                                n_status = dispatch_alert_notification(db, existing)
                                notif_counts[n_status] = notif_counts.get(n_status, 0) + 1
                            created += 1
                            continue
                        deduplicated += 1
                        continue
                    alert = Alert(
                        id=generate_id("alt"),
                        organization_id=proj.organization_id,
                        project_id=proj.id,
                        scan_id=latest_scan.id,
                        advisory_id=adv.source_advisory_id,
                        cve_id=adv.cve_id,
                        component_purl=comp.purl,
                        component_name=comp.name,
                        severity=(adv.severity or "UNKNOWN").upper(),
                        title=f"{adv.cve_id or adv.source_advisory_id} affects {comp.name}@{comp.version}",
                        description=rich_description,
                        dedup_key=dedup_key,
                        status="OPEN",
                        notification_status="PENDING",
                        created_at=utc_now(),
                        updated_at=utc_now(),
                    )
                    try:
                        db.add(alert)
                        db.commit()
                        created += 1
                        repo.save_audit_event(
                            db,
                            "advisory_alert_created",
                            "alert",
                            alert.id,
                            {
                                "project_id": proj.id,
                                "scan_id": latest_scan.id,
                                "cve_id": adv.cve_id,
                                "component_purl": comp.purl,
                                "severity": alert.severity,
                            },
                            org_id=proj.organization_id,
                        )
                        if dispatch_notifications:
                            n_status = dispatch_alert_notification(db, alert)
                            notif_counts[n_status] = notif_counts.get(n_status, 0) + 1
                    except IntegrityError:
                        db.rollback()
                        deduplicated += 1

            # Auto-resolve OPEN alerts when the affected component was removed/upgraded in a newer COMPLETED scan
            # or when its source advisory is WITHDRAWN/REJECTED (P0-07).
            if is_full_match:
                open_alerts = (
                    db.query(Alert)
                    .filter(Alert.project_id == proj.id, Alert.status == "OPEN")
                    .all()
                )
                for oa in open_alerts:
                    reason = None
                    if oa.advisory_id and oa.advisory_id in inactive_adv_ids:
                        reason = "advisory_withdrawn_or_rejected"
                    elif oa.component_purl and oa.component_purl not in current_purls and oa.scan_id != latest_scan.id:
                        reason = "component_updated_or_removed_in_latest_scan"
                    if reason:
                        oa.status = "RESOLVED"
                        oa.updated_at = utc_now()
                        db.commit()
                        resolved += 1
                        repo.save_audit_event(
                            db,
                            "advisory_alert_auto_resolved",
                            "alert",
                            oa.id,
                            {
                                "project_id": proj.id,
                                "latest_scan_id": latest_scan.id,
                                "previous_scan_id": oa.scan_id,
                                "component_purl": oa.component_purl,
                                "reason": reason,
                            },
                            org_id=proj.organization_id,
                        )

        return {
            "matched": matched,
            "created": created,
            "deduplicated": deduplicated,
            "resolved": resolved,
            "notifications": notif_counts,
        }

    @staticmethod
    def run_due_scheduled_scans(
        db: Session,
        *,
        interval_seconds: Optional[int] = None,
    ) -> dict:
        """Queue due periodic rescans safely across multiple workers with DB-backed locking & deduplication (ISS-04).

        Prevents duplicate jobs across concurrent workers/restarts using per-project PostgreSQL advisory
        transaction locks (or SQLite write-lock serialization) plus persisted Scan/ScanJob recency checks.
        """
        from datetime import timedelta
        from sqlalchemy import text
        from app.db.models import ScanJob

        interval = int(
            interval_seconds
            if interval_seconds is not None
            else getattr(settings, "SCHEDULED_RESCAN_INTERVAL_SECONDS", 86400)
        )
        interval = max(60, interval)
        cutoff_naive = (utc_now() - timedelta(seconds=interval)).replace(tzinfo=None)
        dialect = db.bind.dialect.name if db.bind is not None else ""

        project_ids = [p.id for p in db.query(Project).filter(Project.archived_at.is_(None)).all()]
        db.rollback()
        triggered: list[str] = []
        skipped_recent = 0
        skipped_active = 0
        skipped_no_baseline = 0
        errors = 0

        for proj_id in project_ids:
            try:
                if dialect == "postgresql":
                    lock_key = int.from_bytes(
                        hashlib.sha256(f"scs_sched:{proj_id}".encode("utf-8")).digest()[:8],
                        byteorder="big",
                        signed=True,
                    )
                    acquired = db.execute(
                        text("SELECT pg_try_advisory_xact_lock(CAST(:k AS BIGINT))"),
                        {"k": lock_key},
                    ).scalar()
                    if not acquired:
                        db.rollback()
                        skipped_active += 1
                        continue
                elif dialect == "sqlite":
                    try:
                        db.execute(text("BEGIN IMMEDIATE"))
                    except Exception:
                        pass

                has_active_job = (
                    db.query(ScanJob.id)
                    .filter(ScanJob.project_id == proj_id, ScanJob.status.in_(("QUEUED", "RUNNING")))
                    .first()
                )
                if has_active_job:
                    db.rollback()
                    skipped_active += 1
                    continue

                latest_scan = (
                    db.query(Scan)
                    .filter(Scan.project_id == proj_id)
                    .order_by(Scan.created_at.desc(), Scan.id.desc())
                    .first()
                )
                if not latest_scan:
                    db.rollback()
                    skipped_no_baseline += 1
                    continue

                latest_ts = latest_scan.created_at
                if latest_ts is not None:
                    latest_naive = latest_ts.replace(tzinfo=None) if getattr(latest_ts, "tzinfo", None) else latest_ts
                    if latest_naive >= cutoff_naive:
                        db.rollback()
                        skipped_recent += 1
                        continue

                # Require at least one completed scan with components to reconstruct
                completed_exists = (
                    db.query(Scan.id)
                    .filter(Scan.project_id == proj_id, Scan.status == "COMPLETED")
                    .first()
                )
                if not completed_exists:
                    db.rollback()
                    skipped_no_baseline += 1
                    continue

                res = MonitoringService.trigger_scheduled_scan(proj_id, None, db)
                triggered.append(res["scan_id"])
            except Exception as exc:
                db.rollback()
                errors += 1
                logger.warning("Scheduled rescan skipped for project %s (%s)", proj_id, type(exc).__name__)

        return {
            "triggered": triggered,
            "skipped_recent": skipped_recent,
            "skipped_active": skipped_active,
            "skipped_no_baseline": skipped_no_baseline,
            "errors": errors,
        }

    @staticmethod
    def trigger_scheduled_scan(
        project_id: str,
        background_tasks: Optional[BackgroundTasks],
        db: Session,
    ) -> dict:
        """Trigger a scheduled scan preserving original manifest format (never fake PyPI lines — ISS-04)."""
        project = repo.get_project(db, project_id)
        if not project:
            raise ValueError(f"Project {project_id} not found")
        if getattr(project, "archived_at", None) is not None:
            raise ValueError(f"Project {project_id} is archived")

        scans = repo.list_scans(db, project_id)
        if not scans:
            raise ValueError(f"No previous scans available to re-scan for project {project_id}")

        latest_scan = next((s for s in scans if s.status == "COMPLETED"), scans[0])
        raw_content = None
        input_format = latest_scan.input_format

        # 1. Reuse retained raw manifest if still stored on the scan job
        job = repo.get_scan_job_by_scan_id(db, latest_scan.id) if hasattr(repo, "get_scan_job_by_scan_id") else getattr(latest_scan, "job", None)
        if job and getattr(job, "raw_content", None) and job.raw_content.strip():
            raw_content = job.raw_content

        # 2. Otherwise reconstruct valid CycloneDX 1.5 JSON SBOM preserving exact PURLs/ecosystems/edges
        if not raw_content:
            components = repo.get_components(db, latest_scan.id)
            deps = repo.get_dependencies(db, latest_scan.id)
            if not components:
                raise ValueError(f"No components available to re-scan for project {project_id}")
            raw_content = _reconstruct_cyclonedx_sbom(project.name, components, deps)
            input_format = "cyclonedx_json"

        new_scan = repo.create_scan(
            db,
            project_id,
            input_format=input_format,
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

        if background_tasks is not None:
            background_tasks.add_task(execute_scan_job, scan_id)
        scan_worker.notify()

        repo.save_audit_event(
            db,
            "monitoring_scheduled_scan_triggered",
            "scan",
            scan_id,
            {"project_id": project_id, "trigger": "schedule", "input_format": input_format},
            org_id=project.organization_id,
        )
        return {"scan_id": scan_id, "status": "PENDING", "trigger": "scheduled", "input_format": input_format}

    @staticmethod
    def trigger_repo_change(
        project_id: str,
        commit_sha: str,
        raw_content: str,
        background_tasks: BackgroundTasks,
        db: Session,
        input_format: str = "auto",
        manifest_path: str | None = None,
        repository_slug: str | None = None,
    ) -> dict:
        """Trigger durable scan upon receiving a validated repository commit/push manifest."""
        from app.core.constants import InputFormat
        from app.engine.parser import detect_format, parse

        project = repo.get_project(db, project_id)
        if not project:
            raise ValueError(f"Project {project_id} not found")
        if getattr(project, "archived_at", None) is not None:
            raise ValueError(f"Project {project_id} is archived")

        if not isinstance(raw_content, str) or not raw_content.strip():
            raise ValueError("Cannot trigger repository scan without non-empty manifest content")
        if "\x00" in raw_content:
            raise ValueError("Manifest contains invalid null bytes")

        fmt = detect_format(raw_content, input_format or "auto")
        if fmt in (InputFormat.UNKNOWN, InputFormat.UNKNOWN_JSON, InputFormat.MALFORMED_JSON):
            raise ValueError(f"Manifest is malformed or unsupported ({fmt.value})")
        components = parse(raw_content, fmt)
        if not components:
            raise ValueError("Manifest yielded zero parseable components")

        provenance = {
            k: v
            for k, v in (
                ("manifest_path", manifest_path),
                ("commit_sha", commit_sha or None),
                ("repository", repository_slug),
            )
            if v
        }

        scan = repo.create_scan(
            db,
            project_id,
            input_format=fmt.value,
            source=f"repo_push_{commit_sha[:8]}" if commit_sha else "repo_push",
            sbom_hash=compute_sha256(raw_content.encode("utf-8")),
            provenance=provenance or None,
        )

        scan_id = scan.id
        repo.create_scan_job(
            db,
            scan_id=scan_id,
            project_id=project_id,
            raw_content=raw_content,
            max_attempts=settings.SCAN_JOB_MAX_ATTEMPTS,
        )

        if background_tasks is not None:
            background_tasks.add_task(execute_scan_job, scan_id)
        scan_worker.notify()

        repo.save_audit_event(
            db,
            "monitoring_repo_change_triggered",
            "scan",
            scan_id,
            {
                "project_id": project_id,
                "commit_sha": commit_sha,
                "manifest_path": manifest_path,
                "repository": repository_slug,
                "input_format": fmt.value,
                "trigger": "repository_change",
            },
            org_id=project.organization_id,
        )
        return {
            "scan_id": scan_id,
            "status": "PENDING",
            "commit_sha": commit_sha,
            "manifest_path": manifest_path,
            "input_format": fmt.value,
            "trigger": "repo_change",
        }
