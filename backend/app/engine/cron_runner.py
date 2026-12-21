"""Standalone one-shot maintenance & monitoring cron runner.

Designed for scheduled execution (e.g., Render Cron Job, Kubernetes CronJob, or systemd timer):
1. Recover stale/expired ScanJobs
2. Synchronize due vulnerability intelligence sources (leased, idempotent)
3. Match active advisories and trigger due scheduled rescans
4. Recover stale SENDING alerts and retry PENDING/FAILED notifications

Usage:
    cd backend && python -m app.engine.cron_runner
"""
import json
import logging
import sys
import uuid

from app.core.config import settings
from app.db import base as db_base
from app.db import repositories as repo
from app.engine.intelligence.sync_service import sync_due_sources
from app.engine.monitoring.notifier import recover_and_retry_notifications
from app.engine.monitoring.service import MonitoringService

logger = logging.getLogger(__name__)


def run_cron_cycle(worker_id: str | None = None) -> dict:
    """Execute one deterministic, idempotent monitoring & maintenance cycle."""
    runner_id = worker_id or f"cron_{uuid.uuid4().hex[:8]}"
    summary: dict = {"runner_id": runner_id, "errors": []}

    # 1. Stale scan job recovery
    db = db_base.SessionLocal()
    try:
        summary["stale_scan_recovery"] = repo.recover_stale_scan_jobs(
            db, lease_seconds=settings.SCAN_JOB_LEASE_SECONDS
        )
    except Exception as exc:
        logger.exception("Cron stale scan recovery failed")
        summary["errors"].append(f"stale_scan_recovery:{type(exc).__name__}")
    finally:
        db.close()

    # 2. Due vulnerability intelligence sync
    try:
        summary["intelligence_sync"] = sync_due_sources(worker_id=runner_id)
    except Exception as exc:
        logger.exception("Cron intelligence sync failed")
        summary["errors"].append(f"intelligence_sync:{type(exc).__name__}")

    # 3. Due scheduled rescans (DB-guarded against duplicates)
    if getattr(settings, "ENABLE_SCHEDULED_RESCANS", True):
        db = db_base.SessionLocal()
        try:
            summary["scheduled_rescans"] = MonitoringService.run_due_scheduled_scans(
                db,
                interval_seconds=getattr(settings, "SCHEDULED_RESCAN_INTERVAL_SECONDS", 86400),
            )
        except Exception as exc:
            logger.exception("Cron scheduled rescans failed")
            summary["errors"].append(f"scheduled_rescans:{type(exc).__name__}")
        finally:
            db.close()
    else:
        summary["scheduled_rescans"] = {"skipped": "disabled"}

    # 4. Recover stale SENDING alerts and retry PENDING/FAILED notifications
    db = db_base.SessionLocal()
    try:
        summary["notifications"] = recover_and_retry_notifications(db)
    except Exception as exc:
        logger.exception("Cron notification recovery failed")
        summary["errors"].append(f"notifications:{type(exc).__name__}")
    finally:
        db.close()

    return summary


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(name)s | %(message)s")
    result = run_cron_cycle()
    print(json.dumps(result, default=str))
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
