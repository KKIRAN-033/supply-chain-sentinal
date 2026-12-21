"""Durable database-backed scan worker with lease heartbeat renewal and ownership fencing."""
import logging
import os
import threading
import uuid
from typing import Optional

from app.core.config import settings
from app.db import base as db_base
from app.db import repositories as repo
from app.engine.orchestrator import run_scan

logger = logging.getLogger(__name__)

_WORKER_INSTANCE_ID = f"wrk_{os.getpid()}_{uuid.uuid4().hex[:8]}"


class _LeaseHeartbeat:
    """Thread-safe lease renewal thread holding only primitive identifiers.

    Immediately signals lease loss if ownership is lost OR if a database outage
    prevents confirming renewal (fail-closed so stale/partitioned workers halt).
    """

    def __init__(self, job_id: str, worker_id: str, lease_generation: int, interval_seconds: float):
        repo._validate_non_empty_str(job_id, "job_id")
        valid_worker_id, valid_generation = repo._validate_worker_ownership(worker_id, lease_generation)
        self.job_id = job_id
        self.worker_id = valid_worker_id
        self.lease_generation = valid_generation
        self.interval = max(0.02, float(interval_seconds))
        self.lease_lost_event = threading.Event()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def lease_lost(self) -> bool:
        return self.lease_lost_event.is_set()

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._run,
            name=f"lease-hb-{self.job_id}",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _run(self) -> None:
        while not self._stop_event.wait(timeout=self.interval):
            hb_db = db_base.SessionLocal()
            try:
                ok = repo.renew_scan_job_lease(
                    hb_db,
                    self.job_id,
                    self.worker_id,
                    lease_generation=self.lease_generation,
                )
                if not ok:
                    self.lease_lost_event.set()
                    logger.warning(
                        f"Worker {self.worker_id} (gen={self.lease_generation}) lost lease on job {self.job_id}; halting."
                    )
                    break
            except Exception as exc:
                # Fail closed on DB outage / error so partitioned worker stops immediately
                self.lease_lost_event.set()
                logger.error(
                    f"Lease heartbeat DB outage/failure for job {self.job_id} (worker={self.worker_id}): {exc}; marking lease lost."
                )
                break
            finally:
                hb_db.close()


def execute_scan_job(
    scan_id: str,
    worker_id: Optional[str] = None,
    heartbeat_interval: Optional[float] = None,
) -> bool:
    """Atomically claim and execute a queued ScanJob with DB-fenced lease generation.

    Safe across multiple workers/processes:
    - Only the caller whose atomic QUEUED -> RUNNING transition succeeds runs the scan.
    - Monotonic lease_generation prevents stale workers from mutating scan state at every DB boundary.
    - A dedicated thread-safe heartbeat session renews locked_at continuously and halts on lease loss or DB error.
    """
    claimant = _WORKER_INSTANCE_ID if worker_id is None else repo._validate_worker_id(worker_id)
    db = db_base.SessionLocal()
    heartbeat: Optional[_LeaseHeartbeat] = None
    lease: Optional[repo.ScanLease] = None
    try:
        job = repo.get_scan_job_by_scan_id(db, scan_id)
        if not job:
            return False
        target_job_id = str(job.id)
        db.expunge(job)

        claimed_job = repo.claim_scan_job(db, target_job_id, claimant)
        if not claimed_job:
            return False

        lease = repo.ScanLease(
            job_id=str(claimed_job.id),
            scan_id=str(claimed_job.scan_id),
            worker_id=claimant,
            lease_generation=int(claimed_job.lease_generation),
            lease_seconds=int(settings.SCAN_JOB_LEASE_SECONDS),
        )
        raw_content = str(claimed_job.raw_content)
        db.expunge(claimed_job)

        hb_interval = (
            float(heartbeat_interval)
            if heartbeat_interval is not None
            else max(
                0.02,
                min(
                    float(settings.SCAN_JOB_HEARTBEAT_SECONDS),
                    float(settings.SCAN_JOB_LEASE_SECONDS) / 3.0,
                ),
            )
        )
        heartbeat = _LeaseHeartbeat(lease.job_id, claimant, lease.lease_generation, hb_interval)
        heartbeat.start()

        def _should_abort() -> bool:
            if heartbeat and heartbeat.lease_lost_event.is_set():
                return True
            check_db = db_base.SessionLocal()
            try:
                return not repo.verify_scan_job_owner(
                    check_db,
                    lease.scan_id,
                    lease.worker_id,
                    lease.lease_generation,
                )
            except Exception:
                return True
            finally:
                check_db.close()

        # Backward-compatible call supporting monkeypatched test callbacks with/without 'lease'
        import inspect
        sig = inspect.signature(run_scan)
        if "lease" in sig.parameters:
            run_scan(scan_id, raw_content, db, should_abort=_should_abort, lease=lease)
        else:
            run_scan(scan_id, raw_content, db, should_abort=_should_abort)
        heartbeat.stop()

        if heartbeat.lease_lost_event.is_set() or not repo.verify_scan_job_owner(
            db, lease.scan_id, lease.worker_id, lease.lease_generation
        ):
            logger.warning(f"Worker {lease.worker_id} (gen={lease.lease_generation}) aborted finalization for scan {scan_id}")
            return False

        db.expire_all()
        updated_scan = repo.get_scan(db, scan_id)
        if updated_scan and updated_scan.status == "COMPLETED":
            return repo.complete_scan_job(
                db,
                lease.scan_id,
                worker_id=lease.worker_id,
                lease_generation=lease.lease_generation,
                retain_raw_sbom=settings.RETAIN_RAW_SBOM,
            )

        err = (updated_scan.error_message if updated_scan else None) or "Scan did not complete"
        repo.fail_scan_job(
            db,
            lease.scan_id,
            err,
            worker_id=lease.worker_id,
            lease_generation=lease.lease_generation,
            retain_raw_sbom=settings.RETAIN_RAW_SBOM,
        )
        return True
    except repo.StaleLeaseError as exc:
        logger.warning(f"Stale worker {claimant} blocked during execution of scan {scan_id}: {exc}")
        try:
            db.rollback()
        except Exception:
            pass
        return False
    except Exception as exc:
        logger.error(f"Worker failure executing scan {scan_id}: {exc}", exc_info=True)
        try:
            if heartbeat:
                heartbeat.stop()
            if lease is not None and not (heartbeat and heartbeat.lease_lost_event.is_set()):
                repo.cleanup_partial_scan_artifacts(db, scan_id, lease=lease)
                repo.fail_scan_job(
                    db,
                    lease.scan_id,
                    str(exc),
                    worker_id=lease.worker_id,
                    lease_generation=lease.lease_generation,
                    retain_raw_sbom=settings.RETAIN_RAW_SBOM,
                )
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass
        return False
    finally:
        if heartbeat:
            heartbeat.stop()
        db.close()


class ScanWorkerLoop:
    """Lightweight in-process durable worker loop for queued ScanJobs & leased intelligence sync."""

    def __init__(self, poll_interval: float = 2.0):
        self._poll_interval = poll_interval
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._intel_thread: Optional[threading.Thread] = None
        self.started_at: Optional[str] = None
        self.last_heartbeat_at: Optional[str] = None
        self.last_cycle_success_at: Optional[str] = None
        self.last_error: Optional[str] = None
        self._last_intel_check: float = 0.0
        self._last_recovery_check: float = 0.0

    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive() and not self._stop_event.is_set())

    def get_status(self) -> dict:
        running = self.is_alive()
        intel_running = bool(self._intel_thread and self._intel_thread.is_alive() and not self._stop_event.is_set())
        return {
            "active": running,
            "worker_alive": running,
            "intel_scheduler_alive": intel_running,
            "worker_id": _WORKER_INSTANCE_ID,
            "started_at": self.started_at,
            "last_heartbeat_at": self.last_heartbeat_at,
            "last_cycle_success_at": self.last_cycle_success_at,
            "last_error": self.last_error,
            "poll_interval_seconds": self._poll_interval,
        }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        from app.core.security import utc_now

        self._stop_event.clear()
        self.started_at = utc_now().isoformat()
        self.last_heartbeat_at = self.started_at
        self._thread = threading.Thread(target=self._run, name="sentinel-scan-worker", daemon=True)
        self._thread.start()
        # Separate daemon thread for slow intelligence sync so scans never stall (ISS-45)
        is_test_env = (settings.ENVIRONMENT or "").lower() in ("test", "testing")
        if getattr(settings, "ENABLE_INTELLIGENCE_SCHEDULER", True) and not is_test_env:
            self._intel_thread = threading.Thread(target=self._run_intel_sync, name="sentinel-intel-sync", daemon=True)
            self._intel_thread.start()
        logger.info("Durable scan worker loop started")

    def notify(self) -> None:
        self._wake_event.set()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        if self._intel_thread and self._intel_thread.is_alive():
            self._intel_thread.join(timeout=timeout)
        logger.info("Durable scan worker loop stopped")

    def _run_intel_sync(self) -> None:
        while not self._stop_event.is_set():
            try:
                from app.engine.intelligence.sync_service import sync_due_sources

                sync_due_sources(worker_id=_WORKER_INSTANCE_ID)
            except Exception as exc:
                logger.warning("Intelligence sync thread error (%s)", type(exc).__name__)
            if getattr(settings, "ENABLE_SCHEDULED_RESCANS", True):
                sched_db = db_base.SessionLocal()
                try:
                    from app.engine.monitoring.service import MonitoringService

                    MonitoringService.run_due_scheduled_scans(
                        sched_db,
                        interval_seconds=getattr(settings, "SCHEDULED_RESCAN_INTERVAL_SECONDS", 86400),
                    )
                except Exception as exc:
                    logger.warning("Scheduled rescan tick error (%s)", type(exc).__name__)
                finally:
                    sched_db.close()
            notif_db = db_base.SessionLocal()
            try:
                from app.engine.monitoring.notifier import recover_and_retry_notifications

                rec = recover_and_retry_notifications(notif_db)
                if rec.get("recovered_stale_sending") or rec.get("retried"):
                    logger.info("Alert notification recovery/retry: %s", rec)
            except Exception as exc:
                logger.warning("Alert notification recovery tick error (%s)", type(exc).__name__)
            finally:
                notif_db.close()
            self._stop_event.wait(timeout=30.0)

    def _run(self) -> None:
        import time as _time
        from app.core.security import utc_now

        while not self._stop_event.is_set():
            try:
                now_iso = utc_now().isoformat()
                self.last_heartbeat_at = now_iso

                db = db_base.SessionLocal()
                try:
                    # Periodic runtime recovery of expired/orphaned scan jobs (ISS-45)
                    if (_time.monotonic() - self._last_recovery_check) >= 60.0:
                        self._last_recovery_check = _time.monotonic()
                        recovered = repo.recover_stale_scan_jobs(db, lease_seconds=settings.SCAN_JOB_LEASE_SECONDS)
                        if recovered.get("requeued") or recovered.get("failed"):
                            logger.warning("Periodic stale scan recovery: %s", recovered)

                    queued = repo.list_queued_scan_jobs(db, limit=5)
                    scan_ids = [j.scan_id for j in queued]
                finally:
                    db.close()

                for sid in scan_ids:
                    if self._stop_event.is_set():
                        break
                    execute_scan_job(sid)

                self.last_cycle_success_at = utc_now().isoformat()
                self.last_error = None
            except Exception as exc:
                self.last_error = type(exc).__name__
                logger.warning("Scan worker poll error (%s)", type(exc).__name__)

            self._wake_event.wait(timeout=self._poll_interval)
            self._wake_event.clear()


scan_worker = ScanWorkerLoop()
