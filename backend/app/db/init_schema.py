"""One-time pre-start database schema & intelligence source initialization entrypoint.

Run once before launching multi-worker Uvicorn processes:
    python -m app.db.init_schema

Safe and idempotent across SQLite and PostgreSQL (including Neon):
- Validates fail-closed production security configuration before connecting.
- Uses best-effort PostgreSQL advisory locking across rolling deployments.
- Executes additive table/column/index/unique-constraint migrations without dropping tables.
- Registers default intelligence sources (including cve_cna) without resetting sync cursors.
- Never exposes credentials or connection URLs in logs or stdout.
"""
import logging
import sys
from contextlib import contextmanager

from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from app.api.v1.auth import bootstrap_admin_from_env
from app.core.config import settings
from app.db import base as db_base
from app.db import repositories as repo

logger = logging.getLogger("sentinel.init_schema")

# Constant 32-bit advisory lock ID reserved for Supply-Chain Sentinel schema initialization
_PG_SCHEMA_LOCK_ID = 88421077


@contextmanager
def _postgres_init_lock(target_engine: Engine):
    """Best-effort session advisory lock serializing concurrent pre-start migrations on PostgreSQL."""
    if target_engine.dialect.name != "postgresql":
        yield
        return

    lock_conn = None
    locked = False
    try:
        lock_conn = target_engine.connect().execution_options(isolation_level="AUTOCOMMIT")
        lock_conn.execute(
            text("SELECT pg_advisory_lock(CAST(:lock_id AS BIGINT))"),
            {"lock_id": _PG_SCHEMA_LOCK_ID},
        )
        locked = True
    except Exception as exc:
        logger.debug("PostgreSQL advisory init lock unavailable (%s); continuing with idempotent DDL", type(exc).__name__)
    try:
        yield
    finally:
        if lock_conn is not None:
            if locked:
                try:
                    lock_conn.execute(
                        text("SELECT pg_advisory_unlock(CAST(:lock_id AS BIGINT))"),
                        {"lock_id": _PG_SCHEMA_LOCK_ID},
                    )
                except Exception:
                    pass
            try:
                lock_conn.close()
            except Exception:
                pass


def run_prestart_initialization(target_engine: Engine | None = None) -> dict:
    """Execute fail-closed config validation, additive schema init, source registration, and job recovery once."""
    settings.validate_production_security()
    active_engine = target_engine or db_base.engine

    with _postgres_init_lock(active_engine):
        reconciled = db_base.init_db(active_engine)

        db = db_base.SessionLocal() if target_engine is None else sessionmaker(
            autocommit=False, autoflush=False, bind=active_engine
        )()
        try:
            org = repo.ensure_default_organization(db)
            bootstrap_admin_from_env(db)
            sources = repo.ensure_intelligence_source_states(db)
            recovered = repo.recover_stale_scan_jobs(db, lease_seconds=settings.SCAN_JOB_LEASE_SECONDS)
            return {
                "dialect": active_engine.dialect.name,
                "fk_reconciled": len(reconciled or []),
                "default_organization_id": org.id,
                "registered_sources": sorted(s.source for s in sources),
                "recovered_jobs": recovered,
            }
        finally:
            db.close()


def main() -> int:
    logging.basicConfig(
        level=getattr(logging, settings.LOG_LEVEL, logging.INFO),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )
    summary = run_prestart_initialization()
    logger.info(
        "Pre-start schema initialization completed cleanly: dialect=%s sources=%s recovered=%s",
        summary["dialect"],
        summary["registered_sources"],
        summary["recovered_jobs"],
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
