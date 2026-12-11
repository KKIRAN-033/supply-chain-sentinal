"""Idempotent database seed loader for Supply-Chain Sentinel.

Restores the canonical baseline dataset (organizations, 6 projects, scans,
components, dependencies, findings, policies, risk history, and 305 audit logs)
via SQLAlchemy ORM so it works identically across SQLite and PostgreSQL.
"""
import argparse
import gzip
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.base import SessionLocal, init_db
from app.db.models import (
    AuditLog,
    Component,
    Dependency,
    Finding,
    Organization,
    Policy,
    Project,
    RiskHistory,
    Scan,
)

logger = logging.getLogger(__name__)

DEFAULT_SEED_PATH = settings.DATA_DIR / "seed_data.json.gz"

TABLE_MODEL_ORDER = [
    ("organizations", Organization, {"created_at"}),
    ("projects", Project, {"created_at"}),
    ("policies", Policy, {"created_at"}),
    ("scans", Scan, {"created_at", "completed_at"}),
    ("components", Component, set()),
    ("dependencies", Dependency, set()),
    ("findings", Finding, {"created_at"}),
    ("risk_history", RiskHistory, {"created_at"}),
    ("audit_logs", AuditLog, {"created_at"}),
]


def _parse_dt(val: Any) -> Optional[datetime]:
    if val is None or isinstance(val, datetime):
        return val
    if isinstance(val, str):
        text = val.strip()
        if not text:
            return None
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _load_seed_payload(seed_path: Path) -> dict[str, list[dict[str, Any]]]:
    if seed_path.suffix == ".gz":
        with gzip.open(seed_path, "rb") as f:
            return json.loads(f.read().decode("utf-8"))
    with open(seed_path, "r", encoding="utf-8") as f:
        return json.load(f)


def seed_database(
    db: Session,
    seed_path: Optional[Path] = None,
    if_empty_only: bool = True,
) -> dict[str, int]:
    """Load canonical baseline records into the database idempotently.

    Args:
        db: Active SQLAlchemy session.
        seed_path: Path to seed JSON or .json.gz archive.
        if_empty_only: When True, skips seeding if any Project already exists.

    Returns:
        Dictionary of inserted row counts per table.
    """
    target_path = seed_path or DEFAULT_SEED_PATH
    if not target_path.exists():
        raise FileNotFoundError(f"Seed archive not found: {target_path}")

    if if_empty_only and db.query(Project.id).first() is not None:
        logger.info("Database already contains projects; skipping seed.")
        return {name: 0 for name, _, _ in TABLE_MODEL_ORDER}

    payload = _load_seed_payload(target_path)
    inserted: dict[str, int] = {}

    for table_name, model_cls, dt_cols in TABLE_MODEL_ORDER:
        rows = payload.get(table_name, [])
        existing_ids = {
            row_id for (row_id,) in db.query(model_cls.id).all()
        }
        to_insert = []
        for raw_row in rows:
            row_id = raw_row.get("id")
            if row_id in existing_ids:
                continue
            clean = {
                k: v for k, v in raw_row.items() if hasattr(model_cls, k)
            }
            for col in dt_cols:
                if col in clean:
                    clean[col] = _parse_dt(clean[col])
            to_insert.append(model_cls(**clean))

        if to_insert:
            db.bulk_save_objects(to_insert)
        inserted[table_name] = len(to_insert)

    db.commit()
    logger.info(f"Database seed completed: {inserted}")
    return inserted


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
    parser = argparse.ArgumentParser(description="Seed Supply-Chain Sentinel database")
    parser.add_argument("--seed-file", type=Path, default=DEFAULT_SEED_PATH)
    parser.add_argument(
        "--upsert-missing",
        action="store_true",
        help="Insert any missing seed rows even if projects already exist",
    )
    args = parser.parse_args()

    init_db()
    db = SessionLocal()
    try:
        counts = seed_database(
            db,
            seed_path=args.seed_file,
            if_empty_only=not args.upsert_missing,
        )
        print(json.dumps({"seeded": counts}, indent=2))
    finally:
        db.close()


if __name__ == "__main__":
    main()
