"""SQLAlchemy engine, session factory, and cross-dialect schema initialization."""
import logging
import os
import re
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.schema import CreateIndex, CreateTable
from sqlalchemy.sql.schema import UniqueConstraint

from app.core.config import settings

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    pass


_SAFE_SQL_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _validate_sql_ident(name: str) -> str:
    """Validate internal DDL/schema identifiers before formatting into SQL."""
    if not name or not _SAFE_SQL_IDENT.match(name):
        raise ValueError(f"Unsafe SQL identifier rejected: {name!r}")
    return name


def _is_sqlite_url(url: str) -> bool:
    return (url or "").lower().startswith("sqlite")


def build_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine configured for SQLite or PostgreSQL."""
    clean_url = (database_url or "").strip()
    if clean_url.startswith("postgres://"):
        clean_url = "postgresql://" + clean_url[len("postgres://"):]
    is_sqlite = _is_sqlite_url(clean_url)
    if is_sqlite and ":memory:" not in clean_url:
        db_path = clean_url.replace("sqlite:///", "", 1)
        db_dir = os.path.dirname(db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)

    kwargs: dict = {"echo": settings.DEBUG, "pool_pre_ping": True}
    if is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 15}
    else:
        # Sized conservatively for multi-worker cloud tiers (e.g., 2 workers x (5+5) = 20 max conns)
        kwargs["pool_size"] = int(os.environ.get("SCS_DB_POOL_SIZE", "5"))
        kwargs["max_overflow"] = int(os.environ.get("SCS_DB_MAX_OVERFLOW", "5"))

    return create_engine(clean_url, **kwargs)


engine = build_engine(settings.DATABASE_URL)


@event.listens_for(Engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    """Enforce foreign key constraints and WAL mode on SQLite connections."""
    try:
        module_name = type(dbapi_connection).__module__
    except Exception:
        module_name = ""
    if "sqlite" in module_name:
        if hasattr(dbapi_connection, "cursor"):
            try:
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.execute("PRAGMA busy_timeout=15000")
                cursor.close()
            except Exception:
                pass


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Session:
    """Dependency for FastAPI route injection."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _ensure_column(target_engine: Engine, table: str, column: str, ddl_type: str) -> None:
    """Add a nullable column to an existing table if absent (SQLite & PostgreSQL safe)."""
    inspector = inspect(target_engine)
    if table not in inspector.get_table_names():
        return
    existing_cols = {col["name"] for col in inspector.get_columns(table)}
    if column not in existing_cols:
        safe_table = _validate_sql_ident(table)
        safe_column = _validate_sql_ident(column)
        with target_engine.begin() as conn:
            conn.execute(
                text(  # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text, python.lang.security.audit.formatted-sql-query.formatted-sql-query
                    f'ALTER TABLE "{safe_table}" ADD COLUMN "{safe_column}" {ddl_type}'  # nosec B608 - static internal DDL only
                )
            )
        logger.info(f"Migrated schema: added column {safe_table}.{safe_column}")


def _ensure_index(target_engine: Engine, table: str, column: str, index_name: str) -> None:
    """Safely create an index on an existing table column if missing (SQLite & PostgreSQL safe)."""
    inspector = inspect(target_engine)
    if table not in inspector.get_table_names():
        return
    existing_cols = {col["name"] for col in inspector.get_columns(table)}
    if column not in existing_cols:
        return
    existing_indexes = {idx["name"] for idx in inspector.get_indexes(table)}
    if index_name not in existing_indexes:
        safe_table = _validate_sql_ident(table)
        safe_column = _validate_sql_ident(column)
        safe_index = _validate_sql_ident(index_name)
        with target_engine.begin() as conn:
            conn.execute(
                text(  # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text, python.lang.security.audit.formatted-sql-query.formatted-sql-query
                    f'CREATE INDEX IF NOT EXISTS "{safe_index}" ON "{safe_table}" ("{safe_column}")'  # nosec B608 - static internal DDL only
                )
            )
        logger.info(f"Migrated schema: ensured index {safe_index} on {safe_table}.{safe_column}")


def init_db(target_engine: Engine = None):
    """Create all tables and perform portable incremental & FK-consistent migrations."""
    active_engine = target_engine or engine
    from app.db import models  # noqa: F401 - register ORM models on Base.metadata

    Base.metadata.create_all(bind=active_engine)

    # Portable additive column migrations for existing databases
    is_pg = active_engine.dialect.name == "postgresql"
    json_type = "JSONB" if is_pg else "JSON"
    bool_type = "BOOLEAN" if is_pg else "BOOLEAN"
    dt_type = "TIMESTAMP WITHOUT TIME ZONE" if is_pg else "DATETIME"

    _ensure_column(active_engine, "projects", "owner_id", "VARCHAR REFERENCES users(id) ON DELETE SET NULL")
    _ensure_column(active_engine, "projects", "archived_at", dt_type)
    _ensure_column(active_engine, "scans", "created_by", "VARCHAR REFERENCES users(id) ON DELETE SET NULL")
    _ensure_column(active_engine, "scans", "spec_version", "VARCHAR")
    _ensure_column(active_engine, "scans", "serial_number", "VARCHAR")
    _ensure_column(active_engine, "scans", "provenance", json_type)
    _ensure_column(active_engine, "scans", "intelligence_provenance", json_type)
    _ensure_column(active_engine, "scans", "raw_content_deleted", f"{bool_type} DEFAULT FALSE")
    _ensure_column(active_engine, "scan_jobs", "lease_generation", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(active_engine, "intelligence_source_states", "lease_generation", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(active_engine, "intelligence_targeted_checks", "source_updated_at", dt_type)
    _ensure_column(active_engine, "intelligence_targeted_checks", "detail", "VARCHAR")

    reconciliation_log = _reconcile_foreign_key_consistency(active_engine)
    if not is_pg:
        _migrate_sqlite_missing_foreign_keys(active_engine)
    else:
        _ensure_postgres_unique_indexes(active_engine)
        _ensure_postgres_column_default(active_engine, "intelligence_source_states", "lease_generation", "0")
        _ensure_postgres_column_default(active_engine, "scan_jobs", "lease_generation", "0")

    _ensure_index(active_engine, "projects", "archived_at", "ix_projects_archived_at")
    _ensure_index(active_engine, "scans", "created_at", "ix_scans_created_at")
    _ensure_index(active_engine, "findings", "cve_id", "ix_findings_cve_id")
    _ensure_index(active_engine, "findings", "component_purl", "ix_findings_component_purl")
    _ensure_index(active_engine, "findings", "severity", "ix_findings_severity")
    _ensure_index(active_engine, "findings", "category", "ix_findings_category")
    _ensure_index(active_engine, "audit_logs", "created_at", "ix_audit_logs_created_at")
    _ensure_index(active_engine, "alerts", "dedup_key", "ix_alerts_dedup_key")
    _ensure_index(active_engine, "rate_limit_buckets", "expires_at", "ix_rate_limit_buckets_expires_at")
    _ensure_index(active_engine, "intelligence_targeted_checks", "source", "ix_intelligence_targeted_checks_source")
    _ensure_index(active_engine, "intelligence_targeted_checks", "identifier", "ix_intelligence_targeted_checks_identifier")
    _ensure_index(active_engine, "intelligence_targeted_checks", "check_status", "ix_intelligence_targeted_checks_check_status")
    _ensure_index(active_engine, "intelligence_targeted_checks", "last_checked_at", "ix_intelligence_targeted_checks_last_checked_at")

    # Ensure all configured intelligence sources (including cve_cna) are registered idempotently
    # for both fresh and upgraded installations without overwriting existing cursors or sync history.
    from app.db.repositories import ensure_intelligence_source_states

    reg_db = Session(bind=active_engine)
    try:
        ensure_intelligence_source_states(reg_db)
    except Exception as exc:
        logger.warning("Non-fatal error ensuring intelligence source registrations during init_db: %s", exc)
    finally:
        reg_db.close()

    return reconciliation_log


def _reconcile_foreign_key_consistency(target_engine: Engine) -> list[dict]:
    """Inspect all ORM FK relationships, reconcile nullable dangling refs with logging, and fail on invalid orphans."""
    inspector = inspect(target_engine)
    existing_tables = set(inspector.get_table_names())
    reconciled: list[dict] = []

    with target_engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue
            existing_cols = {c["name"] for c in inspector.get_columns(table.name)}
            for fk in table.foreign_keys:
                col_name = fk.parent.name
                ref_table = fk.column.table.name
                ref_col = fk.column.name
                if col_name not in existing_cols or ref_table not in existing_tables:
                    continue

                safe_table = _validate_sql_ident(table.name)
                safe_col = _validate_sql_ident(col_name)
                safe_ref_table = _validate_sql_ident(ref_table)
                safe_ref_col = _validate_sql_ident(ref_col)

                dangling_rows = conn.execute(
                    text(  # nosec B608 - ORM Base.metadata table/column identifiers only # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text, python.lang.security.audit.formatted-sql-query.formatted-sql-query
                        f'SELECT rowid AS _rid, "{safe_col}" AS _bad_val '
                        f'FROM "{safe_table}" '
                        f'WHERE "{safe_col}" IS NOT NULL '
                        f'AND "{safe_col}" NOT IN (SELECT "{safe_ref_col}" FROM "{safe_ref_table}")'
                    )
                    if target_engine.dialect.name == "sqlite"
                    else text(  # nosec B608 - ORM Base.metadata table/column identifiers only # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text, python.lang.security.audit.formatted-sql-query.formatted-sql-query
                        f'SELECT "{safe_col}" AS _bad_val '
                        f'FROM "{safe_table}" '
                        f'WHERE "{safe_col}" IS NOT NULL '
                        f'AND "{safe_col}" NOT IN (SELECT "{safe_ref_col}" FROM "{safe_ref_table}")'
                    )
                ).fetchall()

                if not dangling_rows:
                    continue

                sample_vals = [str(r[-1]) for r in dangling_rows[:5]]
                is_nullable = bool(fk.parent.nullable)
                if is_nullable:
                    logger.warning(
                        "FK reconciliation: setting %d dangling nullable reference(s) in %s.%s "
                        "(missing in %s.%s, sample=%s) to NULL.",
                        len(dangling_rows),
                        table.name,
                        col_name,
                        ref_table,
                        ref_col,
                        sample_vals,
                    )
                    conn.execute(
                        text(  # nosec B608 - ORM Base.metadata table/column identifiers only # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text, python.lang.security.audit.formatted-sql-query.formatted-sql-query
                            f'UPDATE "{safe_table}" SET "{safe_col}" = NULL '
                            f'WHERE "{safe_col}" IS NOT NULL '
                            f'AND "{safe_col}" NOT IN (SELECT "{safe_ref_col}" FROM "{safe_ref_table}")'
                        )
                    )
                    reconciled.append(
                        {
                            "table": table.name,
                            "column": col_name,
                            "action": "set_null",
                            "count": len(dangling_rows),
                            "sample": sample_vals,
                        }
                    )
                else:
                    logger.error(
                        "FK integrity error: %d non-nullable row(s) in %s.%s reference missing %s.%s (sample=%s).",
                        len(dangling_rows),
                        table.name,
                        col_name,
                        ref_table,
                        ref_col,
                        sample_vals,
                    )
                    raise RuntimeError(
                        f"Cannot migrate {table.name}.{col_name}: {len(dangling_rows)} orphaned record(s) "
                        f"reference missing {ref_table}.{ref_col} (sample={sample_vals})"
                    )
    return reconciled


def _expected_table_fks(table) -> set[tuple[str, str, str, str]]:
    return {
        (fk.parent.name, fk.column.table.name, fk.column.name, (fk.ondelete or "NO ACTION").upper())
        for fk in table.foreign_keys
    }


def _expected_unique_col_sets(table) -> list[tuple[str, ...]]:
    sets = []
    for c in table.constraints:
        if isinstance(c, UniqueConstraint):
            sets.append(tuple(col.name for col in c.columns))
    for col in table.columns:
        if col.unique and not col.primary_key:
            sets.append((col.name,))
    return sets


def _sqlite_table_needs_rebuild(cursor, table) -> bool:
    actual_fks = {
        (row[3], row[2], row[4], (row[6] or "NO ACTION").upper())
        for row in cursor.execute(f'PRAGMA foreign_key_list("{table.name}")').fetchall()  # nosec B608 - ORM metadata table name
    }
    if actual_fks != _expected_table_fks(table):
        return True

    expected_uniques = _expected_unique_col_sets(table)
    if expected_uniques:
        actual_unique_sets = set()
        for idx_row in cursor.execute(f'PRAGMA index_list("{table.name}")').fetchall():  # nosec B608 - ORM metadata table name
            # idx_row: (seq, name, unique, origin, partial)
            if idx_row[2]:
                cols = tuple(
                    info_row[2]
                    for info_row in cursor.execute(f'PRAGMA index_info("{idx_row[1]}")').fetchall()  # nosec B608 - sqlite pragma index name
                )
                actual_unique_sets.add(cols)
        for req_cols in expected_uniques:
            if req_cols not in actual_unique_sets:
                return True
    return False


def _migrate_sqlite_missing_foreign_keys(target_engine: Engine) -> list[str]:
    """Safely rebuild legacy SQLite tables lacking expected FK constraints or unique indexes."""
    raw_conn = target_engine.raw_connection()
    rebuilt_tables: list[str] = []
    try:
        # Must end any implicit transaction before changing PRAGMA foreign_keys
        raw_conn.commit()
        cursor = raw_conn.cursor()
        try:
            existing_tables = {
                row[0]
                for row in cursor.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            targets = [
                t for t in Base.metadata.sorted_tables
                if t.name in existing_tables and _sqlite_table_needs_rebuild(cursor, t)
            ]

            if targets:
                logger.info(
                    "SQLite schema migration: rebuilding %d table(s) to enforce foreign keys & constraints: %s",
                    len(targets),
                    [t.name for t in targets],
                )
                cursor.execute("PRAGMA foreign_keys=OFF")
                cursor.execute("PRAGMA legacy_alter_table=ON")
                cursor.execute("BEGIN")
                try:
                    for table in targets:
                        legacy_name = f"__legacy_{table.name}"
                        cursor.execute(f'DROP TABLE IF EXISTS "{legacy_name}"')  # nosec B608 - ORM metadata table name
                        orig_count = cursor.execute(f'SELECT COUNT(*) FROM "{table.name}"').fetchone()[0]  # nosec B608 - ORM metadata table name
                        legacy_cols = [
                            r[1] for r in cursor.execute(f'PRAGMA table_info("{table.name}")').fetchall()  # nosec B608 - ORM metadata table name
                        ]
                        existing_idx_rows = cursor.execute(
                            "SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name=? AND sql IS NOT NULL",
                            (table.name,),
                        ).fetchall()

                        cursor.execute(f'ALTER TABLE "{table.name}" RENAME TO "{legacy_name}"')  # nosec B608 - ORM metadata table name
                        for idx_name, _ in existing_idx_rows:
                            cursor.execute(f'DROP INDEX IF EXISTS "{idx_name}"')  # nosec B608 - sqlite_master index name

                        create_table_sql = str(CreateTable(table).compile(target_engine))
                        cursor.execute(create_table_sql)
                        for idx in table.indexes:
                            create_idx_sql = str(CreateIndex(idx).compile(target_engine))
                            cursor.execute(create_idx_sql)

                        common_cols = [c.name for c in table.columns if c.name in legacy_cols]
                        if common_cols:
                            col_list = ", ".join(f'"{c}"' for c in common_cols)
                            cursor.execute(
                                f'INSERT INTO "{table.name}" ({col_list}) SELECT {col_list} FROM "{legacy_name}"'  # nosec B608 - ORM metadata identifiers
                            )

                        migrated_count = cursor.execute(f'SELECT COUNT(*) FROM "{table.name}"').fetchone()[0]  # nosec B608 - ORM metadata table name
                        if migrated_count != orig_count:
                            raise RuntimeError(
                                f"Table rebuild count mismatch on {table.name}: before={orig_count}, after={migrated_count}"
                            )

                        # Preserve any custom non-ORM indexes
                        orm_idx_names = {idx.name for idx in table.indexes}
                        for idx_name, idx_sql in existing_idx_rows:
                            if idx_name not in orm_idx_names and idx_sql:
                                cursor.execute(idx_sql)

                        cursor.execute(f'DROP TABLE "{legacy_name}"')  # nosec B608 - ORM metadata table name
                        rebuilt_tables.append(table.name)

                    raw_conn.commit()
                except Exception:
                    raw_conn.rollback()
                    raise
                finally:
                    cursor.execute("PRAGMA legacy_alter_table=OFF")
                    cursor.execute("PRAGMA foreign_keys=ON")

            violations = cursor.execute("PRAGMA foreign_key_check").fetchall()
            if violations:
                raise RuntimeError(f"Foreign key integrity check failed after migration: {violations[:5]}")

            # Verify PRAGMA foreign_key_list matches all expected constraints
            for table in Base.metadata.sorted_tables:
                if table.name in existing_tables and _expected_table_fks(table):
                    actual = {
                        (r[3], r[2], r[4], (r[6] or "NO ACTION").upper())
                        for r in cursor.execute(f'PRAGMA foreign_key_list("{table.name}")').fetchall()  # nosec B608 - ORM metadata table name
                    }
                    expected = _expected_table_fks(table)
                    if actual != expected:
                        raise RuntimeError(
                            f"Post-migration FK verification failed on {table.name}: "
                            f"expected={sorted(expected)}, actual={sorted(actual)}"
                        )
        finally:
            cursor.close()
    finally:
        raw_conn.close()
    return rebuilt_tables


def _ensure_postgres_column_default(target_engine: Engine, table: str, column: str, default_expr: str) -> None:
    """Add missing server-side DEFAULT on existing PostgreSQL columns without weakening NOT NULL or altering rows."""
    inspector = inspect(target_engine)
    if table not in inspector.get_table_names():
        return
    cols = {c["name"]: c for c in inspector.get_columns(table)}
    col_info = cols.get(column)
    if not col_info or col_info.get("default") is not None:
        return
    safe_table = _validate_sql_ident(table)
    safe_column = _validate_sql_ident(column)
    with target_engine.begin() as conn:
        conn.execute(
            text(  # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text, python.lang.security.audit.formatted-sql-query.formatted-sql-query
                f'ALTER TABLE "{safe_table}" ALTER COLUMN "{safe_column}" SET DEFAULT {default_expr}'  # nosec B608 - static internal DDL only
            )
        )
    logger.info(f"Migrated schema: set PostgreSQL DEFAULT {default_expr} on {safe_table}.{safe_column}")


def _ensure_postgres_unique_indexes(target_engine: Engine) -> None:
    """Ensure idempotent unique indexes exist on PostgreSQL upgrades."""
    with target_engine.begin() as conn:
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_components_scan_purl ON components (scan_id, purl)"))
        conn.execute(
            text(
                "CREATE UNIQUE INDEX IF NOT EXISTS uq_dependencies_scan_edge "
                "ON dependencies (scan_id, parent_purl, child_purl)"
            )
        )
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_risk_history_scan ON risk_history (scan_id)"))
        conn.execute(
            text(
                "CREATE UNIQUE INDEX IF NOT EXISTS uq_vuln_adv_src_id_pkg "
                "ON vulnerability_advisories (source, source_advisory_id, ecosystem, package_name)"
            )
        )
        conn.execute(
            text(
                "CREATE UNIQUE INDEX IF NOT EXISTS uq_targeted_check_source_id "
                "ON intelligence_targeted_checks (source, identifier)"
            )
        )
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_alerts_dedup_key ON alerts (dedup_key)"))
        conn.execute(
            text("CREATE UNIQUE INDEX IF NOT EXISTS uq_webhook_deliveries_delivery_id ON webhook_deliveries (delivery_id)")
        )
