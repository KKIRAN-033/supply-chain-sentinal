"""Shared DB-backed atomic sliding-window rate limiter for multi-worker deployments."""
import hashlib
import logging
import re
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from fastapi import Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError, ProgrammingError

from app.core.config import settings
from app.core.security import get_client_ip
from app.db import base as db_base

logger = logging.getLogger(__name__)

# Dedicated 32-bit PostgreSQL advisory lock key for atomic new-client cap admission
_PG_CAPACITY_LOCK_ID = 88421079
_STATEMENTS_CACHE: dict[str, tuple[object, object]] = {}
_SCAN_CREATE_PATH_RE = re.compile(r"^/api/v1/projects/[^/]+/scans/?$")


def _bucket_mutation_clauses(float_type: str) -> tuple[str, str]:
    """Return shared SET and WHERE SQL clauses for two-window sliding counter evaluation."""
    set_clause = """
        prev_count = CASE
            WHEN rate_limit_buckets.window_start > :curr_win THEN rate_limit_buckets.prev_count
            WHEN rate_limit_buckets.window_start = :curr_win THEN rate_limit_buckets.prev_count
            WHEN rate_limit_buckets.window_start = :prev_win THEN rate_limit_buckets.curr_count
            ELSE 0
        END,
        prev_window_start = CASE
            WHEN rate_limit_buckets.window_start >= :curr_win THEN rate_limit_buckets.prev_window_start
            ELSE :prev_win
        END,
        window_start = CASE
            WHEN rate_limit_buckets.window_start > :curr_win THEN rate_limit_buckets.window_start
            ELSE :curr_win
        END,
        curr_count = CASE
            WHEN rate_limit_buckets.window_start >= :curr_win THEN rate_limit_buckets.curr_count + 1
            ELSE 1
        END,
        expires_at = CASE
            WHEN rate_limit_buckets.expires_at > :expires_at THEN rate_limit_buckets.expires_at
            ELSE :expires_at
        END,
        updated_at = :updated_at
    """
    where_clause = f"""
        (
            CASE
                WHEN rate_limit_buckets.window_start > :curr_win
                    THEN (
                        CAST(rate_limit_buckets.prev_count AS {float_type})
                        + CAST(rate_limit_buckets.curr_count AS {float_type})
                    )
                WHEN rate_limit_buckets.window_start = :curr_win
                    THEN (
                        CAST(rate_limit_buckets.prev_count AS {float_type}) * CAST(:prev_weight AS {float_type})
                        + CAST(rate_limit_buckets.curr_count AS {float_type})
                    )
                WHEN rate_limit_buckets.window_start = :prev_win
                    THEN (
                        CAST(rate_limit_buckets.curr_count AS {float_type}) * CAST(:prev_weight AS {float_type})
                    )
                ELSE CAST(0.0 AS {float_type})
            END
        ) + CAST(1.0 AS {float_type}) <= CAST(:limit_val AS {float_type})
    """
    return set_clause, where_clause


def _get_statements(dialect_name: str) -> tuple[object, object]:
    """Build dialect-safe SQL statements for unexpired UPDATE and atomic INSERT/UPSERT."""
    key = "postgresql" if dialect_name == "postgresql" else "sqlite"
    cached = _STATEMENTS_CACHE.get(key)
    if cached is not None:
        return cached

    float_type = "DOUBLE PRECISION" if key == "postgresql" else "REAL"
    set_clause, where_clause = _bucket_mutation_clauses(float_type)

    # nosec B608 - float_type is a closed constant literal; all request fields use bound SQL parameters.
    update_unexpired_stmt = text(  # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text, python.lang.security.audit.formatted-sql-query.formatted-sql-query
        f"""
        UPDATE rate_limit_buckets
        SET {set_clause}
        WHERE bucket_key = :bucket_key
          AND expires_at > :now_dt
          AND {where_clause}
        RETURNING curr_count
        """
    )

    # nosec B608 - float_type is a closed constant literal; all request fields use bound SQL parameters.
    upsert_stmt = text(  # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text, python.lang.security.audit.formatted-sql-query.formatted-sql-query
        f"""
        INSERT INTO rate_limit_buckets (
            bucket_key, scope, client_ip, window_start, curr_count,
            prev_window_start, prev_count, expires_at, updated_at
        ) VALUES (
            :bucket_key, :scope, :client_ip, :curr_win, 1,
            :prev_win, 0, :expires_at, :updated_at
        )
        ON CONFLICT (bucket_key) DO UPDATE SET
            {set_clause}
        WHERE {where_clause}
        RETURNING curr_count
        """
    )
    pair = (update_unexpired_stmt, upsert_stmt)
    _STATEMENTS_CACHE[key] = pair
    return pair


@contextmanager
def _serialized_admission_tx(active_engine: Engine):
    """Acquire an inter-process serialized write/advisory transaction across workers.

    - PostgreSQL: transaction-scoped pg_advisory_xact_lock (PgBouncer-safe; releases on commit/rollback).
    - SQLite: explicit BEGIN IMMEDIATE on an AUTOCOMMIT handle so writer lock is acquired before SELECT.
    """
    if active_engine.dialect.name == "postgresql":
        with active_engine.begin() as conn:
            conn.execute(
                text("SELECT pg_advisory_xact_lock(CAST(:lock_id AS BIGINT))"),
                {"lock_id": _PG_CAPACITY_LOCK_ID},
            )
            yield conn
        return

    with active_engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.exec_driver_sql("COMMIT")
        except Exception:
            try:
                conn.exec_driver_sql("ROLLBACK")
            except Exception:
                pass
            raise


def _json_error(status_code: int, code: str, message: str, retry_after: str) -> JSONResponse:
    """Build a standardized JSONResponse for rate-limit / capacity / outage rejections."""
    return JSONResponse(
        status_code=status_code,
        content={"code": code, "message": message},
        headers={"Retry-After": retry_after},
    )


def _normalize_client_ip(request: Request) -> str:
    """Resolve trusted client IP and bound bucket key length against header abuse."""
    raw = (get_client_ip(request) or "").strip()
    if not raw:
        return "unknown"
    if len(raw) > 128:
        return f"ip_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]}"
    return raw


class SlidingWindowRateLimiter:
    """Shared DB-backed atomic sliding-window rate limiter across Uvicorn worker processes."""

    def __init__(
        self,
        engine: Optional[Engine] = None,
        now_fn: Optional[Callable[[], float]] = None,
    ):
        self._engine = engine
        self._now_fn = now_fn
        self._cleanup_lock = threading.Lock()
        self._last_cleanup_at: float = 0.0

    def _get_engine(self) -> Engine:
        return self._engine if self._engine is not None else db_base.engine

    def _current_time(self) -> float:
        return float(self._now_fn()) if self._now_fn is not None else time.time()

    def _try_consume_slot(
        self,
        *,
        scope: str,
        client_ip: str,
        limit: int,
        now_ts: float,
        window_seconds: int,
    ) -> str:
        """Atomically evaluate quota & distinct-client capacity.

        Returns one of: "ALLOWED", "RATE_LIMITED", "CAPACITY_EXCEEDED".
        """
        if limit <= 0:
            return "RATE_LIMITED"

        curr_win = (int(now_ts) // window_seconds) * window_seconds
        prev_win = curr_win - window_seconds
        elapsed = max(0.0, min(float(window_seconds), now_ts - float(curr_win)))
        prev_weight = (float(window_seconds) - elapsed) / float(window_seconds)

        now_dt = datetime.fromtimestamp(now_ts, tz=timezone.utc).replace(tzinfo=None)
        expires_at = now_dt + timedelta(seconds=2 * window_seconds)
        bucket_key = f"{scope}:{client_ip}"
        max_clients = max(1, int(settings.RATE_LIMIT_MAX_TRACKED_CLIENTS))

        active_engine = self._get_engine()
        update_unexpired_stmt, upsert_stmt = _get_statements(active_engine.dialect.name)
        params = {
            "bucket_key": bucket_key,
            "scope": scope,
            "client_ip": client_ip,
            "curr_win": curr_win,
            "prev_win": prev_win,
            "prev_weight": prev_weight,
            "limit_val": float(limit),
            "now_dt": now_dt,
            "expires_at": expires_at,
            "updated_at": now_dt,
        }

        # Lock-free fast path for already-active unexpired buckets
        with active_engine.begin() as conn:
            row = conn.execute(update_unexpired_stmt, params).fetchone()
            if row is not None:
                return "ALLOWED"

        # Serialized admission path for rate-limited buckets, second-scope creation, or new/expired clients
        with _serialized_admission_tx(active_engine) as conn:
            row = conn.execute(update_unexpired_stmt, params).fetchone()
            if row is not None:
                return "ALLOWED"

            # If this exact scope bucket is already active & unexpired, fast-path failed due to quota exhaustion
            existing_scope = conn.execute(
                text(
                    "SELECT 1 FROM rate_limit_buckets "
                    "WHERE bucket_key = :bucket_key AND expires_at > :now_dt LIMIT 1"
                ),
                {"bucket_key": bucket_key, "now_dt": now_dt},
            ).fetchone()
            if existing_scope is not None:
                return "RATE_LIMITED"

            # Purge expired rows BEFORE evaluating distinct active client capacity
            conn.execute(
                text("DELETE FROM rate_limit_buckets WHERE expires_at <= :now_dt"),
                {"now_dt": now_dt},
            )

            # An already-active client opening a second scope (e.g. api -> scan) consumes 0 new slots
            existing_client = conn.execute(
                text(
                    "SELECT 1 FROM rate_limit_buckets "
                    "WHERE client_ip = :client_ip AND expires_at > :now_dt LIMIT 1"
                ),
                {"client_ip": client_ip, "now_dt": now_dt},
            ).fetchone()
            if existing_client is None:
                active_clients = int(
                    conn.execute(
                        text(
                            "SELECT COUNT(DISTINCT client_ip) FROM rate_limit_buckets "
                            "WHERE expires_at > :now_dt"
                        ),
                        {"now_dt": now_dt},
                    ).scalar()
                    or 0
                )
                if active_clients >= max_clients:
                    return "CAPACITY_EXCEEDED"

            admitted = conn.execute(upsert_stmt, params).fetchone()
            return "ALLOWED" if admitted is not None else "RATE_LIMITED"

    def cleanup_expired(self, now: Optional[float] = None) -> int:
        """Delete only expired rate-limit buckets; active client buckets are never evicted."""
        now_ts = float(now) if now is not None else self._current_time()
        now_dt = datetime.fromtimestamp(now_ts, tz=timezone.utc).replace(tzinfo=None)

        active_engine = self._get_engine()
        with active_engine.begin() as conn:
            res_exp = conn.execute(
                text("DELETE FROM rate_limit_buckets WHERE expires_at <= :now_dt"),
                {"now_dt": now_dt},
            )
            return int(res_exp.rowcount or 0)

    def _maybe_cleanup(self, now_ts: float) -> None:
        """Trigger periodic best-effort cleanup of expired buckets without stamping across threads."""
        interval = max(1, int(settings.RATE_LIMIT_CLEANUP_INTERVAL_SECONDS))
        if (now_ts - self._last_cleanup_at) < interval:
            return
        if not self._cleanup_lock.acquire(blocking=False):
            return
        try:
            if (now_ts - self._last_cleanup_at) < interval:
                return
            self._last_cleanup_at = now_ts
            self.cleanup_expired(now=now_ts)
        except Exception as exc:
            logger.warning("Non-fatal rate-limit cleanup failure (%s)", type(exc).__name__)
        finally:
            self._cleanup_lock.release()

    def check(self, request: Request) -> Optional[JSONResponse]:
        """Enforce shared rate limits. Fails closed (503) if capacity or store is unavailable."""
        is_prod = (settings.ENVIRONMENT or "").lower() == "production"
        if not settings.ENABLE_RATE_LIMITING and not is_prod:
            return None

        path = request.url.path
        if request.method == "OPTIONS" or path.startswith("/health") or path == "/":
            return None

        client_ip = _normalize_client_ip(request)
        now_ts = self._current_time()
        window_seconds = max(1, int(settings.RATE_LIMIT_WINDOW_SECONDS))
        retry_after = str(window_seconds)

        try:
            checks = [
                (
                    "api",
                    int(settings.RATE_LIMIT_PER_MINUTE),
                    "RATE_LIMIT_EXCEEDED",
                    f"Rate limit exceeded. Maximum {settings.RATE_LIMIT_PER_MINUTE} requests per minute.",
                )
            ]
            if request.method == "POST" and _SCAN_CREATE_PATH_RE.match(path):
                checks.append(
                    (
                        "scan",
                        int(settings.SCAN_RATE_LIMIT_PER_MINUTE),
                        "SCAN_RATE_LIMIT_EXCEEDED",
                        f"Scan creation limit exceeded. Maximum {settings.SCAN_RATE_LIMIT_PER_MINUTE} scans per minute.",
                    )
                )

            for scope, limit, limit_code, limit_msg in checks:
                outcome = self._try_consume_slot(
                    scope=scope,
                    client_ip=client_ip,
                    limit=limit,
                    now_ts=now_ts,
                    window_seconds=window_seconds,
                )
                if outcome == "CAPACITY_EXCEEDED":
                    return _json_error(
                        status.HTTP_503_SERVICE_UNAVAILABLE,
                        "RATE_LIMIT_CAPACITY_EXCEEDED",
                        "Rate limit tracking capacity is temporarily exhausted. Please retry shortly.",
                        retry_after,
                    )
                if outcome != "ALLOWED":
                    return _json_error(
                        status.HTTP_429_TOO_MANY_REQUESTS,
                        limit_code,
                        limit_msg,
                        retry_after,
                    )
        except Exception as exc:
            logger.error(
                "Shared rate-limit store unavailable (%s); rejecting request fail-closed.",
                type(exc).__name__,
            )
            return _json_error(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "RATE_LIMIT_UNAVAILABLE",
                "Rate limit enforcement store is temporarily unavailable. Please retry shortly.",
                "5",
            )

        self._maybe_cleanup(now_ts)
        return None

    def reset(self) -> None:
        """Reset all persisted rate limiter buckets (useful for testing)."""
        with self._cleanup_lock:
            self._last_cleanup_at = 0.0
        try:
            active_engine = self._get_engine()
            with active_engine.begin() as conn:
                conn.execute(text("DELETE FROM rate_limit_buckets"))
        except (OperationalError, ProgrammingError):
            # Ignore when table does not exist yet on an uninitialized test engine
            pass


limiter = SlidingWindowRateLimiter()
