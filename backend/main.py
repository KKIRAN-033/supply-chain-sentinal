"""Supply-Chain Sentinel — Hardened Production FastAPI Application Entry Point."""
import logging
import os
import sys
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.v1.auth import bootstrap_admin_from_env
from app.api.v1.router import api_router
from app.core.config import settings
from app.core.rate_limiter import limiter
from app.db import repositories as repo
from app.db.base import SessionLocal, init_db
from app.engine.worker import scan_worker

# Configure structured logging
logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL),
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("sentinel")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifecycle: validate production config, init DB, recover scan jobs."""
    logger.info(f"Starting {settings.APP_NAME} v{settings.APP_VERSION} [Env: {settings.ENVIRONMENT}]")
    settings.validate_production_security()
    if settings.SKIP_STARTUP_INIT_DB:
        logger.info("Skipping startup init_db (pre-start initialization enabled via SCS_SKIP_STARTUP_INIT_DB)")
    else:
        init_db()

        db = SessionLocal()
        try:
            repo.ensure_default_organization(db)
            bootstrap_admin_from_env(db)
            repo.ensure_intelligence_source_states(db)
            recovered = repo.recover_stale_scan_jobs(db, lease_seconds=settings.SCAN_JOB_LEASE_SECONDS)
            if recovered["requeued"] or recovered["failed"]:
                logger.warning(f"Recovered interrupted scan jobs on startup: {recovered}")
        finally:
            db.close()

    is_test_env = (settings.ENVIRONMENT or "").lower() in ("test", "testing")
    if settings.ENABLE_BACKGROUND_WORKER and not is_test_env:
        scan_worker.start()

    yield

    if settings.ENABLE_BACKGROUND_WORKER and not is_test_env:
        scan_worker.stop()
    logger.info("Graceful shutdown completed")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Software Supply-Chain Security Platform — Production Grade",
    lifespan=lifespan,
    docs_url="/docs" if settings.ENVIRONMENT != "production" else None,
    redoc_url="/redoc" if settings.ENVIRONMENT != "production" else None,
    swagger_ui_parameters={"persistAuthorization": True},
)


def _custom_openapi():
    """Normalize combined Bearer + API key operation security into OpenAPI OR alternatives."""
    if app.openapi_schema:
        return app.openapi_schema
    schema = get_openapi(
        title=app.title,
        version=app.version,
        description=app.description,
        routes=app.routes,
    )
    for path_item in schema.get("paths", {}).values():
        if not isinstance(path_item, dict):
            continue
        for op in path_item.values():
            if not isinstance(op, dict) or "security" not in op:
                continue
            normalized = []
            for req in op["security"]:
                if isinstance(req, dict) and len(req) > 1 and "HTTPBearer" in req and "APIKeyHeader" in req:
                    normalized.append({"HTTPBearer": req["HTTPBearer"]})
                    normalized.append({"APIKeyHeader": req["APIKeyHeader"]})
                else:
                    normalized.append(req)
            op["security"] = normalized
    app.openapi_schema = schema
    return app.openapi_schema


app.openapi = _custom_openapi

# 1. Optional Trusted Host Enforcement (when explicitly restricted beyond '*')
if settings.TRUSTED_HOSTS and "*" not in settings.TRUSTED_HOSTS:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.TRUSTED_HOSTS)

# 2. Rate Limiting Middleware (registered BEFORE CORSMiddleware so CORS headers apply to 429/503 — ISS-48)
@app.middleware("http")
async def rate_limiting_middleware(request: Request, call_next):
    """Enforce request and scan creation rate limits per client IP across workers."""
    if request.method == "OPTIONS":
        return await call_next(request)
    denied = await run_in_threadpool(limiter.check, request)
    if denied:
        return denied
    return await call_next(request)


# 3. Strict CORS Middleware (wraps rate limiter so browser receives CORS headers on 429/503)
cors_kwargs = {
    "allow_origins": settings.CORS_ORIGINS,
    "allow_credentials": True,
    "allow_methods": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    "allow_headers": ["Authorization", "Content-Type", "X-API-Key", "X-Correlation-ID"],
}
if settings.CORS_ORIGIN_REGEX:
    cors_kwargs["allow_origin_regex"] = settings.CORS_ORIGIN_REGEX

app.add_middleware(CORSMiddleware, **cors_kwargs)


# 4. Security Headers Middleware
@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Enforce production defense-in-depth HTTP security headers."""
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    # Swagger UI is development-only. Its CDN assets and inline
    # initialization script are incompatible with the strict API CSP.
    # Production CSP remains enforced on every response.
    is_dev_docs = (
        settings.ENVIRONMENT != "production"
        and request.url.path in {"/docs", "/redoc"}
    )

    if not is_dev_docs:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: https:; "
            "font-src 'self' data:; "
            "connect-src 'self' https:; "
            "frame-ancestors 'self'"
        )

    response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"

    if settings.STRICT_TRANSPORT_SECURITY and settings.ENVIRONMENT == "production":
        response.headers["Strict-Transport-Security"] = f"max-age={settings.HSTS_MAX_AGE}; includeSubDomains"

    return response


# 5. Correlation ID & Observability Middleware
@app.middleware("http")
async def correlation_id_middleware(request: Request, call_next):
    """Attach correlation ID to request and response for end-to-end traceability."""
    corr_id = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex[:12]
    request.state.correlation_id = corr_id
    start_time = time.time()

    response = await call_next(request)

    duration = time.time() - start_time
    response.headers["X-Correlation-ID"] = corr_id
    response.headers["X-Response-Time"] = f"{duration:.3f}s"
    return response


# 6. Pre-parse Request Body Size Guard (P0-09)
@app.middleware("http")
async def body_size_limit_middleware(request: Request, call_next):
    """Reject oversized upload bodies before FastAPI buffers/parses JSON."""
    if request.method in ("POST", "PUT", "PATCH"):
        path = request.url.path or ""
        if path.startswith("/api/v1/webhooks/"):
            max_bytes = 1 * 1024 * 1024  # 1 MiB webhook cap
        else:
            max_bytes = max(1, int(settings.MAX_UPLOAD_SIZE_MB)) * 1024 * 1024 + (1 * 1024 * 1024)
        cl_header = request.headers.get("content-length")
        if cl_header:
            try:
                content_length = int(cl_header)
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": {"code": "INVALID_CONTENT_LENGTH", "message": "Invalid Content-Length header."}},
                )
            if content_length > max_bytes:
                return JSONResponse(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    content={
                        "detail": {
                            "code": "UPLOAD_TOO_LARGE",
                            "message": f"Request body exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB).",
                        }
                    },
                )
    return await call_next(request)


# 6. Global Production Exception Handler
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Catch unhandled exceptions and format a safe error envelope without leaking tracebacks."""
    from starlette.exceptions import HTTPException as StarletteHTTPException

    if isinstance(exc, (StarletteHTTPException,)):
        return JSONResponse(
            status_code=exc.status_code,
            content=exc.detail if isinstance(exc.detail, dict) else {"code": "HTTP_ERROR", "message": str(exc.detail)},
            headers=getattr(exc, "headers", None) or {},
        )

    corr_id = getattr(request.state, "correlation_id", "unknown")
    logger.error(
        f"[ERR-{corr_id}] Unhandled server exception on {request.method} {request.url.path}: {exc}",
        exc_info=True,
    )

    message = "An unexpected server error occurred."
    if settings.DEBUG or settings.ENVIRONMENT != "production":
        message = str(exc)

    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "code": "INTERNAL_SERVER_ERROR",
            "message": message,
            "correlation_id": corr_id,
        },
    )


# Mount API routes
app.include_router(api_router)


# ==================== Health & Readiness Probes ====================

@app.get("/")
def root():
    """Root welcome endpoint providing system metadata and docs links."""
    return {
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "online",
        "docs_url": "/docs" if settings.ENVIRONMENT != "production" else None,
        "health_url": "/health",
    }


@app.get("/health")
def health():
    """General system health and version metadata."""
    return {
        "status": "healthy",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
    }


@app.get("/health/live")
def liveness():
    """Fast liveness probe for Render / cloud health monitoring."""
    return {"status": "alive", "timestamp": time.time()}


@app.get("/health/ready")
def readiness():
    """Deep readiness probe verifying database connectivity, schema readiness, and worker status (ISS-18, ISS-53)."""
    checks = {
        "database": False,
        "storage": False,
        "queue_metrics": False,
    }
    queue_metrics = {
        "queued_jobs": 0,
        "running_jobs": 0,
        "failed_jobs": 0,
    }

    db = None
    try:
        db = SessionLocal()
        db.execute(text("SELECT 1"))
        checks["database"] = True
        try:
            from app.db.models import ScanJob

            queue_metrics["queued_jobs"] = db.query(ScanJob).filter(ScanJob.status == "QUEUED").count()
            queue_metrics["running_jobs"] = db.query(ScanJob).filter(ScanJob.status == "RUNNING").count()
            queue_metrics["failed_jobs"] = db.query(ScanJob).filter(ScanJob.status == "FAILED").count()
            checks["queue_metrics"] = True
        except Exception as qe:
            logger.warning("Readiness queue metric probe failed (%s)", type(qe).__name__)
    except Exception as e:
        logger.error("Readiness DB probe failed (%s)", type(e).__name__)
    finally:
        if db is not None:
            db.close()

    try:
        data_dir = settings.DATA_DIR
        data_dir.mkdir(parents=True, exist_ok=True)
        checks["storage"] = os.access(str(data_dir), os.W_OK)
    except Exception as e:
        logger.error("Readiness storage probe failed (%s)", type(e).__name__)

    worker_status = scan_worker.get_status()
    worker_alive = bool(worker_status.get("worker_alive"))
    intel_alive = bool(worker_status.get("intel_scheduler_alive"))
    # Fail readiness if background worker is mandatory and was started (lifespan ran) but has died
    if settings.ENABLE_BACKGROUND_WORKER and worker_status.get("started_at") is not None:
        checks["worker"] = worker_alive

    all_ready = all(checks.values())
    status_code = status.HTTP_200_OK if all_ready else status.HTTP_503_SERVICE_UNAVAILABLE

    payload = {
        "status": "ready" if all_ready else "not_ready",
        "checks": checks,
        "worker_alive": worker_alive,
        "intel_scheduler_alive": intel_alive,
        "queue": queue_metrics if checks["queue_metrics"] else None,
    }
    if (settings.ENVIRONMENT or "").lower() != "production":
        payload["database_backend"] = (
            "postgresql" if (settings.DATABASE_URL or "").lower().startswith("postgresql") else "sqlite"
        )
        payload["environment"] = settings.ENVIRONMENT
        payload["version"] = settings.APP_VERSION

    return JSONResponse(status_code=status_code, content=payload)


if __name__ == "__main__":
    import uvicorn
    import os

    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=settings.DEBUG)  # nosec B104 - local/container entrypoint
