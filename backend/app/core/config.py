"""Central application configuration for Supply-Chain Sentinel."""
import os
import re
from pathlib import Path
from typing import Optional
from pydantic import model_validator
from pydantic_settings import BaseSettings

_PLACEHOLDER_SECRETS = {
    "",
    "change-me",
    "change-me-in-production",
    "secret",
    "generate-a-strong-random-32-byte-hex-string-for-production",
}

_PROBE_UNTRUSTED_ORIGINS = (
    "https://evil.com",
    "http://evil.com",
    "https://attacker-untrusted.vercel.app",
    "https://evil.example.org",
    "null",
)


def _validate_cors_origin_regex(pattern: str) -> None:
    """Validate that a production CORS origin regex compiles and is not a catch-all wildcard."""
    clean = pattern.strip()
    if not clean or clean in {".*", ".+", "^.*$", "^.+$"}:
        raise RuntimeError("FATAL: SCS_CORS_ORIGIN_REGEX cannot be empty or a catch-all wildcard in production.")
    try:
        compiled = re.compile(clean)
    except re.error as exc:
        raise RuntimeError(f"FATAL: Invalid SCS_CORS_ORIGIN_REGEX syntax: {exc}") from exc

    for probe in _PROBE_UNTRUSTED_ORIGINS:
        if compiled.fullmatch(probe) or compiled.match(probe):
            raise RuntimeError(
                f"FATAL: SCS_CORS_ORIGIN_REGEX is overly permissive in production (matched '{probe}')."
            )


class Settings(BaseSettings):
    """Central application configuration for Supply-Chain Sentinel.

    All settings can be overridden via environment variables prefixed with SCS_.
    Supports development, testing, and production environments.
    """

    # Application & Environment
    APP_NAME: str = "Supply-Chain Sentinel"
    APP_VERSION: str = "1.6.0"
    ENVIRONMENT: str = "development"  # development, testing, test, production
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
    WORKERS: int = 4

    # API Routing & Networking
    API_PREFIX: str = "/api/v1"
    CORS_ORIGINS: list[str] = ["http://localhost:5173", "http://localhost:3000"]
    CORS_ORIGIN_REGEX: Optional[str] = None
    TRUSTED_HOSTS: list[str] = ["*"]
    TRUST_PROXY_HEADERS: bool = False

    # Security & Protection
    SECRET_KEY: Optional[str] = None
    API_KEY_HEADER: str = "X-API-Key"
    WEBHOOK_SECRET: Optional[str] = None
    STRICT_TRANSPORT_SECURITY: bool = True
    HSTS_MAX_AGE: int = 31536000
    SESSION_TTL_SECONDS: int = 86400
    LOGIN_MAX_FAILURES_PER_MINUTE: int = 10

    # Initial Admin Bootstrapping (fail-closed: disabled publicly; use env or one-time token)
    ALLOW_PUBLIC_BOOTSTRAP: bool = False
    BOOTSTRAP_TOKEN: Optional[str] = None
    BOOTSTRAP_ADMIN_USERNAME: Optional[str] = None
    BOOTSTRAP_ADMIN_PASSWORD: Optional[str] = None

    # Rate Limiting
    ENABLE_RATE_LIMITING: bool = True
    RATE_LIMIT_PER_MINUTE: int = 1200
    SCAN_RATE_LIMIT_PER_MINUTE: int = 300
    RATE_LIMIT_MAX_TRACKED_CLIENTS: int = 10000

    # Storage & Paths
    BASE_DIR: Path = Path(__file__).resolve().parent.parent.parent
    DATA_DIR: Path = Path(__file__).resolve().parent.parent.parent / "data"
    ARTIFACT_STORAGE_DIR: str = "./data/artifacts"
    MAX_UPLOAD_SIZE_MB: int = 50
    RETAIN_RAW_SBOM: bool = False
    ENABLE_LOCAL_REPO_DISCOVERY: bool = False

    # Database & Durable Processing
    DATABASE_URL: str = f"sqlite:///{(Path(__file__).resolve().parent.parent.parent / 'data' / 'sentinel.db').as_posix()}"
    ALLOW_SQLITE_IN_PRODUCTION: bool = False
    JSON_FALLBACK_DIR: str = str((Path(__file__).resolve().parent.parent.parent / "data" / "json_fallback").as_posix())
    ENABLE_BACKGROUND_WORKER: bool = True
    SCAN_JOB_LEASE_SECONDS: int = 300
    SCAN_JOB_HEARTBEAT_SECONDS: int = 60
    SCAN_JOB_MAX_ATTEMPTS: int = 3

    # Threat Intelligence Providers
    OSV_API_URL: str = "https://api.osv.dev/v1"
    OSV_TIMEOUT_SECONDS: float = 2.0
    ENABLE_OSV: bool = True
    ENABLE_NVD: bool = False
    ENABLE_GHSA: bool = False

    # AI Security Analyst (DeepSeek / LLM)
    DEEPSEEK_API_URL: str = "https://api.deepseek.com/chat/completions"
    DEEPSEEK_MODEL: str = "deepseek-v4.1-flash"
    DEEPSEEK_API_KEY: Optional[str] = None
    ENABLE_LLM: bool = False

    model_config = {"env_prefix": "SCS_", "case_sensitive": True}

    @model_validator(mode="after")
    def _sync_derived_flags(self) -> "Settings":
        # Support fallback unprefixed DEEPSEEK_API_KEY if SCS_DEEPSEEK_API_KEY wasn't set
        if not self.DEEPSEEK_API_KEY:
            env_key = os.environ.get("DEEPSEEK_API_KEY")
            if env_key:
                self.DEEPSEEK_API_KEY = env_key
        if self.DEEPSEEK_API_KEY and not self.ENABLE_LLM:
            self.ENABLE_LLM = True
        return self

    def validate_production_security(self) -> None:
        """Fail closed if production security or persistence configuration is unsafe."""
        if (self.ENVIRONMENT or "").lower() != "production":
            return

        secret = (self.SECRET_KEY or "").strip()
        if not secret or secret.lower() in _PLACEHOLDER_SECRETS or len(secret) < 32:
            raise RuntimeError(
                "FATAL: SCS_SECRET_KEY must be set to a strong random secret (>= 32 chars) in production."
            )

        if self.ALLOW_PUBLIC_BOOTSTRAP:
            raise RuntimeError(
                "FATAL: SCS_ALLOW_PUBLIC_BOOTSTRAP must be False in production. "
                "Provision initial admin via SCS_BOOTSTRAP_ADMIN_* or a one-time SCS_BOOTSTRAP_TOKEN."
            )

        bootstrap_tok = (self.BOOTSTRAP_TOKEN or "").strip()
        if bootstrap_tok and (bootstrap_tok.lower() in _PLACEHOLDER_SECRETS or len(bootstrap_tok) < 24):
            raise RuntimeError(
                "FATAL: SCS_BOOTSTRAP_TOKEN must be a strong non-placeholder token (>= 24 chars) in production."
            )

        db_url = (self.DATABASE_URL or "").strip().lower()
        if (not db_url or db_url.startswith("sqlite")) and not self.ALLOW_SQLITE_IN_PRODUCTION:
            raise RuntimeError(
                "FATAL: Ephemeral SQLite is forbidden in production. Configure a persistent PostgreSQL "
                "SCS_DATABASE_URL (or set SCS_ALLOW_SQLITE_IN_PRODUCTION=True only with durable disk storage)."
            )

        if "*" in self.CORS_ORIGINS:
            raise RuntimeError(
                "FATAL: Wildcard '*' is forbidden in SCS_CORS_ORIGINS when credentials are enabled in production."
            )

        if self.CORS_ORIGIN_REGEX:
            _validate_cors_origin_regex(self.CORS_ORIGIN_REGEX)

        clean_hosts = [h.strip() for h in (self.TRUSTED_HOSTS or []) if h and h.strip()]
        if not clean_hosts or "*" in clean_hosts:
            raise RuntimeError(
                "FATAL: SCS_TRUSTED_HOSTS must specify explicit allowed hostnames without '*' in production."
            )


settings = Settings()
