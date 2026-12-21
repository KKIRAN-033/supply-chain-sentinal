"""Central application configuration for Supply-Chain Sentinel."""
import os
import re
from pathlib import Path
from typing import Optional
from pydantic import model_validator
from pydantic_settings import BaseSettings

_BACKEND_ENV_FILE = Path(__file__).resolve().parent.parent.parent / ".env"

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
    TRUSTED_PROXY_NETWORKS: list[str] = []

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

    # Rate Limiting (shared PostgreSQL / SQLite atomic sliding-window store)
    ENABLE_RATE_LIMITING: bool = True
    RATE_LIMIT_PER_MINUTE: int = 1200
    SCAN_RATE_LIMIT_PER_MINUTE: int = 300
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    RATE_LIMIT_CLEANUP_INTERVAL_SECONDS: int = 60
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
    SKIP_STARTUP_INIT_DB: bool = False
    SCAN_JOB_LEASE_SECONDS: int = 300
    SCAN_JOB_HEARTBEAT_SECONDS: int = 60
    SCAN_JOB_MAX_ATTEMPTS: int = 3

    # Threat Intelligence Providers & Synchronization
    OSV_API_URL: str = "https://api.osv.dev/v1"
    OSV_TIMEOUT_SECONDS: float = 3.5
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    GITHUB_GRAPHQL_URL: str = "https://api.github.com/graphql"
    GITHUB_REST_API_URL: str = "https://api.github.com/advisories"
    CVE_CNA_API_URL: str = "https://cveawg.mitre.org/api/cve"
    CISA_KEV_URL: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    ENABLE_OSV: bool = True
    ENABLE_NVD: bool = True
    ENABLE_GHSA: bool = True
    ENABLE_CISA_KEV: bool = True
    ENABLE_CVE_CNA: bool = True
    NVD_API_KEY: Optional[str] = None
    GITHUB_TOKEN: Optional[str] = None
    OSV_SYNC_INTERVAL_SECONDS: int = 600
    GHSA_SYNC_INTERVAL_SECONDS: int = 900
    NVD_SYNC_INTERVAL_SECONDS: int = 1800
    KEV_SYNC_INTERVAL_SECONDS: int = 3600
    CVE_CNA_SYNC_INTERVAL_SECONDS: int = 1800
    CVE_CNA_TIMEOUT_SECONDS: float = 3.5
    INTELLIGENCE_MAX_STALE_SECONDS: int = 3600
    SCAN_INTELLIGENCE_TIMEOUT_SECONDS: float = 5.0
    TARGETED_REFRESH_TTL_SECONDS: int = 900
    TARGETED_REFRESH_ERROR_COOLDOWN_SECONDS: int = 60
    TARGETED_REFRESH_MAX_ITEMS: int = 15
    INTELLIGENCE_SYNC_LEASE_SECONDS: int = 300
    ENABLE_INTELLIGENCE_SCHEDULER: bool = True
    ENABLE_SCHEDULED_RESCANS: bool = True
    SCHEDULED_RESCAN_INTERVAL_SECONDS: int = 86400
    INTELLIGENCE_MAX_RESPONSE_BYTES: int = 25 * 1024 * 1024

    # AI Security Analyst (NVIDIA NIM)
    NVIDIA_NIM_API_KEY: Optional[str] = None
    NVIDIA_NIM_BASE_URL: str = "https://integrate.api.nvidia.com/v1"
    NVIDIA_NIM_MODEL: str = "nvidia/nemotron-3.5-lightning-30b-a3b"
    NVIDIA_NIM_TIMEOUT_SECONDS: float = 90.0
    AI_MAX_TOKENS: int = 2048
    AI_MAX_REQUESTS_PER_MINUTE: int = 60
    ENABLE_LLM: bool = False

    # Alert Notifications & Links
    ALERT_WEBHOOK_URL: Optional[str] = None
    SMTP_HOST: Optional[str] = None
    SMTP_PORT: int = 587
    SMTP_USER: Optional[str] = None
    SMTP_PASSWORD: Optional[str] = None
    SMTP_USE_TLS: bool = True
    ALERT_EMAIL_FROM: str = "sentinel@localhost"
    ALERT_EMAIL_TO: Optional[str] = None
    ALERT_NOTIFICATION_MAX_ATTEMPTS: int = 3
    ALERT_SENDING_STALE_SECONDS: int = 300
    FRONTEND_URL: Optional[str] = None

    model_config = {
        "env_prefix": "SCS_",
        "env_file": str(_BACKEND_ENV_FILE),
        "env_file_encoding": "utf-8",
        "extra": "ignore",
        "case_sensitive": True,
    }

    @model_validator(mode="after")
    def _sync_derived_flags(self) -> "Settings":
        for secret_field in ("NVIDIA_NIM_API_KEY", "NVD_API_KEY", "GITHUB_TOKEN"):
            val = getattr(self, secret_field, None)
            if val is not None:
                cleaned = val.strip()
                setattr(self, secret_field, cleaned or None)
        # Preserve backward compatibility with ambient unprefixed GitHub tokens only when SCS_GITHUB_TOKEN is unset
        if self.GITHUB_TOKEN is None and "GITHUB_TOKEN" not in self.model_fields_set:
            legacy_gh_token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
            if legacy_gh_token:
                self.GITHUB_TOKEN = legacy_gh_token
        if self.DATABASE_URL and self.DATABASE_URL.strip().startswith("postgres://"):
            self.DATABASE_URL = "postgresql://" + self.DATABASE_URL.strip()[len("postgres://"):]
        self.NVIDIA_NIM_BASE_URL = (
            (self.NVIDIA_NIM_BASE_URL or "https://integrate.api.nvidia.com/v1").strip().rstrip("/")
        )
        self.NVIDIA_NIM_MODEL = (
            (self.NVIDIA_NIM_MODEL or "nvidia/nemotron-3.5-lightning-30b-a3b").strip()
        )
        if self.NVIDIA_NIM_TIMEOUT_SECONDS <= 0:
            self.NVIDIA_NIM_TIMEOUT_SECONDS = 90.0
        if self.SCAN_INTELLIGENCE_TIMEOUT_SECONDS <= 0:
            self.SCAN_INTELLIGENCE_TIMEOUT_SECONDS = 5.0
        if self.RATE_LIMIT_WINDOW_SECONDS < 1:
            self.RATE_LIMIT_WINDOW_SECONDS = 60
        if self.RATE_LIMIT_CLEANUP_INTERVAL_SECONDS < 1:
            self.RATE_LIMIT_CLEANUP_INTERVAL_SECONDS = 60
        if self.AI_MAX_TOKENS < 1 or self.AI_MAX_TOKENS > 32768:
            self.AI_MAX_TOKENS = 2048
        if self.NVIDIA_NIM_API_KEY and "ENABLE_LLM" not in self.model_fields_set:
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

        if not self.ENABLE_RATE_LIMITING:
            raise RuntimeError(
                "FATAL: SCS_ENABLE_RATE_LIMITING must remain enabled in production."
            )

        if self.RATE_LIMIT_PER_MINUTE < 1 or self.SCAN_RATE_LIMIT_PER_MINUTE < 1:
            raise RuntimeError(
                "FATAL: SCS_RATE_LIMIT_PER_MINUTE and SCS_SCAN_RATE_LIMIT_PER_MINUTE must be >= 1 in production."
            )
        if self.RATE_LIMIT_MAX_TRACKED_CLIENTS < 1:
            raise RuntimeError(
                "FATAL: SCS_RATE_LIMIT_MAX_TRACKED_CLIENTS must be >= 1 in production."
            )

settings = Settings()
