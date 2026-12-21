"""SQLAlchemy ORM models for Supply-Chain Sentinel."""
from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import relationship

from app.core.security import utc_now
from app.db.base import Base


class Organization(Base):
    __tablename__ = "organizations"

    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    created_at = Column(DateTime, default=utc_now)

    projects = relationship("Project", back_populates="organization", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="organization")
    users = relationship("User", back_populates="organization", cascade="all, delete-orphan")
    api_keys = relationship("ApiKey", back_populates="organization", cascade="all, delete-orphan")


class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True)
    organization_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    name = Column(String, nullable=False)
    role = Column(String, nullable=False, default="analyst")  # admin, analyst, viewer
    password_hash = Column(Text, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now)
    last_login_at = Column(DateTime, nullable=True)

    organization = relationship("Organization", back_populates="users")
    sessions = relationship("UserSession", back_populates="user", cascade="all, delete-orphan")


class BootstrapRecord(Base):
    """Singleton database guard ensuring initial admin bootstrap is strictly one-time and race-safe."""
    __tablename__ = "bootstrap_records"

    key = Column(String, primary_key=True)  # e.g. "initial_admin"
    admin_user_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    provisioned_via = Column(String, nullable=False)  # env, token, dev_public
    created_at = Column(DateTime, default=utc_now)


class UserSession(Base):
    __tablename__ = "user_sessions"

    id = Column(String, primary_key=True)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String, unique=True, index=True, nullable=False)
    ip_address = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    revoked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    user = relationship("User", back_populates="sessions")


class ApiKey(Base):
    __tablename__ = "api_keys"

    id = Column(String, primary_key=True)
    organization_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    created_by = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    name = Column(String, nullable=False)
    key_prefix = Column(String, nullable=False)
    key_hash = Column(String, unique=True, index=True, nullable=False)
    role = Column(String, nullable=False, default="analyst")
    is_active = Column(Boolean, default=True, nullable=False)
    expires_at = Column(DateTime, nullable=True)
    last_used_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    organization = relationship("Organization", back_populates="api_keys")


class LoginAttempt(Base):
    __tablename__ = "login_attempts"

    id = Column(String, primary_key=True)
    ip_address = Column(String, index=True, nullable=False)
    username = Column(String, index=True, nullable=True)
    succeeded = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=utc_now, index=True)


class Project(Base):
    __tablename__ = "projects"

    id = Column(String, primary_key=True)
    organization_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    name = Column(String, nullable=False)
    repo_url = Column(String, nullable=True)
    environment = Column(String, default="production")
    criticality = Column(String, default="medium")
    created_at = Column(DateTime, default=utc_now)
    archived_at = Column(DateTime, nullable=True, index=True)

    organization = relationship("Organization", back_populates="projects")
    scans = relationship("Scan", back_populates="project", cascade="all, delete-orphan")
    risk_history = relationship("RiskHistory", back_populates="project", cascade="all, delete-orphan")
    policies = relationship("Policy", back_populates="project", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True)
    project_id = Column(String, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    created_by = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status = Column(String, default="PENDING", index=True)
    input_format = Column(String, nullable=True)
    input_ecosystem = Column(String, nullable=True)
    source = Column(String, default="upload")
    sbom_hash = Column(String, nullable=True)
    overall_score = Column(Float, nullable=True)
    risk_level = Column(String, nullable=True)
    confidence = Column(Float, nullable=True)
    data_quality = Column(String, default="UNKNOWN")
    policy_decision = Column(String, nullable=True)
    total_components = Column(Integer, default=0)
    vulnerable_count = Column(Integer, default=0)
    suspicious_count = Column(Integer, default=0)
    outdated_count = Column(Integer, default=0)
    error_code = Column(String, nullable=True)
    error_message = Column(Text, nullable=True)
    spec_version = Column(String, nullable=True)
    serial_number = Column(String, nullable=True)
    provenance = Column(JSON, nullable=True)
    intelligence_provenance = Column(JSON, nullable=True)
    metrics_breakdown = Column(JSON, nullable=True)
    raw_content_deleted = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utc_now, index=True)
    completed_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index("ix_scans_project_created", "project_id", "created_at"),
    )

    project = relationship("Project", back_populates="scans")
    components = relationship("Component", back_populates="scan", cascade="all, delete-orphan")
    dependencies = relationship("Dependency", back_populates="scan", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    job = relationship("ScanJob", back_populates="scan", uselist=False, cascade="all, delete-orphan")


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(String, primary_key=True)
    scan_id = Column(String, ForeignKey("scans.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    project_id = Column(String, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String, nullable=False, default="QUEUED", index=True)  # QUEUED, RUNNING, COMPLETED, FAILED
    raw_content = Column(Text, nullable=False, default="")
    attempts = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=3)
    lease_generation = Column(Integer, nullable=False, default=0, server_default=text("0"))
    locked_by = Column(String, nullable=True)
    locked_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now)

    scan = relationship("Scan", back_populates="job")


class Component(Base):
    __tablename__ = "components"
    __table_args__ = (
        UniqueConstraint("scan_id", "purl", name="uq_components_scan_purl"),
    )

    id = Column(String, primary_key=True)
    scan_id = Column(String, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    purl = Column(String, nullable=False)
    name = Column(String, nullable=False)
    version = Column(String, nullable=True)
    ecosystem = Column(String, nullable=True)
    scope = Column(String, default="runtime")
    is_direct = Column(Boolean, default=True)
    is_pinned = Column(Boolean, nullable=True)
    licenses = Column(JSON, default=list)
    install_scripts = Column(JSON, default=list)

    scan = relationship("Scan", back_populates="components")


class Dependency(Base):
    __tablename__ = "dependencies"
    __table_args__ = (
        UniqueConstraint("scan_id", "parent_purl", "child_purl", name="uq_dependencies_scan_edge"),
    )

    id = Column(String, primary_key=True)
    scan_id = Column(String, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    parent_purl = Column(String, nullable=False)
    child_purl = Column(String, nullable=False)

    scan = relationship("Scan", back_populates="dependencies")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_cve_id", "cve_id"),
        Index("ix_findings_component_purl", "component_purl"),
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_category", "category"),
    )

    id = Column(String, primary_key=True)
    scan_id = Column(String, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    component_purl = Column(String, nullable=False)
    component_name = Column(String, nullable=True)
    category = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    score = Column(Float, default=0.0)
    confidence = Column(Float, default=1.0)
    title = Column(String, nullable=True)
    description = Column(Text, nullable=True)
    cve_id = Column(String, nullable=True)
    evidence = Column(JSON, nullable=True)
    remediation = Column(JSON, nullable=True)
    is_suppressed = Column(Boolean, default=False)
    suppression_reason = Column(String, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    scan = relationship("Scan", back_populates="findings")


class RiskHistory(Base):
    __tablename__ = "risk_history"
    __table_args__ = (
        UniqueConstraint("scan_id", name="uq_risk_history_scan"),
    )

    id = Column(String, primary_key=True)
    project_id = Column(String, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id = Column(String, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    score = Column(Float, nullable=False)
    risk_level = Column(String, nullable=False)
    confidence = Column(Float, nullable=True)
    total_findings = Column(Integer, default=0)
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=utc_now)

    project = relationship("Project", back_populates="risk_history")


class Policy(Base):
    __tablename__ = "policies"

    id = Column(String, primary_key=True)
    project_id = Column(String, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String, nullable=False)
    environment = Column(String, default="production")
    rules = Column(JSON, default=dict)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utc_now)

    project = relationship("Project", back_populates="policies")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String, primary_key=True)
    organization_id = Column(String, ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True)
    user_id = Column(String, nullable=True)
    action = Column(String, nullable=False)
    resource_type = Column(String, nullable=True)
    resource_id = Column(String, nullable=True)
    details = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=utc_now, index=True)

    organization = relationship("Organization", back_populates="audit_logs")


class VulnerabilityAdvisory(Base):
    """Normalized, deduplicated upstream vulnerability advisory & KEV intelligence record."""

    __tablename__ = "vulnerability_advisories"
    __table_args__ = (
        UniqueConstraint(
            "source",
            "source_advisory_id",
            "ecosystem",
            "package_name",
            name="uq_vuln_adv_src_id_pkg",
        ),
        Index("ix_vuln_adv_eco_pkg", "ecosystem", "package_name"),
        Index("ix_vuln_adv_cve_status", "cve_id", "advisory_status"),
    )

    id = Column(String, primary_key=True)
    source = Column(String, nullable=False, index=True)  # osv, ghsa, nvd, cisa_kev, local
    source_advisory_id = Column(String, nullable=False, index=True)
    cve_id = Column(String, nullable=True, index=True)
    ghsa_id = Column(String, nullable=True, index=True)
    osv_id = Column(String, nullable=True, index=True)
    aliases = Column(JSON, default=list)
    ecosystem = Column(String, nullable=False, index=True)  # npm, PyPI, Maven, Go, GLOBAL
    package_name = Column(String, nullable=False, index=True)  # canonical lowercase package name or cve
    title = Column(String, nullable=True)
    summary = Column(Text, nullable=True)
    severity = Column(String, default="UNKNOWN")
    cvss_score = Column(Float, nullable=True)
    affected_versions = Column(JSON, default=list)  # list of version constraint strings
    affected_ranges = Column(JSON, default=list)  # structured upstream range specs
    fixed_versions = Column(JSON, default=list)  # verified fixed version strings only
    references = Column(JSON, default=list)
    is_kev = Column(Boolean, default=False, index=True)
    kev_metadata = Column(JSON, nullable=True)
    is_withdrawn = Column(Boolean, default=False, index=True)
    is_rejected = Column(Boolean, default=False, index=True)
    advisory_status = Column(String, default="ACTIVE", index=True)  # ACTIVE, WITHDRAWN, REJECTED
    published_at = Column(DateTime, nullable=True)
    source_updated_at = Column(DateTime, nullable=True, index=True)
    last_fetched_at = Column(DateTime, nullable=False, default=utc_now)
    last_validated_at = Column(DateTime, nullable=True)
    raw_metadata = Column(JSON, nullable=True)


class IntelligenceSourceState(Base):
    """Per-source synchronization state, freshness timestamps, and DB-leased lock."""

    __tablename__ = "intelligence_source_states"

    source = Column(String, primary_key=True)  # osv, ghsa, nvd, cisa_kev
    enabled = Column(Boolean, nullable=False, default=True)
    status = Column(String, nullable=False, default="STALE", index=True)  # FRESH, STALE, SYNCING, DEGRADED, UNAVAILABLE
    sync_interval_seconds = Column(Integer, nullable=False, default=900)
    last_attempt_at = Column(DateTime, nullable=True)
    last_success_at = Column(DateTime, nullable=True)
    last_source_update_at = Column(DateTime, nullable=True)
    source_cursor = Column(String, nullable=True)
    next_scheduled_sync_at = Column(DateTime, nullable=True, index=True)
    last_duration_ms = Column(Float, nullable=True)
    records_fetched = Column(Integer, default=0)
    records_updated = Column(Integer, default=0)
    consecutive_failures = Column(Integer, default=0)
    last_error = Column(Text, nullable=True)
    catalog_version = Column(String, nullable=True)
    lease_owner = Column(String, nullable=True)
    lease_generation = Column(Integer, nullable=False, default=0, server_default=text("0"))
    lease_expires_at = Column(DateTime, nullable=True, index=True)
    worker_heartbeat_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, default=utc_now)


class IntelligenceSyncHistory(Base):
    """Persistent audit trail of intelligence synchronization executions."""

    __tablename__ = "intelligence_sync_history"

    id = Column(String, primary_key=True)
    source = Column(String, nullable=False, index=True)
    trigger = Column(String, nullable=False, default="scheduled")  # scheduled, manual, scan_time, startup
    triggered_by = Column(String, nullable=True)
    status = Column(String, nullable=False, index=True)  # RUNNING, SUCCESS, DEGRADED, FAILED
    started_at = Column(DateTime, nullable=False, default=utc_now, index=True)
    completed_at = Column(DateTime, nullable=True)
    duration_ms = Column(Float, nullable=True)
    records_fetched = Column(Integer, default=0)
    records_upserted = Column(Integer, default=0)
    source_updated_at = Column(DateTime, nullable=True)
    error_message = Column(Text, nullable=True)
    details = Column(JSON, nullable=True)


class IntelligenceTargetedCheck(Base):
    """Per-(source, advisory_identifier) targeted revalidation cache avoiding unbounded scan API requests."""

    __tablename__ = "intelligence_targeted_checks"
    __table_args__ = (
        UniqueConstraint("source", "identifier", name="uq_targeted_check_source_id"),
    )

    id = Column(String, primary_key=True)
    source = Column(String, nullable=False, index=True)  # ghsa, nvd, cve_cna
    identifier = Column(String, nullable=False, index=True)  # canonical uppercase GHSA-... or CVE-...
    check_status = Column(String, nullable=False, index=True)  # FOUND, NOT_FOUND, ERROR
    last_checked_at = Column(DateTime, nullable=False, default=utc_now, index=True)
    source_updated_at = Column(DateTime, nullable=True)
    detail = Column(String, nullable=True)


class RateLimitBucket(Base):
    """Shared atomic two-window sliding counter state for multi-worker rate limiting."""

    __tablename__ = "rate_limit_buckets"

    bucket_key = Column(String, primary_key=True)  # "<scope>:<client_ip>"
    scope = Column(String, nullable=False, index=True)  # "api" | "scan"
    client_ip = Column(String, nullable=False, index=True)
    window_start = Column(BigInteger, nullable=False)
    curr_count = Column(Integer, nullable=False, default=0)
    prev_window_start = Column(BigInteger, nullable=False, default=0)
    prev_count = Column(Integer, nullable=False, default=0)
    expires_at = Column(DateTime, nullable=False, index=True)
    updated_at = Column(DateTime, nullable=False, default=utc_now)


class Alert(Base):
    """Persistent, deduplicated security alert generated by continuous monitoring (ISS-19 / ISS-32)."""

    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_org_status", "organization_id", "status"),
        Index("ix_alerts_project_status", "project_id", "status"),
    )

    id = Column(String, primary_key=True)
    organization_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id = Column(String, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id = Column(String, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True)
    advisory_id = Column(String, nullable=True, index=True)
    cve_id = Column(String, nullable=True, index=True)
    component_purl = Column(String, nullable=True)
    component_name = Column(String, nullable=True)
    severity = Column(String, nullable=False, default="UNKNOWN", index=True)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    dedup_key = Column(String, unique=True, nullable=False, index=True)
    status = Column(String, nullable=False, default="OPEN", index=True)  # OPEN | ACKNOWLEDGED | RESOLVED
    notification_status = Column(String, nullable=False, default="PENDING")  # PENDING | SENT | SKIPPED_UNCONFIGURED | FAILED
    notification_attempts = Column(Integer, nullable=False, default=0)
    notification_error = Column(String, nullable=True)
    last_notified_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utc_now, index=True)
    updated_at = Column(DateTime, nullable=False, default=utc_now)


class NotificationSetting(Base):
    """Organization-scoped alert notification preferences configured via UI."""

    __tablename__ = "notification_settings"

    id = Column(String, primary_key=True)
    organization_id = Column(
        String,
        ForeignKey("organizations.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    enabled = Column(Boolean, nullable=False, default=True)
    email_recipients = Column(Text, nullable=True)  # Comma-separated verified recipient emails
    webhook_url = Column(String, nullable=True)
    min_severity = Column(String, nullable=False, default="HIGH")  # LOW | MEDIUM | HIGH | CRITICAL
    notify_fix_available = Column(Boolean, nullable=False, default=True)
    updated_at = Column(DateTime, nullable=False, default=utc_now)


class WebhookDelivery(Base):
    """Persisted webhook delivery IDs for replay/duplicate suppression (ISS-47)."""

    __tablename__ = "webhook_deliveries"

    delivery_id = Column(String, primary_key=True)
    event_name = Column(String, nullable=False, default="push")
    project_id = Column(String, ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True)
    received_at = Column(DateTime, nullable=False, default=utc_now, index=True)
