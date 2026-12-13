"""Base vulnerability provider interface and normalized advisory record schema."""
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class VulnerabilityRecord(BaseModel):
    """Standard normalized vulnerability record across all providers."""

    cve_id: str = ""
    source_advisory_id: str = ""
    ghsa_id: Optional[str] = None
    osv_id: Optional[str] = None
    aliases: list[str] = Field(default_factory=list)
    ecosystem: str = ""
    package_name: str = ""
    title: str = ""
    description: str = ""
    severity: str = "UNKNOWN"
    cvss_score: Optional[float] = None
    affected_versions: list[str] = Field(default_factory=list)
    affected_ranges: list[dict] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    source: str = ""
    is_kev: bool = False  # CISA Known Exploited Vulnerability
    kev_metadata: Optional[dict] = None
    advisory_status: str = "ACTIVE"  # ACTIVE, WITHDRAWN, REJECTED
    exploitability: str = "UNKNOWN"
    published_at: Optional[datetime] = None
    source_updated_at: Optional[datetime] = None
    last_fetched_at: Optional[datetime] = None
    last_validated_at: Optional[datetime] = None
    revision_history: List[Dict[str, Any]] = Field(default_factory=list)
    freshness_status: Optional[str] = None


class VulnerabilityProvider(ABC):
    """Abstract interface for vulnerability intelligence providers."""

    @abstractmethod
    def get_vulnerabilities(self, ecosystem: str, name: str, version: str) -> list[VulnerabilityRecord]:
        """Query vulnerabilities for a specific package version."""
        pass

    @abstractmethod
    def is_available(self) -> bool:
        """Check locally if the provider is enabled/configured."""
        pass

    @property
    @abstractmethod
    def provider_name(self) -> str:
        pass
