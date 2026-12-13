"""Local vulnerability intelligence provider.

Always available. Uses deterministic fixtures loaded from data/cve_fixtures.json
with strict ecosystem-aware SemVer / PEP 440 version matching.
"""
import json
import logging

from app.core.config import settings
from app.engine.intelligence.base import VulnerabilityProvider, VulnerabilityRecord
from app.engine.intelligence.versioning import compare_versions, is_version_affected

logger = logging.getLogger(__name__)


class LocalProvider(VulnerabilityProvider):
    """Local CVE fixture-based intelligence. Always available, no network required."""

    def __init__(self):
        self._db: dict = {}
        self._load_fixtures()

    @property
    def provider_name(self) -> str:
        return "local"

    def _load_fixtures(self):
        fixture_path = settings.DATA_DIR / "cve_fixtures.json"
        try:
            if fixture_path.exists():
                with open(fixture_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                for entry in data.get("vulnerabilities", []):
                    key = f"{entry.get('ecosystem', '').lower()}/{entry.get('package', '').lower()}"
                    self._db.setdefault(key, []).append(entry)
                logger.info(
                    "Local intelligence loaded: %d packages, %d vulnerabilities",
                    len(self._db),
                    sum(len(v) for v in self._db.values()),
                )
            else:
                logger.warning(f"CVE fixtures not found at {fixture_path}")
        except Exception as e:
            logger.error(f"Failed to load CVE fixtures: {e}")

    def get_vulnerabilities(self, ecosystem: str, name: str, version: str) -> list[VulnerabilityRecord]:
        key = f"{(ecosystem or '').lower()}/{(name or '').lower()}"
        entries = self._db.get(key, [])
        results = []
        for entry in entries:
            affected = entry.get("affected_versions", [])
            if affected and version:
                matched = self._version_affected(version, affected, ecosystem=ecosystem)
                if not matched:
                    continue
            cve_id = entry.get("cve_id", "")
            results.append(
                VulnerabilityRecord(
                    cve_id=cve_id,
                    source_advisory_id=cve_id,
                    aliases=[cve_id] if cve_id else [],
                    ecosystem=entry.get("ecosystem", ecosystem),
                    package_name=entry.get("package", name),
                    title=entry.get("title", ""),
                    description=entry.get("description", ""),
                    severity=entry.get("severity", "UNKNOWN"),
                    cvss_score=entry.get("cvss_score"),
                    affected_versions=affected,
                    fixed_versions=entry.get("fixed_versions", []),
                    references=entry.get("references", []),
                    source="local",
                    is_kev=bool(entry.get("is_kev", False)),
                    advisory_status="ACTIVE",
                    exploitability=entry.get("exploitability", "UNKNOWN"),
                )
            )
        return results

    def _version_affected(self, version: str, affected_ranges: list[str], ecosystem: str = "") -> bool:
        """Version-in-range check backed by SemVer / PEP 440 parser."""
        if not affected_ranges:
            return True
        return is_version_affected(version, affected_ranges, ecosystem=ecosystem) is True

    def _compare_versions(self, v1: str, v2: str, ecosystem: str = "") -> int:
        res = compare_versions(v1, v2, ecosystem=ecosystem)
        return res if res is not None else 0

    def is_available(self) -> bool:
        return True
