"""CISA Known Exploited Vulnerabilities (KEV) official JSON catalog client."""
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.engine.intelligence.base import VulnerabilityProvider, VulnerabilityRecord
from app.engine.intelligence.http_client import fetch_json_with_retries, parse_upstream_timestamp

logger = logging.getLogger(__name__)


class CISAKEVProvider(VulnerabilityProvider):
    """Official CISA KEV JSON catalog synchronization client."""

    def __init__(self, catalog_url: Optional[str] = None, timeout: float = 15.0):
        self.catalog_url = (
            catalog_url
            or getattr(
                settings,
                "CISA_KEV_URL",
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            )
        ).strip()
        self.timeout = float(timeout or 15.0)

    @property
    def provider_name(self) -> str:
        return "cisa_kev"

    def is_available(self) -> bool:
        return bool(getattr(settings, "ENABLE_CISA_KEV", True))

    def sync_catalog(self) -> Tuple[List[VulnerabilityRecord], Dict[str, Any], Optional[str]]:
        """Download and normalize official CISA KEV JSON catalog."""
        if not self.is_available():
            return [], {"catalog_version": None, "date_released": None, "count": 0}, "CISA KEV provider disabled"

        data, err, _ = fetch_json_with_retries(
            "GET",
            self.catalog_url,
            timeout_seconds=self.timeout,
            max_retries=2,
            backoff_seconds=0.3,
        )
        if err or not isinstance(data, dict):
            return [], {"catalog_version": None, "date_released": None, "count": 0}, err or "Invalid CISA KEV catalog"

        vulns = data.get("vulnerabilities")
        if not isinstance(vulns, list):
            return [], {"catalog_version": None, "date_released": None, "count": 0}, "CISA KEV payload missing vulnerabilities list"

        catalog_version = str(data.get("catalogVersion") or "").strip() or None
        date_released = parse_upstream_timestamp(data.get("dateReleased"))
        now_naive = datetime.now(timezone.utc).replace(tzinfo=None)

        records: List[VulnerabilityRecord] = []
        seen_cves = set()
        for entry in vulns:
            if not isinstance(entry, dict):
                continue
            cve_id = str(entry.get("cveID") or "").strip().upper()
            if not cve_id or cve_id in seen_cves:
                continue
            seen_cves.add(cve_id)

            date_added = parse_upstream_timestamp(entry.get("dateAdded"))
            kev_meta = {
                "cve_id": cve_id,
                "date_added": entry.get("dateAdded"),
                "vendor_project": entry.get("vendorProject"),
                "product": entry.get("product"),
                "vulnerability_name": entry.get("vulnerabilityName"),
                "required_action": entry.get("requiredAction"),
                "due_date": entry.get("dueDate"),
                "known_ransomware_campaign_use": entry.get("knownRansomwareCampaignUse"),
                "notes": entry.get("notes"),
                "catalog_version": catalog_version,
                "date_released": data.get("dateReleased"),
            }
            records.append(
                VulnerabilityRecord(
                    cve_id=cve_id,
                    source_advisory_id=cve_id,
                    aliases=[cve_id],
                    ecosystem="GLOBAL",
                    package_name=cve_id.lower(),
                    title=str(entry.get("vulnerabilityName") or f"CISA KEV: {cve_id}").strip(),
                    description=str(entry.get("shortDescription") or entry.get("requiredAction") or "")[:2000],
                    severity="CRITICAL",
                    cvss_score=None,
                    affected_versions=[],
                    fixed_versions=[],
                    references=["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
                    source="cisa_kev",
                    is_kev=True,
                    kev_metadata=kev_meta,
                    advisory_status="ACTIVE",
                    exploitability="ACTIVE_EXPLOITATION_KEV",
                    published_at=date_added,
                    source_updated_at=date_released or date_added,
                    last_fetched_at=now_naive,
                    last_validated_at=now_naive,
                )
            )

        meta = {
            "catalog_version": catalog_version,
            "date_released": date_released,
            "count": len(records),
        }
        return records, meta, None

    def get_vulnerabilities(self, ecosystem: str, name: str, version: str) -> list[VulnerabilityRecord]:
        # KEV enrichment matches exclusively by CVE ID against findings, not package names alone
        return []
