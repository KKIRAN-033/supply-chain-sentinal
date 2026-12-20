"""NVD CVE API 2.0 incremental vulnerability intelligence client."""
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.engine.intelligence.base import VulnerabilityProvider, VulnerabilityRecord
from app.engine.intelligence.http_client import fetch_json_with_retries, parse_upstream_timestamp
from app.engine.intelligence.versioning import clean_verified_fixed_versions

logger = logging.getLogger(__name__)


def _format_nvd_timestamp(dt: datetime) -> str:
    """Format naive UTC datetime into NVD 2.0 ISO-8601 UTC timestamp."""
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _extract_cpe_packages(cve: dict) -> List[Dict[str, Any]]:
    """Extract affected CPE package hints and conservative range expressions from NVD configurations."""
    grouped: Dict[str, Dict[str, Any]] = {}

    for cfg in cve.get("configurations") or []:
        if not isinstance(cfg, dict):
            continue
        for node in cfg.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, dict) or match.get("vulnerable") is False:
                    continue
                criteria = str(match.get("criteria") or "")
                parts = criteria.split(":")
                # cpe:2.3:part:vendor:product:version:...
                if len(parts) < 5 or parts[0] != "cpe":
                    continue
                # Skip hardware/OS CPE parts to avoid false-positive package-name collisions (ISS-42)
                if parts[2] in {"h", "o"}:
                    continue
                vendor = parts[3].strip()
                product = parts[4].strip()
                if not product or product in {"*", "-"}:
                    continue

                bucket = grouped.setdefault(
                    f"{vendor.lower()}:{product.lower()}",
                    {"package_name": product, "cpe_vendor": vendor, "affected_versions": [], "fixed_versions": []},
                )
                clauses: List[str] = []
                if match.get("versionStartIncluding"):
                    clauses.append(f">={match['versionStartIncluding']}")
                if match.get("versionStartExcluding"):
                    clauses.append(f">{match['versionStartExcluding']}")
                if match.get("versionEndIncluding"):
                    clauses.append(f"<={match['versionEndIncluding']}")
                if match.get("versionEndExcluding"):
                    end_exc = str(match["versionEndExcluding"]).strip()
                    clauses.append(f"<{end_exc}")
                    # Only record clean release fixed hints when bounded range confirms upstream exclusion
                    if end_exc and end_exc not in bucket["fixed_versions"]:
                        bucket["fixed_versions"].append(end_exc)

                if clauses:
                    expr = ", ".join(clauses)
                    if expr not in bucket["affected_versions"]:
                        bucket["affected_versions"].append(expr)
                elif len(parts) >= 6 and parts[5] not in {"*", "-", ""}:
                    ver = parts[5].strip()
                    if ver not in bucket["affected_versions"]:
                        bucket["affected_versions"].append(ver)

    return list(grouped.values())


def _normalize_nvd_item(item: dict, fetched_at: Optional[datetime] = None) -> List[VulnerabilityRecord]:
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict) or not cve.get("id"):
        return []

    cve_id = str(cve["id"]).strip().upper()
    vuln_status = str(cve.get("vulnStatus") or "").strip()
    is_rejected = vuln_status.lower() == "rejected"
    advisory_status = "REJECTED" if is_rejected else "ACTIVE"

    descriptions = cve.get("descriptions") or []
    en_desc = next(
        (d.get("value", "") for d in descriptions if isinstance(d, dict) and d.get("lang") == "en"),
        "",
    )
    if not en_desc and descriptions and isinstance(descriptions[0], dict):
        en_desc = descriptions[0].get("value", "")

    cvss_score: Optional[float] = None
    severity = "UNKNOWN"
    metrics = cve.get("metrics") or {}
    for cvss_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(cvss_key)
        if isinstance(arr, list) and arr and isinstance(arr[0], dict):
            metric_data = arr[0].get("cvssData") or {}
            if metric_data.get("baseScore") is not None:
                try:
                    cvss_score = float(metric_data["baseScore"])
                except (TypeError, ValueError):
                    pass
            base_sev = metric_data.get("baseSeverity") or arr[0].get("baseSeverity")
            if base_sev:
                severity = str(base_sev).upper()
            break

    if severity == "UNKNOWN" and cvss_score is not None:
        if cvss_score >= 9.0:
            severity = "CRITICAL"
        elif cvss_score >= 7.0:
            severity = "HIGH"
        elif cvss_score >= 4.0:
            severity = "MEDIUM"
        elif cvss_score > 0:
            severity = "LOW"

    published_at = parse_upstream_timestamp(cve.get("published"))
    last_mod_at = parse_upstream_timestamp(cve.get("lastModified"))
    now_naive = fetched_at or datetime.now(timezone.utc).replace(tzinfo=None)
    references = [
        str(r.get("url")).strip()
        for r in (cve.get("references") or [])
        if isinstance(r, dict) and r.get("url")
    ][:10]

    cpe_packages = _extract_cpe_packages(cve)
    if not cpe_packages:
        # Store canonical CVE record keyed globally so KEV / CVE lookups still have NVD metadata
        return [
            VulnerabilityRecord(
                cve_id=cve_id,
                source_advisory_id=cve_id,
                aliases=[cve_id],
                ecosystem="GLOBAL",
                package_name=cve_id.lower(),
                title=f"NVD: {cve_id}",
                description=str(en_desc)[:2000],
                severity=severity,
                cvss_score=cvss_score,
                affected_versions=[],
                fixed_versions=[],
                references=references,
                source="nvd",
                is_kev=False,
                advisory_status=advisory_status,
                exploitability="UNKNOWN",
                published_at=published_at,
                source_updated_at=last_mod_at,
                last_fetched_at=now_naive,
                last_validated_at=now_naive,
            )
        ]

    records: List[VulnerabilityRecord] = []
    for pkg in cpe_packages:
        records.append(
            VulnerabilityRecord(
                cve_id=cve_id,
                source_advisory_id=cve_id,
                aliases=[cve_id],
                ecosystem="GLOBAL",
                package_name=pkg["package_name"],
                title=f"NVD: {cve_id} ({pkg['package_name']})",
                description=str(en_desc)[:2000],
                severity=severity,
                cvss_score=cvss_score,
                affected_versions=pkg["affected_versions"],
                fixed_versions=clean_verified_fixed_versions(pkg["fixed_versions"], ecosystem="GLOBAL"),
                references=references,
                source="nvd",
                is_kev=False,
                advisory_status=advisory_status,
                exploitability="UNKNOWN",
                published_at=published_at,
                source_updated_at=last_mod_at,
                last_fetched_at=now_naive,
                last_validated_at=now_naive,
            )
        )
    return records


class NVDProvider(VulnerabilityProvider):
    """NVD CVE API 2.0 incremental synchronization provider."""

    def __init__(
        self,
        api_url: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: float = 15.0,
        overlap_seconds: int = 300,
    ):
        self.api_url = (
            api_url or getattr(settings, "NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
        ).strip()
        raw_key = api_key if api_key is not None else getattr(settings, "NVD_API_KEY", None)
        self.api_key = raw_key.strip() if isinstance(raw_key, str) and raw_key.strip() else None
        self.timeout = float(timeout or 15.0)
        self.overlap_seconds = max(0, int(overlap_seconds))

    @property
    def provider_name(self) -> str:
        return "nvd"

    def is_available(self) -> bool:
        return bool(getattr(settings, "ENABLE_NVD", True))

    def sync_modified(
        self,
        *,
        last_mod_start: Optional[datetime] = None,
        last_mod_end: Optional[datetime] = None,
        results_per_page: int = 200,
        max_pages: int = 5,
        no_rejected: bool = False,
        page_delay_seconds: Optional[float] = None,
    ) -> Tuple[List[VulnerabilityRecord], Dict[str, Any], Optional[str]]:
        """Incrementally sync NVD CVEs by lastModStartDate/lastModEndDate with overlapping window & pagination."""
        if not self.is_available():
            return [], {"pages_fetched": 0, "total_results": 0, "max_last_modified": None}, "NVD provider disabled"

        end_dt = last_mod_end or datetime.now(timezone.utc).replace(tzinfo=None)
        if last_mod_start:
            # Apply small overlap window to catch in-flight upstream index updates, clamped to NVD 120-day limit
            start_dt = last_mod_start - timedelta(seconds=self.overlap_seconds)
            if (end_dt - start_dt).days > 119:
                start_dt = end_dt - timedelta(days=119)
        else:
            # Bounded initial window rather than full multi-year download on startup
            start_dt = end_dt - timedelta(hours=24)

        headers: Dict[str, str] = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        if page_delay_seconds is None:
            delay_between_pages = 0.6 if self.api_key else 6.0
        else:
            delay_between_pages = max(0.0, float(page_delay_seconds))

        records: List[VulnerabilityRecord] = []
        start_index = 0
        per_page = min(max(int(results_per_page), 1), 2000)
        pages_fetched = 0
        total_results = 0
        max_last_mod: Optional[datetime] = last_mod_start

        while pages_fetched < max(1, max_pages):
            params: Dict[str, Any] = {
                "lastModStartDate": _format_nvd_timestamp(start_dt),
                "lastModEndDate": _format_nvd_timestamp(end_dt),
                "startIndex": start_index,
                "resultsPerPage": per_page,
            }
            if no_rejected:
                params["noRejected"] = ""

            data, err, _ = fetch_json_with_retries(
                "GET",
                self.api_url,
                params=params,
                headers=headers or None,
                timeout_seconds=self.timeout,
                max_retries=2,
                backoff_seconds=0.5,
            )
            if err or not isinstance(data, dict):
                return records, {
                    "pages_fetched": pages_fetched,
                    "total_results": total_results,
                    "max_last_modified": max_last_mod,
                    "window_end": end_dt,
                }, err or "Invalid NVD API 2.0 response"

            pages_fetched += 1
            total_results = int(data.get("totalResults") or 0)
            vulns = data.get("vulnerabilities") or []

            for item in vulns:
                for rec in _normalize_nvd_item(item):
                    records.append(rec)
                    if rec.source_updated_at and (max_last_mod is None or rec.source_updated_at > max_last_mod):
                        max_last_mod = rec.source_updated_at

            returned_count = len(vulns)
            start_index += returned_count
            if returned_count == 0 or start_index >= total_results:
                break

            if pages_fetched < max_pages and delay_between_pages > 0:
                time.sleep(delay_between_pages)

        return records, {
            "pages_fetched": pages_fetched,
            "total_results": total_results,
            "max_last_modified": max_last_mod,
            "window_end": end_dt,
        }, None

    def fetch_cve_by_id(
        self,
        cve_id: str,
        timeout: Optional[float] = None,
    ) -> Tuple[List[VulnerabilityRecord], bool, Optional[str]]:
        """Targeted NVD CVE API 2.0 lookup (`?cveId=...`) without resetting global incremental cursor."""
        if not self.is_available():
            return [], False, "NVD provider disabled"
        clean_cve = (cve_id or "").strip().upper()
        if not clean_cve.startswith("CVE-"):
            return [], False, "Invalid CVE identifier"

        headers: Dict[str, str] = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        req_timeout = float(timeout or self.timeout)
        data, err, status = fetch_json_with_retries(
            "GET",
            self.api_url,
            params={"cveId": clean_cve},
            headers=headers or None,
            timeout_seconds=req_timeout,
            total_timeout_budget=req_timeout,
            max_retries=1,
            backoff_seconds=0.35,
        )
        if status == 404:
            return [], False, None
        if err or not isinstance(data, dict):
            return [], False, err or "Invalid NVD API 2.0 response"
        vulns = data.get("vulnerabilities")
        if not isinstance(vulns, list):
            return [], False, "Malformed NVD API 2.0 response schema (missing vulnerabilities list)"
        if not vulns:
            return [], False, None
        records: List[VulnerabilityRecord] = []
        for item in vulns:
            records.extend(_normalize_nvd_item(item))
        return records, bool(records), None

    def query_targeted(
        self,
        cve_ids: List[str],
        *,
        timeout_budget: Optional[float] = None,
    ) -> Tuple[List[VulnerabilityRecord], Dict[str, str], Dict[str, str]]:
        """Fetch specific CVEs from NVD 2.0 within strict timeout & rate-limit budget."""
        if not self.is_available() or not cve_ids:
            return [], {}, {}

        unique_cves = sorted({c.strip().upper() for c in cve_ids if isinstance(c, str) and c.strip().upper().startswith("CVE-")})
        if not unique_cves:
            return [], {}, {}

        req_timeout = min(self.timeout, float(timeout_budget)) if timeout_budget else self.timeout
        deadline = (
            time.monotonic() + float(timeout_budget)
            if (timeout_budget is not None and float(timeout_budget) > 0)
            else None
        )
        records: List[VulnerabilityRecord] = []
        status_by_cve: Dict[str, str] = {}
        errors_by_cve: Dict[str, str] = {}
        halt_lock = threading.Lock()
        halt_reason: Dict[str, Optional[str]] = {"msg": None}

        workers = min(3, len(unique_cves)) if self.api_key else 1

        def _fetch_one(cid: str) -> Tuple[str, List[VulnerabilityRecord], bool, Optional[str]]:
            with halt_lock:
                if halt_reason["msg"]:
                    return cid, [], False, halt_reason["msg"]
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0.05:
                    reason = "NVD targeted lookup budget exhausted"
                    with halt_lock:
                        halt_reason["msg"] = halt_reason["msg"] or reason
                    return cid, [], False, reason
                call_timeout = min(req_timeout, rem)
            else:
                call_timeout = req_timeout
            recs, found, err = self.fetch_cve_by_id(cid, timeout=call_timeout)
            if err and any(tok in err.lower() for tok in ("rate limited", "http 429", "http 401", "authentication", "permission")):
                with halt_lock:
                    halt_reason["msg"] = halt_reason["msg"] or err
            return cid, recs, found, err

        if workers == 1:
            for idx, cid in enumerate(unique_cves):
                if idx > 0 and not self.api_key:
                    with halt_lock:
                        halted = halt_reason["msg"] is not None
                    if not halted and (deadline is None or (deadline - time.monotonic()) > 0.2):
                        time.sleep(0.1)
                _, recs, found, err = _fetch_one(cid)
                if err:
                    status_by_cve[cid] = "ERROR"
                    errors_by_cve[cid] = err
                elif found and recs:
                    status_by_cve[cid] = "FOUND"
                    records.extend(recs)
                else:
                    status_by_cve[cid] = "NOT_FOUND"
        else:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                for cid, recs, found, err in ex.map(_fetch_one, unique_cves):
                    if err:
                        status_by_cve[cid] = "ERROR"
                        errors_by_cve[cid] = err
                    elif found and recs:
                        status_by_cve[cid] = "FOUND"
                        records.extend(recs)
                    else:
                        status_by_cve[cid] = "NOT_FOUND"

        return records, status_by_cve, errors_by_cve

    def get_vulnerabilities(self, ecosystem: str, name: str, version: str) -> list[VulnerabilityRecord]:
        """Lookup active synced NVD advisories from local DB cache (no per-component NVD API spam)."""
        from app.db import base as db_base
        from app.db.repositories import query_normalized_advisories
        from app.engine.intelligence.versioning import is_version_affected

        if not self.is_available():
            return []

        db = db_base.SessionLocal()
        try:
            advisories = query_normalized_advisories(
                db,
                ecosystem=ecosystem,
                package_name=name,
                sources=["nvd"],
                include_inactive=False,
                include_global_package_match=True,
            )
            results: List[VulnerabilityRecord] = []
            for adv in advisories:
                ranges = adv.affected_versions or []
                if ranges and version:
                    if is_version_affected(version, ranges, ecosystem=ecosystem) is False:
                        continue
                results.append(
                    VulnerabilityRecord(
                        cve_id=adv.cve_id or adv.source_advisory_id,
                        source_advisory_id=adv.source_advisory_id,
                        aliases=adv.aliases or [],
                        ecosystem=adv.ecosystem,
                        package_name=adv.package_name,
                        title=adv.title or f"NVD: {adv.cve_id}",
                        description=adv.summary or "",
                        severity=adv.severity or "UNKNOWN",
                        cvss_score=adv.cvss_score,
                        affected_versions=adv.affected_versions or [],
                        fixed_versions=adv.fixed_versions or [],
                        references=adv.references or [],
                        source="nvd",
                        is_kev=bool(adv.is_kev),
                        advisory_status=adv.advisory_status or "ACTIVE",
                        published_at=adv.published_at,
                        source_updated_at=adv.source_updated_at,
                        last_fetched_at=adv.last_fetched_at,
                        last_validated_at=adv.last_validated_at,
                    )
                )
            return results
        except Exception as exc:
            logger.debug("NVD cache lookup failed for %s: %s", name, exc)
            return []
        finally:
            db.close()
