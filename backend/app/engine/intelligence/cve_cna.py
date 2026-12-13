"""Official CVE Program / CNA record client via CVE Services JSON v5 API."""
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from app.core.config import settings
from app.engine.intelligence.base import VulnerabilityProvider, VulnerabilityRecord
from app.engine.intelligence.http_client import fetch_json_with_retries, parse_upstream_timestamp
from app.engine.intelligence.versioning import (
    canonicalize_ecosystem,
    clean_verified_fixed_versions,
    compare_versions,
)

logger = logging.getLogger(__name__)


def _parse_purl_eco_and_pkg(purl: str) -> Tuple[Optional[str], Optional[str]]:
    if not purl or not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None, None
    rest = purl[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in rest:
        return None, None
    raw_eco, path_part = rest.split("/", 1)
    eco = canonicalize_ecosystem(raw_eco)
    if "@" in path_part:
        # Preserve npm @scope/name when separating @version suffix
        idx = path_part.rfind("@")
        if idx > 0:
            path_part = path_part[:idx]
    pkg_name = unquote(path_part).strip()
    if eco == "npm" and pkg_name.startswith("@"):
        return eco, pkg_name
    if "/" in pkg_name and eco in ("PyPI", "cargo", "rubygems", "NuGet"):
        pkg_name = pkg_name.rsplit("/", 1)[-1]
    return eco, pkg_name or None


def _infer_eco_from_collection_url(collection_url: str) -> Optional[str]:
    low = (collection_url or "").lower()
    if "npmjs" in low or "yarnpkg" in low:
        return "npm"
    if "pypi.org" in low:
        return "PyPI"
    if "repo.maven" in low or "maven.apache" in low:
        return "Maven"
    if "crates.io" in low:
        return "cargo"
    if "rubygems.org" in low:
        return "rubygems"
    if "nuget.org" in low:
        return "NuGet"
    if "pkg.go.dev" in low or "proxy.golang.org" in low:
        return "Go"
    return None


def _extract_cna_cvss_and_severity(containers: dict) -> Tuple[Optional[float], str]:
    cna = containers.get("cna") or {}
    adp_list = [a for a in (containers.get("adp") or []) if isinstance(a, dict)]
    metric_sources = [cna.get("metrics") or []]
    for adp in adp_list:
        if adp.get("metrics"):
            metric_sources.append(adp.get("metrics") or [])

    for metric_arr in metric_sources:
        if not isinstance(metric_arr, list):
            continue
        for entry in metric_arr:
            if not isinstance(entry, dict):
                continue
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                obj = entry.get(key)
                if isinstance(obj, dict) and obj.get("baseScore") is not None:
                    try:
                        score = float(obj["baseScore"])
                    except (TypeError, ValueError):
                        score = None
                    sev = str(obj.get("baseSeverity") or "UNKNOWN").upper()
                    if sev == "UNKNOWN" and score is not None:
                        if score >= 9.0:
                            sev = "CRITICAL"
                        elif score >= 7.0:
                            sev = "HIGH"
                        elif score >= 4.0:
                            sev = "MEDIUM"
                        elif score > 0:
                            sev = "LOW"
                    return score, sev
    return None, "UNKNOWN"


def normalize_cve_v5_record(
    payload: dict,
    *,
    fallback_ecosystem: str = "",
    fallback_pkg: str = "",
    fetched_at: Optional[datetime] = None,
) -> List[VulnerabilityRecord]:
    """Normalize an official CVE JSON v5 payload into VulnerabilityRecords preserving CNA metadata and revision dates."""
    if not isinstance(payload, dict):
        return []
    meta = payload.get("cveMetadata") or {}
    cve_id = str(meta.get("cveId") or "").strip().upper()
    if not cve_id.startswith("CVE-"):
        return []

    state = str(meta.get("state") or "PUBLISHED").strip().upper()
    advisory_status = "REJECTED" if state == "REJECTED" else "ACTIVE"

    containers = payload.get("containers") or {}
    cna = containers.get("cna") or {}
    cna_provider_meta = cna.get("providerMetadata") or {}
    cna_short_name = str(cna_provider_meta.get("shortName") or "CNA").strip()

    published_at = parse_upstream_timestamp(meta.get("datePublished"))
    # Track canonical CVE record revision timestamp (`cveMetadata.dateUpdated`), falling back to CNA container update date
    updated_at = parse_upstream_timestamp(meta.get("dateUpdated") or cna_provider_meta.get("dateUpdated"))
    now_naive = fetched_at or datetime.now(timezone.utc).replace(tzinfo=None)

    cvss_score, severity = _extract_cna_cvss_and_severity(containers)

    title_raw = str(cna.get("title") or "").strip()
    descriptions = cna.get("descriptions") or []
    en_desc = next(
        (str(d.get("value") or "") for d in descriptions if isinstance(d, dict) and str(d.get("lang") or "").lower().startswith("en")),
        "",
    )
    if not en_desc and descriptions and isinstance(descriptions[0], dict):
        en_desc = str(descriptions[0].get("value") or "")
    title = f"CVE CNA ({cna_short_name}): {title_raw or cve_id}"

    references = [
        str(r.get("url")).strip()
        for r in (cna.get("references") or [])
        if isinstance(r, dict) and r.get("url")
    ][:15]

    affected_blocks = cna.get("affected") or []
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}

    for aff in affected_blocks:
        if not isinstance(aff, dict):
            continue
        purl_eco, purl_pkg = _parse_purl_eco_and_pkg(str(aff.get("packageURL") or ""))
        coll_eco = _infer_eco_from_collection_url(str(aff.get("collectionURL") or ""))
        raw_pkg = str(aff.get("packageName") or aff.get("product") or purl_pkg or fallback_pkg or "").strip()
        if not raw_pkg:
            continue
        eco = purl_eco or coll_eco or (canonicalize_ecosystem(fallback_ecosystem) if fallback_ecosystem and fallback_ecosystem.upper() != "UNKNOWN" else "GLOBAL")
        # If package name came only from generic vendor product without PURL/collection, prefer GLOBAL matching unless fallback matches
        if not purl_eco and not coll_eco and fallback_pkg and raw_pkg.lower() != fallback_pkg.lower():
            eco = "GLOBAL"

        key = (eco, raw_pkg.lower())
        bucket = grouped.setdefault(
            key,
            {
                "ecosystem": eco,
                "package_name": raw_pkg,
                "affected_versions": [],
                "affected_ranges": [],
                "fixed_versions": [],
                "unaffected_candidates": [],
                "saw_open_affected": False,
                "default_status": str(aff.get("defaultStatus") or "unknown").strip().lower(),
            },
        )
        default_status = str(aff.get("defaultStatus") or "unknown").strip().lower()

        for v_entry in aff.get("versions") or []:
            if not isinstance(v_entry, dict):
                continue
            status = str(v_entry.get("status") or default_status).strip().lower()
            v_start = str(v_entry.get("version") or "").strip()
            less_than = str(v_entry.get("lessThan") or "").strip()
            less_than_eq = str(v_entry.get("lessThanOrEqual") or "").strip()
            v_type = str(v_entry.get("versionType") or "").strip().lower()
            osv_rng_type = "SEMVER" if "semver" in v_type or eco == "npm" else "ECOSYSTEM"

            if status == "affected":
                intro = v_start if (v_start and v_start.lower() not in ("*", "n/a", "unspecified")) else "0"
                if less_than:
                    clean_fx = clean_verified_fixed_versions([less_than], ecosystem=eco)
                    if clean_fx:
                        fx = clean_fx[0]
                        bucket["affected_ranges"].append(
                            {"type": osv_rng_type, "events": [{"introduced": intro}, {"fixed": fx}]}
                        )
                        expr = f">={intro}, <{fx}" if intro != "0" else f"<{fx}"
                        if expr not in bucket["affected_versions"]:
                            bucket["affected_versions"].append(expr)
                        if fx not in bucket["fixed_versions"]:
                            bucket["fixed_versions"].append(fx)
                    else:
                        expr = f">={intro}, <{less_than}" if intro != "0" else f"<{less_than}"
                        if expr not in bucket["affected_versions"]:
                            bucket["affected_versions"].append(expr)
                elif less_than_eq:
                    bucket["affected_ranges"].append(
                        {"type": osv_rng_type, "events": [{"introduced": intro}, {"last_affected": less_than_eq}]}
                    )
                    expr = f">={intro}, <={less_than_eq}" if intro != "0" else f"<={less_than_eq}"
                    if expr not in bucket["affected_versions"]:
                        bucket["affected_versions"].append(expr)
                elif v_start and v_start.lower() not in ("0", "*", "n/a", "unspecified"):
                    if v_start not in bucket["affected_versions"]:
                        bucket["affected_versions"].append(v_start)
                else:
                    bucket["saw_open_affected"] = True
            elif status == "unaffected" and v_start and v_start.lower() not in ("0", "*", "n/a", "unspecified"):
                for clean_u in clean_verified_fixed_versions([v_start], ecosystem=eco):
                    if clean_u not in bucket["unaffected_candidates"]:
                        bucket["unaffected_candidates"].append(clean_u)

        # Promote explicit unaffected boundary ONLY when fixed_versions wasn't declared via lessThan and defaultStatus=affected or open affected block exists
        if not bucket["fixed_versions"] and bucket["unaffected_candidates"] and (
            default_status == "affected" or bucket["saw_open_affected"]
        ):
            for cand in bucket["unaffected_candidates"]:
                # Ensure cand is strictly above or outside explicit exact affected versions
                conflict_exact = any(
                    compare_versions(cand, av, ecosystem=eco) == 0
                    for av in bucket["affected_versions"]
                    if not any(op in av for op in ("<", ">", "="))
                )
                if not conflict_exact and cand not in bucket["fixed_versions"]:
                    bucket["fixed_versions"].append(cand)
                    if not bucket["affected_ranges"]:
                        bucket["affected_ranges"].append(
                            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": cand}]}
                        )

    raw_cna_meta = {
        "cna_provider": {
            "short_name": cna_short_name,
            "org_id": cna_provider_meta.get("orgId"),
            "container_date_updated": cna_provider_meta.get("dateUpdated"),
        },
        "cve_state": state,
    }

    if not grouped:
        return [
            VulnerabilityRecord(
                cve_id=cve_id,
                source_advisory_id=cve_id,
                aliases=[cve_id],
                ecosystem="GLOBAL",
                package_name=cve_id.lower(),
                title=title,
                description=en_desc[:2000],
                severity=severity,
                cvss_score=cvss_score,
                affected_versions=[],
                affected_ranges=[],
                fixed_versions=[],
                references=references,
                source="cve_cna",
                is_kev=False,
                advisory_status=advisory_status,
                exploitability="UNKNOWN",
                published_at=published_at,
                source_updated_at=updated_at,
                last_fetched_at=now_naive,
                last_validated_at=now_naive,
                raw_metadata=raw_cna_meta,
            )
        ]

    records: List[VulnerabilityRecord] = []
    for entry in grouped.values():
        records.append(
            VulnerabilityRecord(
                cve_id=cve_id,
                source_advisory_id=cve_id,
                aliases=[cve_id],
                ecosystem=entry["ecosystem"],
                package_name=entry["package_name"],
                title=f"{title} ({entry['package_name']})",
                description=en_desc[:2000],
                severity=severity,
                cvss_score=cvss_score,
                affected_versions=entry["affected_versions"],
                affected_ranges=entry["affected_ranges"],
                fixed_versions=clean_verified_fixed_versions(entry["fixed_versions"], ecosystem=entry["ecosystem"]),
                references=references,
                source="cve_cna",
                is_kev=False,
                advisory_status=advisory_status,
                exploitability="UNKNOWN",
                published_at=published_at,
                source_updated_at=updated_at,
                last_fetched_at=now_naive,
                last_validated_at=now_naive,
                raw_metadata=raw_cna_meta,
            )
        )
    return records


class CVECNAProvider(VulnerabilityProvider):
    """Official CVE Program / CNA CVE JSON v5 client (cveawg.mitre.org/api/cve/{cve_id})."""

    def __init__(
        self,
        api_url: Optional[str] = None,
        timeout: Optional[float] = None,
    ):
        self.api_url = (
            api_url or getattr(settings, "CVE_CNA_API_URL", "https://cveawg.mitre.org/api/cve")
        ).strip().rstrip("/")
        self.timeout = float(timeout or getattr(settings, "CVE_CNA_TIMEOUT_SECONDS", 3.5) or 3.5)

    @property
    def provider_name(self) -> str:
        return "cve_cna"

    def is_available(self) -> bool:
        return bool(getattr(settings, "ENABLE_CVE_CNA", True))

    def fetch_cve(
        self,
        cve_id: str,
        *,
        fallback_ecosystem: str = "",
        fallback_pkg: str = "",
        timeout: Optional[float] = None,
    ) -> Tuple[List[VulnerabilityRecord], bool, Optional[str]]:
        """Fetch and normalize a single CVE v5 record. Returns (records, found, error)."""
        clean_cve = (cve_id or "").strip().upper()
        if not clean_cve.startswith("CVE-"):
            return [], False, "Invalid CVE identifier"
        req_timeout = float(timeout or self.timeout)
        data, err, status = fetch_json_with_retries(
            "GET",
            f"{self.api_url}/{clean_cve}",
            timeout_seconds=req_timeout,
            total_timeout_budget=req_timeout,
            max_retries=1,
            backoff_seconds=0.2,
        )
        if status == 404:
            return [], False, None
        if err or not isinstance(data, dict):
            return [], False, err or "Invalid CVE Services JSON v5 response"
        if not isinstance(data.get("cveMetadata"), dict) or not isinstance(data.get("containers"), dict):
            return [], False, "Malformed CVE Services JSON v5 payload (missing cveMetadata/containers)"
        recs = normalize_cve_v5_record(
            data,
            fallback_ecosystem=fallback_ecosystem,
            fallback_pkg=fallback_pkg,
        )
        if not recs:
            return [], False, "CVE Services response omitted cveMetadata"
        return recs, True, None

    def query_by_ids(
        self,
        cve_ids: List[str],
        *,
        hints_by_cve: Optional[Dict[str, Dict[str, str]]] = None,
        timeout_budget: Optional[float] = None,
    ) -> Tuple[List[VulnerabilityRecord], Dict[str, str], Dict[str, str]]:
        """Fetch multiple CVE CNA records concurrently within bounded timeout.

        Returns (records, check_status_by_cve, errors_by_cve) where check_status is FOUND | NOT_FOUND | ERROR.
        """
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
        hints = hints_by_cve or {}
        records: List[VulnerabilityRecord] = []
        status_by_cve: Dict[str, str] = {}
        errors_by_cve: Dict[str, str] = {}
        halt_lock = threading.Lock()
        halt_reason: Dict[str, Optional[str]] = {"msg": None}

        def _fetch_one(cid: str) -> Tuple[str, List[VulnerabilityRecord], bool, Optional[str]]:
            with halt_lock:
                if halt_reason["msg"]:
                    return cid, [], False, halt_reason["msg"]
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0.05:
                    reason = "CVE CNA targeted lookup budget exhausted"
                    with halt_lock:
                        halt_reason["msg"] = halt_reason["msg"] or reason
                    return cid, [], False, reason
                call_timeout = min(req_timeout, rem)
            else:
                call_timeout = req_timeout
            hint = hints.get(cid) or {}
            recs, found, err = self.fetch_cve(
                cid,
                fallback_ecosystem=hint.get("ecosystem", ""),
                fallback_pkg=hint.get("package_name", ""),
                timeout=call_timeout,
            )
            return cid, recs, found, err

        workers = min(4, len(unique_cves))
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
        """Lookup active cached CVE CNA advisories from local DB cache."""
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
                sources=["cve_cna"],
                include_inactive=False,
                include_global_package_match=True,
            )
            results: List[VulnerabilityRecord] = []
            for adv in advisories:
                ranges = adv.affected_ranges or adv.affected_versions or []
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
                        title=adv.title or adv.source_advisory_id,
                        description=adv.summary or "",
                        severity=adv.severity or "UNKNOWN",
                        cvss_score=adv.cvss_score,
                        affected_versions=adv.affected_versions or [],
                        affected_ranges=adv.affected_ranges or [],
                        fixed_versions=adv.fixed_versions or [],
                        references=adv.references or [],
                        source="cve_cna",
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
            logger.debug("CVE CNA cache lookup failed for %s: %s", name, exc)
            return []
        finally:
            db.close()
