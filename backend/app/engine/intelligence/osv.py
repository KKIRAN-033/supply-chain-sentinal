"""OSV.dev vulnerability intelligence client (/v1/query, /v1/querybatch, /v1/vulns/{id})."""
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional, Tuple


@dataclass(frozen=True)
class OSVQueryResult:
    """Immutable per-request OSV query result distinguishing clean empty vs failure (ISS-08)."""

    records: List[Any] = field(default_factory=list)
    status: Literal["OK", "ERROR", "DISABLED"] = "OK"
    error: Optional[str] = None
    status_code: Optional[int] = None
    timed_out: bool = False

from app.core.config import settings
from app.engine.intelligence.base import VulnerabilityProvider, VulnerabilityRecord
from app.engine.intelligence.http_client import fetch_json_with_retries, parse_upstream_timestamp
from app.engine.intelligence.versioning import canonicalize_ecosystem, clean_verified_fixed_versions

logger = logging.getLogger(__name__)

_OSV_ECOSYSTEM_PARAM = {
    "npm": "npm",
    "pypi": "PyPI",
    "maven": "Maven",
    "go": "Go",
    "golang": "Go",
    "cargo": "crates.io",
    "crates.io": "crates.io",
    "rubygems": "RubyGems",
    "nuget": "NuGet",
    "composer": "Packagist",
}


def _to_osv_ecosystem(ecosystem: str) -> str:
    return _OSV_ECOSYSTEM_PARAM.get((ecosystem or "").strip().lower(), ecosystem)


def _extract_cvss_and_severity(vuln: dict) -> Tuple[Optional[float], str]:
    cvss_score: Optional[float] = None
    severity = "UNKNOWN"

    db_specific = vuln.get("database_specific") or {}
    if isinstance(db_specific, dict):
        if "severity" in db_specific and db_specific["severity"]:
            severity = str(db_specific["severity"]).upper()
        cvss_obj = db_specific.get("cvss")
        if isinstance(cvss_obj, dict) and cvss_obj.get("score") is not None:
            try:
                cvss_score = float(cvss_obj["score"])
            except (TypeError, ValueError):
                pass

    for s in vuln.get("severity") or []:
        if not isinstance(s, dict):
            continue
        score_raw = s.get("score")
        if isinstance(score_raw, (int, float)):
            cvss_score = float(score_raw)
        elif isinstance(score_raw, str):
            try:
                cvss_score = float(score_raw)
            except ValueError:
                # CVSS vector string (e.g. CVSS:3.1/...)
                if severity == "UNKNOWN" and "AV:N" in score_raw and ("C:H/I:H/A:H" in score_raw or "C:H" in score_raw):
                    severity = "HIGH"

    if severity == "UNKNOWN" and cvss_score is not None:
        if cvss_score >= 9.0:
            severity = "CRITICAL"
        elif cvss_score >= 7.0:
            severity = "HIGH"
        elif cvss_score >= 4.0:
            severity = "MEDIUM"
        elif cvss_score > 0:
            severity = "LOW"

    return cvss_score, severity


def _extract_osv_affected_entries(
    vuln: dict,
    fallback_ecosystem: str = "",
    fallback_pkg: str = "",
) -> List[Dict[str, Any]]:
    """Normalize OSV affected blocks into per-(ecosystem, package_name) range/fixed metadata."""
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}

    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        eco = canonicalize_ecosystem(pkg.get("ecosystem") or fallback_ecosystem)
        pkg_name = str(pkg.get("name") or fallback_pkg or "").strip()
        if not pkg_name:
            continue
        key = (eco, pkg_name.lower())
        bucket = grouped.setdefault(
            key,
            {
                "ecosystem": eco,
                "package_name": pkg_name,
                "affected_versions": [],
                "affected_ranges": [],
                "fixed_versions": [],
            },
        )

        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            rng_type = str(rng.get("type") or "").strip().upper()
            if rng_type == "GIT":
                # Commit-hash ranges cannot be compared as SemVer package versions; extract structured version ranges if present
                db_spec = rng.get("database_specific") or {}
                for ext in db_spec.get("extracted_events") or []:
                    if isinstance(ext, dict) and isinstance(ext.get("range"), list):
                        events = ext["range"]
                        intro = None
                        for ev in events:
                            if not isinstance(ev, dict):
                                continue
                            if "introduced" in ev:
                                intro = str(ev["introduced"]).strip()
                            elif "fixed" in ev:
                                fx = str(ev["fixed"]).strip()
                                for clean_fx in clean_verified_fixed_versions([fx], ecosystem=eco):
                                    if clean_fx not in bucket["fixed_versions"]:
                                        bucket["fixed_versions"].append(clean_fx)
                                    expr = f">={intro}, <{clean_fx}" if (intro and intro != "0") else f"<{clean_fx}"
                                    if expr not in bucket["affected_versions"]:
                                        bucket["affected_versions"].append(expr)
                                intro = None
                continue
            events = rng.get("events") or []
            if events:
                bucket["affected_ranges"].append({"type": rng.get("type", "SEMVER"), "events": events})
            # Convert events to clean constraint strings cleanly
            intro = None
            for ev in events:
                if not isinstance(ev, dict):
                    continue
                if "introduced" in ev:
                    intro = str(ev["introduced"]).strip()
                elif "fixed" in ev:
                    fx = str(ev["fixed"]).strip()
                    for clean_fx in clean_verified_fixed_versions([fx], ecosystem=eco):
                        if clean_fx not in bucket["fixed_versions"]:
                            bucket["fixed_versions"].append(clean_fx)
                        expr = f">={intro}, <{clean_fx}" if (intro and intro != "0") else f"<{clean_fx}"
                        if expr not in bucket["affected_versions"]:
                            bucket["affected_versions"].append(expr)
                    intro = None
                elif "last_affected" in ev:
                    la = str(ev["last_affected"]).strip()
                    expr = f">={intro}, <={la}" if (intro and intro != "0") else f"<={la}"
                    if expr not in bucket["affected_versions"]:
                        bucket["affected_versions"].append(expr)
                    intro = None
            if intro is not None:
                expr = "*" if intro == "0" else f">={intro}"
                if expr not in bucket["affected_versions"]:
                    bucket["affected_versions"].append(expr)

        # Preserve explicit enumerated versions when ranges were omitted (bounded at 500 instead of 50 — ISS-42)
        if not bucket["affected_versions"] and isinstance(aff.get("versions"), list):
            for ver in aff["versions"][:500]:
                if isinstance(ver, str) and ver.strip() and ver.strip() not in bucket["affected_versions"]:
                    bucket["affected_versions"].append(ver.strip())

    if not grouped and fallback_pkg:
        eco = canonicalize_ecosystem(fallback_ecosystem)
        grouped[(eco, fallback_pkg.lower())] = {
            "ecosystem": eco,
            "package_name": fallback_pkg,
            "affected_versions": [],
            "affected_ranges": [],
            "fixed_versions": [],
        }

    return list(grouped.values())


def normalize_osv_vuln(
    vuln: dict,
    *,
    fallback_ecosystem: str = "",
    fallback_pkg: str = "",
    fetched_at: Optional[datetime] = None,
) -> List[VulnerabilityRecord]:
    """Normalize an OSV advisory JSON payload into canonical VulnerabilityRecords."""
    if not isinstance(vuln, dict) or not vuln.get("id"):
        return []

    osv_id = str(vuln["id"]).strip()
    aliases = [str(a).strip() for a in (vuln.get("aliases") or []) if isinstance(a, str) and a.strip()]
    cve_id = next((a for a in aliases if a.upper().startswith("CVE-")), osv_id if osv_id.upper().startswith("CVE-") else "")
    ghsa_id = next(
        (a for a in ([osv_id, *aliases]) if a.upper().startswith("GHSA-")),
        None,
    )
    if not cve_id:
        cve_id = osv_id

    cvss_score, severity = _extract_cvss_and_severity(vuln)
    withdrawn_at = parse_upstream_timestamp(vuln.get("withdrawn"))
    published_at = parse_upstream_timestamp(vuln.get("published"))
    modified_at = parse_upstream_timestamp(vuln.get("modified"))
    now_naive = fetched_at or datetime.now(timezone.utc).replace(tzinfo=None)

    references = [
        str(r.get("url")).strip()
        for r in (vuln.get("references") or [])
        if isinstance(r, dict) and r.get("url")
    ][:10]

    advisory_status = "WITHDRAWN" if withdrawn_at is not None else "ACTIVE"
    title = str(vuln.get("summary") or vuln.get("id") or "").strip()
    details = str(vuln.get("details") or title or "").strip()

    records: List[VulnerabilityRecord] = []
    for entry in _extract_osv_affected_entries(vuln, fallback_ecosystem=fallback_ecosystem, fallback_pkg=fallback_pkg):
        records.append(
            VulnerabilityRecord(
                cve_id=cve_id,
                source_advisory_id=osv_id,
                ghsa_id=ghsa_id,
                osv_id=osv_id,
                aliases=aliases,
                ecosystem=entry["ecosystem"],
                package_name=entry["package_name"],
                title=title,
                description=details[:2000],
                severity=severity,
                cvss_score=cvss_score,
                affected_versions=entry["affected_versions"],
                affected_ranges=entry["affected_ranges"],
                fixed_versions=clean_verified_fixed_versions(entry["fixed_versions"]),
                references=references,
                source="osv",
                is_kev=False,
                advisory_status=advisory_status,
                exploitability="UNKNOWN",
                published_at=published_at,
                source_updated_at=modified_at,
                last_fetched_at=now_naive,
                last_validated_at=now_naive,
            )
        )
    return records


class OSVProvider(VulnerabilityProvider):
    """OSV.dev API client supporting /v1/query, /v1/querybatch, and /v1/vulns/{id}."""

    def __init__(
        self,
        api_url: Optional[str] = None,
        timeout: Optional[float] = None,
    ):
        self.api_url = (api_url or getattr(settings, "OSV_API_URL", "https://api.osv.dev/v1")).strip().rstrip("/")
        self.timeout = float(timeout or getattr(settings, "OSV_TIMEOUT_SECONDS", 3.5) or 3.5)
        self._tls = threading.local()

    @property
    def last_error(self) -> Optional[str]:
        """Thread-local error from the current thread's most recent legacy get_vulnerabilities() call."""
        return getattr(self._tls, "last_error", None)

    @last_error.setter
    def last_error(self, value: Optional[str]) -> None:
        self._tls.last_error = value

    @property
    def provider_name(self) -> str:
        return "osv"

    def is_available(self) -> bool:
        """Check local flag only (no network ping before queries)."""
        return bool(getattr(settings, "ENABLE_OSV", True))

    def get_vuln_by_id(self, vuln_id: str, timeout: Optional[float] = None) -> Tuple[Optional[dict], Optional[str]]:
        if not vuln_id:
            return None, "Empty OSV vulnerability ID"
        req_timeout = float(timeout or self.timeout)
        data, err, _ = fetch_json_with_retries(
            "GET",
            f"{self.api_url}/vulns/{vuln_id.strip()}",
            timeout_seconds=req_timeout,
            total_timeout_budget=req_timeout,
            max_retries=1,
            backoff_seconds=0.25,
        )
        if err or not isinstance(data, dict):
            return None, err or "Invalid OSV /vulns response"
        return data, None

    def query_package(self, ecosystem: str, name: str, version: str) -> OSVQueryResult:
        """Thread-safe per-request single-package query returning explicit status, records, and error (ISS-08)."""
        if not self.is_available():
            return OSVQueryResult(records=[], status="DISABLED", error=None, status_code=None, timed_out=False)

        osv_eco = _to_osv_ecosystem(ecosystem)
        payload: Dict[str, Any] = {"package": {"name": name, "ecosystem": osv_eco}}
        if version:
            payload["version"] = version

        data, err, status_code = fetch_json_with_retries(
            "POST",
            f"{self.api_url}/query",
            json_body=payload,
            timeout_seconds=self.timeout,
            max_retries=1,
            backoff_seconds=0.2,
        )
        if err or not isinstance(data, dict):
            msg = err or "OSV returned invalid /query response"
            timed_out = "timed out" in msg.lower() or "timeout" in msg.lower()
            logger.warning("OSV single query failed for %s@%s: %s", name, version, msg)
            return OSVQueryResult(records=[], status="ERROR", error=msg, status_code=status_code, timed_out=timed_out)

        vulns_raw = data.get("vulns")
        if vulns_raw is not None and not isinstance(vulns_raw, list):
            msg = "OSV returned malformed /query payload (vulns is not a list)"
            logger.warning("OSV single query failed for %s@%s: %s", name, version, msg)
            return OSVQueryResult(records=[], status="ERROR", error=msg, status_code=status_code, timed_out=False)

        records: List[VulnerabilityRecord] = []
        for vuln in vulns_raw or []:
            recs = normalize_osv_vuln(vuln, fallback_ecosystem=ecosystem, fallback_pkg=name)
            for rec in recs:
                if rec.advisory_status == "ACTIVE":
                    records.append(rec)
        return OSVQueryResult(records=records, status="OK", error=None, status_code=status_code, timed_out=False)

    def get_vulnerabilities(self, ecosystem: str, name: str, version: str) -> list[VulnerabilityRecord]:
        """Legacy list-returning wrapper. Use query_package() for explicit error vs clean-empty discrimination."""
        res = self.query_package(ecosystem, name, version)
        self.last_error = res.error
        return res.records

    def query_batch(
        self,
        components: List[Dict[str, str]],
        *,
        cached_modified_by_id: Optional[Dict[str, Optional[datetime]]] = None,
        stale_advisory_ids: Optional[set[str]] = None,
        cached_pkg_state: Optional[Dict[Tuple[str, str], Tuple[Optional[datetime], Optional[datetime]]]] = None,
        max_stale_seconds: Optional[int] = None,
        timeout_budget: Optional[float] = None,
        batch_size: int = 100,
    ) -> Tuple[List[VulnerabilityRecord], Dict[str, Any], Optional[str]]:
        """Execute /v1/querybatch for multiple components and hydrate new/modified/stale advisories via /v1/vulns/{id}."""
        if not self.is_available() or not components:
            return [], {"batch_queries": 0, "vuln_ids_found": 0, "hydrated_ids": 0, "unchanged_ids": [], "max_source_updated_at": None}, None

        req_timeout = min(self.timeout, float(timeout_budget)) if timeout_budget else self.timeout
        deadline = (
            time.monotonic() + float(timeout_budget)
            if (timeout_budget is not None and float(timeout_budget) > 0)
            else None
        )
        cached_map = cached_modified_by_id or {}
        stale_set = set(stale_advisory_ids or set())
        pkg_state = cached_pkg_state
        now_naive = datetime.now(timezone.utc).replace(tzinfo=None)
        stale_limit = int(max_stale_seconds) if max_stale_seconds is not None else None

        valid_queries: List[Tuple[Dict[str, str], Dict[str, Any]]] = []
        for comp in components:
            eco = str(comp.get("ecosystem") or "").strip()
            name = str(comp.get("name") or "").strip()
            ver = str(comp.get("version") or "").strip()
            if not name or not eco or eco.upper() == "UNKNOWN" or eco.lower() == "generic":
                continue
            q_obj: Dict[str, Any] = {"package": {"name": name, "ecosystem": _to_osv_ecosystem(eco)}}
            if ver:
                q_obj["version"] = ver
            valid_queries.append(({"ecosystem": eco, "name": name, "version": ver}, q_obj))

        if not valid_queries:
            return [], {
                "batch_queries": 0,
                "vuln_ids_found": 0,
                "hydrated_ids": 0,
                "hydrate_errors_by_id": {},
                "failed_batch_chunks": 0,
                "max_source_updated_at": None,
            }, None

        discovered_ids: Dict[str, Tuple[Optional[datetime], Dict[str, str]]] = {}
        discovered_pkgs_by_id: Dict[str, set[str]] = {}
        last_error: Optional[str] = None
        batch_requests = 0
        failed_batch_chunks = 0

        for start in range(0, len(valid_queries), max(1, batch_size)):
            chunk = valid_queries[start : start + max(1, batch_size)]
            rem = (deadline - time.monotonic()) if deadline is not None else None
            if rem is not None and rem <= 0.05:
                last_error = last_error or "OSV batch query budget exhausted"
                failed_batch_chunks += 1
                continue
            call_timeout = min(req_timeout, rem) if rem is not None else req_timeout
            body = {"queries": [item[1] for item in chunk]}
            data, err, _ = fetch_json_with_retries(
                "POST",
                f"{self.api_url}/querybatch",
                json_body=body,
                timeout_seconds=call_timeout,
                total_timeout_budget=call_timeout,
                max_retries=1,
                backoff_seconds=0.2,
            )
            batch_requests += 1
            if err or not isinstance(data, dict) or not isinstance(data.get("results"), list):
                last_error = err or "Invalid OSV /querybatch response"
                failed_batch_chunks += 1
                continue

            results = data.get("results") or []
            for idx, res_item in enumerate(results):
                if idx >= len(chunk) or not isinstance(res_item, dict):
                    continue
                comp_meta = chunk[idx][0]
                pkg_lower = str(comp_meta.get("name") or "").strip().lower()
                for stub in res_item.get("vulns") or []:
                    if not isinstance(stub, dict) or not stub.get("id"):
                        continue
                    vid = str(stub["id"]).strip()
                    mod_dt = parse_upstream_timestamp(stub.get("modified"))
                    prev = discovered_ids.get(vid)
                    if prev is None or (mod_dt and (prev[0] is None or mod_dt > prev[0])):
                        discovered_ids[vid] = (mod_dt, comp_meta)
                    if pkg_lower:
                        discovered_pkgs_by_id.setdefault(vid, set()).add(pkg_lower)

        if last_error and not discovered_ids:
            return [], {
                "batch_queries": batch_requests,
                "vuln_ids_found": 0,
                "hydrated_ids": 0,
                "unchanged_ids": [],
                "hydrate_errors_by_id": {},
                "failed_batch_chunks": failed_batch_chunks,
                "max_source_updated_at": None,
            }, last_error

        # Determine which vulnerability IDs need full hydration (new, newer modified timestamp, or stale validation window)
        ids_to_fetch: List[str] = []
        unchanged_ids: List[str] = []
        max_source_updated: Optional[datetime] = None
        for vid, (mod_dt, comp_meta) in discovered_ids.items():
            if mod_dt and (max_source_updated is None or mod_dt > max_source_updated):
                max_source_updated = mod_dt

            needs_fetch = False
            if pkg_state is not None:
                pkgs = discovered_pkgs_by_id.get(vid) or {str(comp_meta.get("name") or "").strip().lower()}
                for pkg_lower in pkgs:
                    entry = pkg_state.get((vid, pkg_lower))
                    if entry is None:
                        needs_fetch = True
                        break
                    cached_mod, cached_val = entry
                    if cached_mod is None or (mod_dt is not None and mod_dt > cached_mod):
                        needs_fetch = True
                        break
                    if stale_limit is not None:
                        if cached_val is None or (now_naive - cached_val).total_seconds() > stale_limit:
                            needs_fetch = True
                            break
            else:
                cached_mod = cached_map.get(vid)
                is_stale = vid in stale_set
                if vid not in cached_map or cached_mod is None or is_stale or (mod_dt is not None and mod_dt > cached_mod):
                    needs_fetch = True

            if needs_fetch:
                ids_to_fetch.append(vid)
            else:
                unchanged_ids.append(vid)

        all_records: List[VulnerabilityRecord] = []
        fetched_count = 0
        hydrate_errors: List[str] = []
        hydrate_errors_by_id: Dict[str, str] = {}

        if ids_to_fetch:
            workers = min(5, len(ids_to_fetch))

            def _fetch_one(vid: str) -> Tuple[str, Optional[dict], Optional[str], Dict[str, str]]:
                rem = (deadline - time.monotonic()) if deadline is not None else None
                if rem is not None and rem <= 0.05:
                    return vid, None, "OSV hydration timeout budget exhausted", discovered_ids[vid][1]
                call_timeout = min(req_timeout, rem) if rem is not None else req_timeout
                vjson, verr = self.get_vuln_by_id(vid, timeout=call_timeout)
                return vid, vjson, verr, discovered_ids[vid][1]

            with ThreadPoolExecutor(max_workers=workers) as ex:
                for vid, vjson, verr, comp_meta in ex.map(_fetch_one, ids_to_fetch):
                    if verr or not vjson:
                        err_text = verr or "Invalid OSV /vulns response"
                        hydrate_errors.append(err_text)
                        hydrate_errors_by_id[vid.upper()] = err_text
                        continue
                    fetched_count += 1
                    all_records.extend(
                        normalize_osv_vuln(
                            vjson,
                            fallback_ecosystem=comp_meta["ecosystem"],
                            fallback_pkg=comp_meta["name"],
                        )
                    )

        for rec in all_records:
            if rec.source_updated_at and (max_source_updated is None or rec.source_updated_at > max_source_updated):
                max_source_updated = rec.source_updated_at

        meta = {
            "batch_queries": batch_requests,
            "vuln_ids_found": len(discovered_ids),
            "discovered_ids": sorted(discovered_ids.keys()),
            "hydrated_ids": fetched_count,
            "unchanged_ids": sorted(unchanged_ids),
            "stale_refreshed_ids": sorted([i for i in ids_to_fetch if i in stale_set]),
            "hydrate_errors_by_id": hydrate_errors_by_id,
            "failed_batch_chunks": failed_batch_chunks,
            "max_source_updated_at": max_source_updated,
        }
        batch_err = last_error or (
            f"Partial OSV hydration failure ({len(hydrate_errors)} failed): {hydrate_errors[0]}"
            if hydrate_errors
            else None
        )
        return all_records, meta, batch_err
