"""GitHub Security Advisory Database (GHSA) GraphQL incremental client."""
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.engine.intelligence.base import VulnerabilityProvider, VulnerabilityRecord
from app.engine.intelligence.http_client import fetch_json_with_retries, parse_upstream_timestamp
from app.engine.intelligence.versioning import canonicalize_ecosystem, clean_verified_fixed_versions

logger = logging.getLogger(__name__)

def _sanitize_error_message(message: str, token: Optional[str]) -> str:
    clean = str(message or "").strip()
    if token and token in clean:
        clean = clean.replace(token, "[REDACTED]")
    return clean


_GHSA_GRAPHQL_QUERY = """
query ($updatedSince: DateTime, $publishedSince: DateTime, $first: Int!, $after: String) {
  securityAdvisories(
    updatedSince: $updatedSince
    publishedSince: $publishedSince
    orderBy: { field: UPDATED_AT, direction: ASC }
    first: $first
    after: $after
  ) {
    pageInfo {
      hasNextPage
      endCursor
    }
    nodes {
      ghsaId
      summary
      description
      severity
      publishedAt
      updatedAt
      withdrawnAt
      cvss {
        score
        vectorString
      }
      identifiers {
        type
        value
      }
      references {
        url
      }
      vulnerabilities(first: 50) {
        nodes {
          package {
            ecosystem
            name
          }
          vulnerableVersionRange
          firstPatchedVersion {
            identifier
          }
          updatedAt
        }
      }
    }
  }
}
"""


def _normalize_ghsa_node(node: dict, fetched_at: Optional[datetime] = None) -> List[VulnerabilityRecord]:
    if not isinstance(node, dict) or not node.get("ghsaId"):
        return []

    ghsa_id = str(node["ghsaId"]).strip()
    identifiers = node.get("identifiers") or []
    aliases: List[str] = []
    cve_id = ""
    for ident in identifiers:
        if not isinstance(ident, dict):
            continue
        val = str(ident.get("value") or "").strip()
        itype = str(ident.get("type") or "").upper()
        if val:
            aliases.append(val)
            if (itype == "CVE" or val.upper().startswith("CVE-")) and not cve_id:
                cve_id = val.upper()
    if not cve_id:
        cve_id = ghsa_id

    cvss_obj = node.get("cvss") or {}
    cvss_score: Optional[float] = None
    if isinstance(cvss_obj, dict) and cvss_obj.get("score") is not None:
        try:
            cvss_score = float(cvss_obj["score"])
        except (TypeError, ValueError):
            cvss_score = None

    severity = str(node.get("severity") or "UNKNOWN").upper()
    if severity == "MODERATE":
        severity = "MEDIUM"

    published_at = parse_upstream_timestamp(node.get("publishedAt"))
    updated_at = parse_upstream_timestamp(node.get("updatedAt"))
    withdrawn_at = parse_upstream_timestamp(node.get("withdrawnAt"))
    advisory_status = "WITHDRAWN" if withdrawn_at is not None else "ACTIVE"
    now_naive = fetched_at or datetime.now(timezone.utc).replace(tzinfo=None)

    references = [
        str(r.get("url")).strip()
        for r in (node.get("references") or [])
        if isinstance(r, dict) and r.get("url")
    ][:10]

    vuln_nodes = ((node.get("vulnerabilities") or {}).get("nodes")) or []
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for vnode in vuln_nodes:
        if not isinstance(vnode, dict):
            continue
        v_upd = parse_upstream_timestamp(vnode.get("updatedAt"))
        if v_upd and (updated_at is None or v_upd > updated_at):
            updated_at = v_upd
        pkg = vnode.get("package") or {}
        eco = canonicalize_ecosystem(pkg.get("ecosystem"))
        pkg_name = str(pkg.get("name") or "").strip()
        if not pkg_name:
            continue
        key = (eco, pkg_name.lower())
        bucket = grouped.setdefault(
            key,
            {
                "ecosystem": eco,
                "package_name": pkg_name,
                "affected_versions": [],
                "fixed_versions": [],
            },
        )
        vrange = vnode.get("vulnerableVersionRange")
        if isinstance(vrange, str) and vrange.strip() and vrange.strip() not in bucket["affected_versions"]:
            bucket["affected_versions"].append(vrange.strip())

        patched_obj = vnode.get("firstPatchedVersion")
        if isinstance(patched_obj, dict) and patched_obj.get("identifier"):
            fx = str(patched_obj["identifier"]).strip()
            if fx and fx not in bucket["fixed_versions"]:
                bucket["fixed_versions"].append(fx)

    records: List[VulnerabilityRecord] = []
    for entry in grouped.values():
        records.append(
            VulnerabilityRecord(
                cve_id=cve_id,
                source_advisory_id=ghsa_id,
                ghsa_id=ghsa_id,
                aliases=aliases,
                ecosystem=entry["ecosystem"],
                package_name=entry["package_name"],
                title=f"GHSA: {str(node.get('summary') or ghsa_id).strip()}",
                description=str(node.get("description") or node.get("summary") or "")[:2000],
                severity=severity,
                cvss_score=cvss_score,
                affected_versions=entry["affected_versions"],
                fixed_versions=clean_verified_fixed_versions(entry["fixed_versions"], ecosystem=entry["ecosystem"]),
                references=references,
                source="ghsa",
                is_kev=False,
                advisory_status=advisory_status,
                exploitability="UNKNOWN",
                published_at=published_at,
                source_updated_at=updated_at,
                last_fetched_at=now_naive,
                last_validated_at=now_naive,
            )
        )
    return records


_GHSA_BY_ID_QUERY = """
query ($ghsaId: String!) {
  securityAdvisory(ghsaId: $ghsaId) {
    ghsaId
    summary
    description
    severity
    publishedAt
    updatedAt
    withdrawnAt
    cvss {
      score
      vectorString
    }
    identifiers {
      type
      value
    }
    references {
      url
    }
    vulnerabilities(first: 50) {
      nodes {
        package {
          ecosystem
          name
        }
        vulnerableVersionRange
        firstPatchedVersion {
          identifier
        }
        updatedAt
      }
    }
  }
}
"""

_GHSA_BY_CVE_QUERY = """
query ($cveValue: String!, $first: Int!) {
  securityAdvisories(identifier: { type: CVE, value: $cveValue }, first: $first) {
    nodes {
      ghsaId
      summary
      description
      severity
      publishedAt
      updatedAt
      withdrawnAt
      cvss {
        score
        vectorString
      }
      identifiers {
        type
        value
      }
      references {
        url
      }
      vulnerabilities(first: 50) {
        nodes {
          package {
            ecosystem
            name
          }
          vulnerableVersionRange
          firstPatchedVersion {
            identifier
          }
          updatedAt
        }
      }
    }
  }
}
"""


def _normalize_ghsa_rest_node(data: dict, fetched_at: Optional[datetime] = None) -> List[VulnerabilityRecord]:
    """Normalize GitHub REST /advisories/{ghsa_id} JSON payload via the canonical GHSA node normalizer."""
    if not isinstance(data, dict) or not data.get("ghsa_id"):
        return []
    raw_vulns = []
    for v in data.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        fp = v.get("first_patched_version")
        fp_node = fp if isinstance(fp, dict) else ({"identifier": str(fp)} if fp else None)
        raw_vulns.append(
            {
                "package": v.get("package") or {},
                "vulnerableVersionRange": v.get("vulnerable_version_range"),
                "firstPatchedVersion": fp_node,
                "updatedAt": v.get("updated_at"),
            }
        )
    refs = []
    for r in data.get("references") or []:
        if isinstance(r, str) and r.strip():
            refs.append({"url": r.strip()})
        elif isinstance(r, dict) and r.get("url"):
            refs.append({"url": str(r["url"]).strip()})
    cvss = data.get("cvss") if isinstance(data.get("cvss"), dict) else {}
    adapted = {
        "ghsaId": data.get("ghsa_id"),
        "summary": data.get("summary"),
        "description": data.get("description"),
        "severity": data.get("severity"),
        "publishedAt": data.get("published_at"),
        "updatedAt": data.get("updated_at"),
        "withdrawnAt": data.get("withdrawn_at"),
        "cvss": cvss,
        "identifiers": data.get("identifiers") or ([{"type": "CVE", "value": data["cve_id"]}] if data.get("cve_id") else []),
        "references": refs,
        "vulnerabilities": {"nodes": raw_vulns},
    }
    return _normalize_ghsa_node(adapted, fetched_at=fetched_at)


class GHSAProvider(VulnerabilityProvider):
    """GitHub Security Advisory Database GraphQL + targeted lookup client."""

    def __init__(
        self,
        graphql_url: Optional[str] = None,
        rest_api_url: Optional[str] = None,
        token: Optional[str] = None,
        timeout: float = 10.0,
    ):
        self.graphql_url = (
            graphql_url or getattr(settings, "GITHUB_GRAPHQL_URL", "https://api.github.com/graphql")
        ).strip()
        self.rest_api_url = (
            rest_api_url or getattr(settings, "GITHUB_REST_API_URL", "https://api.github.com/advisories")
        ).strip().rstrip("/")
        raw_tok = token if token is not None else getattr(settings, "GITHUB_TOKEN", None)
        self.token = raw_tok.strip() if isinstance(raw_tok, str) and raw_tok.strip() else None
        self.timeout = float(timeout or 10.0)

    @property
    def provider_name(self) -> str:
        return "ghsa"

    def is_available(self) -> bool:
        return bool(getattr(settings, "ENABLE_GHSA", True))

    def sync_advisories(
        self,
        *,
        updated_since: Optional[datetime] = None,
        published_since: Optional[datetime] = None,
        first: int = 50,
        max_pages: int = 5,
    ) -> Tuple[List[VulnerabilityRecord], Dict[str, Any], Optional[str]]:
        """Fetch incremental security advisories from GitHub GraphQL API with cursor pagination."""
        if not self.is_available():
            return [], {"pages_fetched": 0, "max_updated_at": None, "next_cursor": None}, "GHSA provider disabled"

        if not self.token:
            return (
                [],
                {"pages_fetched": 0, "max_updated_at": updated_since, "next_cursor": None},
                "SCS_GITHUB_TOKEN is not configured for GitHub GraphQL Security Advisories API.",
            )

        since_dt = updated_since or (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24))
        since_iso = since_dt.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
        pub_iso = (
            published_since.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
            if published_since
            else None
        )

        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }

        records: List[VulnerabilityRecord] = []
        cursor: Optional[str] = None
        pages_fetched = 0
        max_updated: Optional[datetime] = updated_since

        while pages_fetched < max(1, max_pages):
            variables: Dict[str, Any] = {
                "updatedSince": since_iso,
                "first": min(max(int(first), 1), 100),
                "after": cursor,
            }
            if pub_iso:
                variables["publishedSince"] = pub_iso

            data, err, _ = fetch_json_with_retries(
                "POST",
                self.graphql_url,
                json_body={"query": _GHSA_GRAPHQL_QUERY, "variables": variables},
                headers=headers,
                timeout_seconds=self.timeout,
                max_retries=2,
                backoff_seconds=0.3,
            )
            if err or not isinstance(data, dict):
                return records, {
                    "pages_fetched": pages_fetched,
                    "max_updated_at": max_updated,
                    "next_cursor": cursor,
                }, _sanitize_error_message(err or "Invalid GitHub GraphQL response", self.token)

            if data.get("errors"):
                err_msg = _sanitize_error_message(str(data["errors"][0].get("message", "GitHub GraphQL error")), self.token)
                return records, {
                    "pages_fetched": pages_fetched,
                    "max_updated_at": max_updated,
                    "next_cursor": cursor,
                }, f"GitHub GraphQL error: {err_msg}"

            sec_adv = ((data.get("data") or {}).get("securityAdvisories")) or {}
            nodes = sec_adv.get("nodes") or []
            pages_fetched += 1

            for node in nodes:
                parsed = _normalize_ghsa_node(node)
                for rec in parsed:
                    records.append(rec)
                    if rec.source_updated_at and (max_updated is None or rec.source_updated_at > max_updated):
                        max_updated = rec.source_updated_at

            page_info = sec_adv.get("pageInfo") or {}
            if not page_info.get("hasNextPage") or not page_info.get("endCursor"):
                cursor = None
                break
            cursor = str(page_info["endCursor"])

        return records, {
            "pages_fetched": pages_fetched,
            "max_updated_at": max_updated,
            "next_cursor": cursor,
        }, None

    def fetch_by_ghsa_id(
        self,
        ghsa_id: str,
        timeout: Optional[float] = None,
    ) -> Tuple[List[VulnerabilityRecord], bool, Optional[str]]:
        """Targeted GHSA fetch by advisory ID (never advances/resets global cursor). Returns (records, found, error)."""
        if not self.is_available():
            return [], False, "GHSA provider disabled"
        clean_raw = (ghsa_id or "").strip()
        clean_id = f"GHSA-{clean_raw[5:].lower()}" if clean_raw.upper().startswith("GHSA-") else clean_raw
        if not clean_id:
            return [], False, "Empty GHSA identifier"

        req_timeout = float(timeout or self.timeout)
        if self.token:
            headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
            data, err, status = fetch_json_with_retries(
                "POST",
                self.graphql_url,
                json_body={"query": _GHSA_BY_ID_QUERY, "variables": {"ghsaId": clean_id}},
                headers=headers,
                timeout_seconds=req_timeout,
                total_timeout_budget=req_timeout,
                max_retries=1,
                backoff_seconds=0.25,
            )
            if err or not isinstance(data, dict):
                return [], False, _sanitize_error_message(err or "Invalid GitHub GraphQL response", self.token)
            if data.get("errors"):
                err_obj = data["errors"][0] if isinstance(data["errors"][0], dict) else {}
                err_type = str(err_obj.get("type") or "").upper()
                err_msg = _sanitize_error_message(str(err_obj.get("message", "GitHub GraphQL error")), self.token)
                prefix = "GitHub GraphQL rate limited" if err_type == "RATE_LIMITED" else "GitHub GraphQL error"
                return [], False, f"{prefix}: {err_msg}"
            gql_data = data.get("data")
            if not isinstance(gql_data, dict) or "securityAdvisory" not in gql_data:
                return [], False, "Malformed GitHub GraphQL response (missing securityAdvisory container)"
            node = gql_data.get("securityAdvisory")
            if node is None:
                return [], False, None
            if not isinstance(node, dict) or not node.get("ghsaId"):
                return [], False, "Malformed GitHub GraphQL securityAdvisory payload"
            return _normalize_ghsa_node(node), True, None

        # Public REST fallback when SCS_GITHUB_TOKEN is not configured
        data, err, status = fetch_json_with_retries(
            "GET",
            f"{self.rest_api_url}/{clean_id}",
            headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
            timeout_seconds=req_timeout,
            total_timeout_budget=req_timeout,
            max_retries=1,
            backoff_seconds=0.25,
        )
        if status == 404:
            return [], False, None
        if err or not isinstance(data, dict):
            return [], False, err or "Invalid GitHub REST advisory response"
        if not isinstance(data.get("ghsa_id"), str) or not data["ghsa_id"].strip():
            return [], False, "Malformed GitHub REST advisory response (missing ghsa_id)"
        if data.get("vulnerabilities") is not None and not isinstance(data.get("vulnerabilities"), list):
            return [], False, "Malformed GitHub REST advisory response (invalid vulnerabilities)"
        recs = _normalize_ghsa_rest_node(data)
        return recs, bool(recs), None

    def fetch_by_cve_id(
        self,
        cve_id: str,
        timeout: Optional[float] = None,
    ) -> Tuple[List[VulnerabilityRecord], bool, Optional[str]]:
        """Targeted GHSA fetch by CVE identifier (never modifies global cursor). Returns (records, found, error)."""
        if not self.is_available():
            return [], False, "GHSA provider disabled"
        clean_cve = (cve_id or "").strip().upper()
        if not clean_cve.startswith("CVE-"):
            return [], False, "Invalid CVE identifier"

        req_timeout = float(timeout or self.timeout)
        if self.token:
            headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
            data, err, status = fetch_json_with_retries(
                "POST",
                self.graphql_url,
                json_body={"query": _GHSA_BY_CVE_QUERY, "variables": {"cveValue": clean_cve, "first": 10}},
                headers=headers,
                timeout_seconds=req_timeout,
                total_timeout_budget=req_timeout,
                max_retries=1,
                backoff_seconds=0.25,
            )
            if err or not isinstance(data, dict):
                return [], False, _sanitize_error_message(err or "Invalid GitHub GraphQL response", self.token)
            if data.get("errors"):
                err_obj = data["errors"][0] if isinstance(data["errors"][0], dict) else {}
                err_type = str(err_obj.get("type") or "").upper()
                err_msg = _sanitize_error_message(str(err_obj.get("message", "GitHub GraphQL error")), self.token)
                prefix = "GitHub GraphQL rate limited" if err_type == "RATE_LIMITED" else "GitHub GraphQL error"
                return [], False, f"{prefix}: {err_msg}"
            gql_data = data.get("data")
            if not isinstance(gql_data, dict) or not isinstance(gql_data.get("securityAdvisories"), dict):
                return [], False, "Malformed GitHub GraphQL response (missing securityAdvisories container)"
            nodes = gql_data["securityAdvisories"].get("nodes")
            if nodes is None or not isinstance(nodes, list):
                return [], False, "Malformed GitHub GraphQL securityAdvisories nodes list"
            if not nodes:
                return [], False, None
            recs: List[VulnerabilityRecord] = []
            for node in nodes:
                if not isinstance(node, dict) or not node.get("ghsaId"):
                    return [], False, "Malformed GitHub GraphQL advisory node"
                recs.extend(_normalize_ghsa_node(node))
            return recs, bool(recs), None

        data, err, status = fetch_json_with_retries(
            "GET",
            self.rest_api_url,
            params={"cve_id": clean_cve, "per_page": 10},
            headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
            timeout_seconds=req_timeout,
            total_timeout_budget=req_timeout,
            max_retries=1,
            backoff_seconds=0.25,
        )
        if status == 404:
            return [], False, None
        if err or not isinstance(data, list):
            return [], False, err or "Invalid GitHub REST advisory list response"
        if not data:
            return [], False, None
        recs = []
        for item in data:
            if not isinstance(item, dict) or not isinstance(item.get("ghsa_id"), str) or not item["ghsa_id"].strip():
                return [], False, "Malformed GitHub REST advisory list item (missing ghsa_id)"
            recs.extend(_normalize_ghsa_rest_node(item))
        return recs, bool(recs), None

    def query_targeted(
        self,
        targets: List[Dict[str, Optional[str]]],
        *,
        timeout_budget: Optional[float] = None,
    ) -> Tuple[List[VulnerabilityRecord], Dict[str, str], Dict[str, str]]:
        """Concurrently fetch targeted GHSA records by ghsa_id or cve_id within strict timeout & rate-limit bounds."""
        if not self.is_available() or not targets:
            return [], {}, {}

        # Deduplicate lookup tasks preferring canonical GHSA-... casing for upstream APIs & uppercase keys for cache
        work: Dict[str, Tuple[str, str]] = {}
        for item in targets:
            raw_gid = (item.get("ghsa_id") or "").strip()
            cid = (item.get("cve_id") or "").strip().upper()
            if raw_gid.upper().startswith("GHSA-"):
                canon_gid = f"GHSA-{raw_gid[5:].lower()}"
                work[raw_gid.upper()] = ("ghsa", canon_gid)
            elif cid.startswith("CVE-"):
                work[cid] = ("cve", cid)

        if not work:
            return [], {}, {}

        req_timeout = min(self.timeout, float(timeout_budget)) if timeout_budget else self.timeout
        deadline = (
            time.monotonic() + float(timeout_budget)
            if (timeout_budget is not None and float(timeout_budget) > 0)
            else None
        )
        records: List[VulnerabilityRecord] = []
        status_by_id: Dict[str, str] = {}
        errors_by_id: Dict[str, str] = {}
        halt_lock = threading.Lock()
        halt_reason: Dict[str, Optional[str]] = {"msg": None}

        def _run_one(entry: Tuple[str, Tuple[str, str]]) -> Tuple[str, List[VulnerabilityRecord], bool, Optional[str]]:
            key_id, (kind, lookup_val) = entry
            with halt_lock:
                if halt_reason["msg"]:
                    return key_id, [], False, halt_reason["msg"]
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0.05:
                    reason = "GHSA targeted lookup budget exhausted"
                    with halt_lock:
                        halt_reason["msg"] = halt_reason["msg"] or reason
                    return key_id, [], False, reason
                call_timeout = min(req_timeout, rem)
            else:
                call_timeout = req_timeout

            if kind == "ghsa":
                recs, found, err = self.fetch_by_ghsa_id(lookup_val, timeout=call_timeout)
            else:
                recs, found, err = self.fetch_by_cve_id(lookup_val, timeout=call_timeout)
            if err and any(tok in err.lower() for tok in ("rate limited", "http 429", "http 401", "authentication", "permission")):
                with halt_lock:
                    halt_reason["msg"] = halt_reason["msg"] or err
            return key_id, recs, found, err

        workers = min(4, len(work))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for key_id, recs, found, err in ex.map(_run_one, work.items()):
                if err:
                    status_by_id[key_id] = "ERROR"
                    errors_by_id[key_id] = err
                elif found and recs:
                    status_by_id[key_id] = "FOUND"
                    records.extend(recs)
                else:
                    status_by_id[key_id] = "NOT_FOUND"

        return records, status_by_id, errors_by_id

    def get_vulnerabilities(self, ecosystem: str, name: str, version: str) -> list[VulnerabilityRecord]:
        """Lookup active synced GHSA advisories from local DB cache (no blocking GraphQL scan loop)."""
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
                sources=["ghsa"],
                include_inactive=False,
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
                        ghsa_id=adv.ghsa_id,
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
                        source="ghsa",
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
            logger.debug("GHSA cache lookup failed for %s: %s", name, exc)
            return []
        finally:
            db.close()
