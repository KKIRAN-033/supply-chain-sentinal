"""
Deterministic cross-source advisory revision & conflict reconciliation.

Responsibilities:
- Cluster advisories representing the same vulnerability across aliases (CVE, GHSA, OSV, aliases).
- Enforce upstream revision precedence using source_updated_at (never letting stale mirrors
  or old revisions merge fixed versions into current authoritative recommendations).
- Keep local fixtures strictly as fallback evidence when upstream feeds have no record
  (including withdrawn/rejected upstream advisories).
- Preserve full provenance, superseded revisions, and genuine cross-source conflicts/uncertainty
  without inventing or arbitrarily selecting unverified fixed versions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.engine.intelligence.base import VulnerabilityRecord
from app.engine.intelligence.versioning import (
    clean_verified_fixed_versions,
    compare_versions,
    is_version_affected,
)


def _norm_dt(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.replace(tzinfo=None)
    return dt


def _severity_rank(sev: str) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get((sev or "").upper(), 0)


def _record_freshness_key(rec: VulnerabilityRecord) -> Tuple[int, datetime, datetime, datetime, int]:
    """Ordering tuple for sorting revisions within the SAME upstream feed (naive UTC normalized)."""
    src_upd = _norm_dt(rec.source_updated_at)
    fetched = _norm_dt(rec.last_fetched_at)
    pub = _norm_dt(rec.published_at)
    # Priority among distinct authoritative records when selecting primary display summary only
    direct_bonus = {"cve_cna": 5, "ghsa": 4, "nvd": 3, "osv": 2, "cisa_kev": 1}.get((rec.source or "").lower(), 0)
    epoch = datetime(1970, 1, 1)
    return (
        1 if src_upd is not None else 0,
        src_upd or epoch,
        fetched or epoch,
        pub or epoch,
        direct_bonus,
    )


def _advisory_tokens(rec: VulnerabilityRecord) -> List[str]:
    """Collect normalized cross-feed identifiers used to cluster equivalent advisories."""
    tokens: List[str] = []
    for raw in [rec.cve_id, rec.ghsa_id, rec.osv_id, rec.source_advisory_id, *(rec.aliases or [])]:
        if raw and isinstance(raw, str):
            norm = raw.strip().upper()
            if norm and norm not in tokens:
                tokens.append(norm)
    return tokens


def _revision_identity_key(rec: VulnerabilityRecord) -> Tuple[str, str]:
    """
    Identify revisions strictly within the SAME upstream source feed and advisory ID.

    Never collapses distinct upstream authorities (e.g., osv, ghsa, nvd, cve_cna) into one
    bucket, because independent feeds maintain separate revision timelines and update timestamps.
    """
    src = (rec.source or "").strip().lower()
    adv_id = (rec.source_advisory_id or rec.cve_id or rec.ghsa_id or rec.osv_id or "").strip().upper()
    return (src, adv_id or (rec.title or "").strip().upper())


def _snapshot_record(rec: VulnerabilityRecord, reason: str, ecosystem: str) -> Dict[str, Any]:
    return {
        "source": rec.source,
        "source_advisory_id": rec.source_advisory_id,
        "advisory_status": (rec.advisory_status or "ACTIVE").upper(),
        "severity": rec.severity or "UNKNOWN",
        "cvss_score": rec.cvss_score,
        "affected_versions": list(rec.affected_versions or []),
        "affected_ranges": list(rec.affected_ranges or []),
        "fixed_versions": clean_verified_fixed_versions(rec.fixed_versions, ecosystem=ecosystem),
        "source_updated_at": rec.source_updated_at.isoformat() if rec.source_updated_at else None,
        "last_fetched_at": rec.last_fetched_at.isoformat() if rec.last_fetched_at else None,
        "superseded_reason": reason,
    }


_RANGE_EXPR_MARKERS = ("<", ">", "=", "~", "^")


def _extract_range_expressions(affected_versions: List[str]) -> List[str]:
    return [
        v.strip()
        for v in (affected_versions or [])
        if isinstance(v, str) and any(m in v for m in _RANGE_EXPR_MARKERS)
    ]


def _has_range_bounds(
    affected_ranges: List[Dict[str, Any]],
    affected_versions: Optional[List[str]] = None,
) -> bool:
    for r in affected_ranges or []:
        if not isinstance(r, dict):
            continue
        if str(r.get("type") or "").strip().upper() == "GIT":
            continue
        if isinstance(r.get("events"), list) and len(r["events"]) > 0:
            return True
        if r.get("fixed") or r.get("last_affected") or r.get("introduced") or r.get("range"):
            return True
    return bool(_extract_range_expressions(affected_versions or []))


def _is_version_satisfied_for_record(
    candidate: str,
    rec: VulnerabilityRecord,
    rec_fixed: List[str],
    ecosystem: str,
) -> Tuple[bool, str]:
    """
    Verify candidate version deterministically against a single authoritative source record.
    Unlike permissive fallbacks, this strictly requires range proof when affected_ranges or range
    expressions exist, and never validates by version string alone without range constraints.
    """
    range_exprs = _extract_range_expressions(rec.affected_versions or [])
    effective_ranges: List[Any] = list(rec.affected_ranges or []) or range_exprs

    if effective_ranges and _has_range_bounds(rec.affected_ranges, rec.affected_versions):
        affected = is_version_affected(candidate, effective_ranges, ecosystem=ecosystem)
        if affected is True:
            return False, f"{rec.source} ({rec.source_advisory_id}) still reports {candidate} inside affected_ranges"
        if affected is False:
            # If the source also declared a fixed_version higher than candidate while ranges omit the upper bound, reject.
            if rec_fixed:
                for fv in rec_fixed:
                    cmp_val = compare_versions(candidate, fv, ecosystem=ecosystem)
                    if cmp_val is not None and cmp_val < 0:
                        all_gte = any(
                            (compare_versions(candidate, branch_fv, ecosystem=ecosystem) or -1) >= 0
                            for branch_fv in rec_fixed
                        )
                        if not all_gte:
                            return False, f"{rec.source} ({rec.source_advisory_id}) requires >= {rec_fixed[0]}"
            return True, "outside affected_ranges"
        return False, f"{rec.source} ({rec.source_advisory_id}) affected_ranges inconclusive for {candidate}"

    if rec.affected_versions and candidate in rec.affected_versions:
        return False, f"{rec.source} ({rec.source_advisory_id}) lists {candidate} in affected_versions"

    return False, f"{rec.source} ({rec.source_advisory_id}) lacks verifiable affected_ranges bounds"


def _evaluate_conflict_and_fixes(
    active_records: List[VulnerabilityRecord],
    ecosystem: str,
) -> Tuple[List[str], Dict[str, Any], List[str]]:
    """
    Reconcile fixed_versions across active authoritative records.
    Preserves cross-source disagreements, never merges stale revisions, and only keeps
    fixed versions verified across all sources' constraints (otherwise returns [] + unresolved conflict).
    """
    per_source_fixed: Dict[str, List[str]] = {}
    per_source_affected: Dict[str, List[str]] = {}
    per_source_ranges: Dict[str, List[Dict[str, Any]]] = {}
    all_cleaned_candidates: List[str] = []

    for rec in active_records:
        label = f"{rec.source}:{rec.source_advisory_id}" if rec.source in per_source_fixed else rec.source
        # Aggregate per distinct source feed (and distinguish distinct IDs from same feed if multiple)
        fixed_list = clean_verified_fixed_versions(rec.fixed_versions, ecosystem=ecosystem)
        per_source_fixed[label] = fixed_list
        per_source_affected[label] = list(rec.affected_versions or [])
        per_source_ranges[label] = list(rec.affected_ranges or [])
        for fv in fixed_list:
            if fv not in all_cleaned_candidates:
                all_cleaned_candidates.append(fv)

    distinct_non_empty_sets = {
        tuple(v) for v in per_source_fixed.values() if v
    }
    uncertainty_notes: List[str] = []

    # Check if two+ sources provide different non-empty fixed-version sets
    if len(distinct_non_empty_sets) > 1:
        # Evaluate which candidates provably satisfy EVERY active source that has either fixed_versions or affected_ranges
        sources_to_satisfy = [
            (rec, clean_verified_fixed_versions(rec.fixed_versions, ecosystem=ecosystem))
            for rec in active_records
            if rec.fixed_versions or _has_range_bounds(rec.affected_ranges, rec.affected_versions) or rec.affected_versions
        ]
        mutually_safe: List[str] = []
        rejection_reasons: List[str] = []

        # Only test intersection satisfaction if every source with a fixed claim also provides verifiable range bounds
        all_fixed_sources_have_ranges = all(
            _has_range_bounds(rec.affected_ranges, rec.affected_versions)
            for rec, rec_fv in sources_to_satisfy
            if rec_fv
        )

        if all_fixed_sources_have_ranges and sources_to_satisfy:
            for cand in all_cleaned_candidates:
                ok_all = True
                for rec, rec_fv in sources_to_satisfy:
                    # Sources without fixed_versions only constrain if they explicitly report affected_ranges or affected_versions
                    if not rec_fv and not _has_range_bounds(rec.affected_ranges, rec.affected_versions) and not rec.affected_versions:
                        continue
                    ok_one, reason = _is_version_satisfied_for_record(cand, rec, rec_fv, ecosystem=ecosystem)
                    if not ok_one:
                        ok_all = False
                        rejection_reasons.append(reason)
                        break
                if ok_all:
                    mutually_safe.append(cand)

        if mutually_safe:
            # Sort mutually safe versions so primary/minimal safe target stays deterministic
            mutually_safe = clean_verified_fixed_versions(mutually_safe, ecosystem=ecosystem)
            source_summary = "; ".join(f"{src} -> {', '.join(fvs)}" for src, fvs in per_source_fixed.items() if fvs)
            uncertainty_notes.append(
                f"Cross-source fixed-version disagreement ({source_summary}); reconciled to {mutually_safe[0]} which satisfies all explicit upstream affected-range constraints."
            )
            conflict = {
                "has_conflict": True,
                "resolution": "ALL_CONSTRAINTS_SATISFIED",
                "fixed_versions_by_source": per_source_fixed,
                "affected_versions_by_source": per_source_affected,
                "reconciled_fixed_versions": mutually_safe,
                "details": uncertainty_notes[-1],
            }
            return mutually_safe, conflict, uncertainty_notes

        # Cannot prove any single candidate resolves all conflicting sources -> fail closed (None / [])
        source_summary = "; ".join(f"{src} -> {', '.join(fvs) or 'unspecified'}" for src, fvs in per_source_fixed.items())
        uncertainty_notes.append(
            f"Unresolved cross-source advisory conflict ({source_summary}); no verified single fixed version satisfies all source constraints without ambiguity."
        )
        conflict = {
            "has_conflict": True,
            "resolution": "UNRESOLVED_CONFLICT",
            "fixed_versions_by_source": per_source_fixed,
            "affected_versions_by_source": per_source_affected,
            "reconciled_fixed_versions": [],
            "details": uncertainty_notes[-1],
            "constraint_check_notes": rejection_reasons[:5],
        }
        return [], conflict, uncertainty_notes

    # No multi-source fixed-version disagreement, OR check whether another source's affected_ranges invalidates the only fix
    if len(distinct_non_empty_sets) == 1 and len(active_records) > 1:
        sole_candidates = list(next(iter(distinct_non_empty_sets)))
        surviving: List[str] = []
        contradictions: List[str] = []
        for cand in sole_candidates:
            blocked = False
            for rec in active_records:
                effective = rec.affected_ranges or _extract_range_expressions(rec.affected_versions or [])
                if effective and _has_range_bounds(rec.affected_ranges, rec.affected_versions):
                    if is_version_affected(cand, effective, ecosystem=ecosystem) is True:
                        blocked = True
                        contradictions.append(
                            f"Candidate {cand} remains inside affected_ranges reported by {rec.source} ({rec.source_advisory_id})."
                        )
                        break
                elif rec.affected_versions and cand in rec.affected_versions:
                    blocked = True
                    contradictions.append(
                        f"Candidate {cand} is listed in affected_versions by {rec.source} ({rec.source_advisory_id})."
                    )
                    break
            if not blocked:
                surviving.append(cand)
        if contradictions and not surviving:
            uncertainty_notes.extend(contradictions)
            conflict = {
                "has_conflict": True,
                "resolution": "UNRESOLVED_CONFLICT",
                "fixed_versions_by_source": per_source_fixed,
                "affected_versions_by_source": per_source_affected,
                "reconciled_fixed_versions": [],
                "details": contradictions[0],
            }
            return [], conflict, uncertainty_notes
        if contradictions:
            uncertainty_notes.extend(contradictions)
            conflict = {
                "has_conflict": True,
                "resolution": "ALL_CONSTRAINTS_SATISFIED",
                "fixed_versions_by_source": per_source_fixed,
                "affected_versions_by_source": per_source_affected,
                "reconciled_fixed_versions": surviving,
                "details": contradictions[0],
            }
            return surviving, conflict, uncertainty_notes

    return all_cleaned_candidates, {
        "has_conflict": False,
        "status": "NO_CONFLICT_CONFIRMED",
        "fixed_versions_by_source": per_source_fixed,
        "affected_versions_by_source": per_source_affected,
    }, uncertainty_notes


def _evaluate_source_coverage(
    *,
    cluster_tokens: List[str],
    upstream_records: List[VulnerabilityRecord],
    active_records: List[VulnerabilityRecord],
    using_local_fallback: bool,
    expected_sources_config: Optional[Dict[str, bool]] = None,
    targeted_status_by_key: Optional[Dict[Tuple[str, str], str]] = None,
    targeted_errors_by_key: Optional[Dict[Tuple[str, str], str]] = None,
    targeted_validation_by_key: Optional[Dict[Tuple[str, str], Dict[str, Any]]] = None,
    checked_batch_sources: Optional[set[str]] = None,
    live_source_errors: Optional[Dict[str, str]] = None,
    cache_max_age_seconds: Optional[int] = None,
    now_dt: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Assess whether all applicable configured authoritative sources were actually validated cleanly."""
    cfg = expected_sources_config if expected_sources_config is not None else {
        "osv": bool(getattr(settings, "ENABLE_OSV", True)),
        "ghsa": bool(getattr(settings, "ENABLE_GHSA", True)),
        "nvd": bool(getattr(settings, "ENABLE_NVD", True)),
        "cve_cna": bool(getattr(settings, "ENABLE_CVE_CNA", True)),
    }
    has_cve = any(tok.startswith("CVE-") for tok in cluster_tokens)
    targeted_map = targeted_status_by_key or {}
    t_err_map = targeted_errors_by_key or {}
    t_val_map = targeted_validation_by_key or {}
    batch_checked = {s.lower() for s in (checked_batch_sources or set())}
    batch_errors = {k.lower(): v for k, v in (live_source_errors or {}).items()}
    ttl_cfg = max(0, int(cache_max_age_seconds if cache_max_age_seconds is not None else (getattr(settings, "TARGETED_REFRESH_TTL_SECONDS", 900) or 900)))
    osv_stale_limit = max(ttl_cfg, int(getattr(settings, "INTELLIGENCE_MAX_STALE_SECONDS", 3600) or 3600))
    now_naive = _norm_dt(now_dt) or datetime.now(timezone.utc).replace(tzinfo=None)

    expected_sources: List[str] = []
    disabled_sources: List[str] = []
    for src_name in ("osv", "ghsa", "nvd", "cve_cna"):
        applicable = True if src_name in ("osv", "ghsa") else has_cve
        if not applicable:
            continue
        if cfg.get(src_name, True):
            expected_sources.append(src_name)
        else:
            disabled_sources.append(src_name)

    present_sources = sorted({(r.source or "").lower() for r in upstream_records if r.source})
    active_sources = sorted({(r.source or "").lower() for r in active_records if r.source})
    checked_sources: List[str] = []
    live_validated_sources: List[str] = []
    cached_sources: List[str] = []
    stale_cache_sources: List[str] = []
    missing_sources: List[str] = []
    source_check_states: Dict[str, str] = {}
    source_validation: Dict[str, Dict[str, Any]] = {}
    error_sources: Dict[str, str] = {}

    def _max_record_val_ts(src_name: str) -> Optional[datetime]:
        best_ts: Optional[datetime] = None
        for rec in upstream_records:
            if (rec.source or "").lower() != src_name:
                continue
            cand = _norm_dt(rec.last_validated_at) or _norm_dt(rec.last_fetched_at)
            if cand is not None and (best_ts is None or cand > best_ts):
                best_ts = cand
        return best_ts

    for src in expected_sources:
        has_record = src in present_sources
        matched_statuses = [
            targeted_map[(src, tok)]
            for tok in cluster_tokens
            if (src, tok) in targeted_map
        ]
        matched_errs = [
            t_err_map[(src, tok)]
            for tok in cluster_tokens
            if (src, tok) in t_err_map
        ]
        matched_vals = [
            t_val_map[(src, tok)]
            for tok in cluster_tokens
            if (src, tok) in t_val_map
        ]

        # Rule 1: Any live or cached-cooldown error disqualifies coverage confirmation — even when an old cached row exists
        has_error = ("ERROR" in matched_statuses) or bool(matched_errs) or bool(batch_errors.get(src))
        if has_error:
            err_msg = matched_errs[0] if matched_errs else batch_errors.get(src, "Upstream lookup failed")
            missing_sources.append(src)
            error_sources[src] = err_msg
            latest_ts = _max_record_val_ts(src)
            age_s = max(0.0, (now_naive - latest_ts).total_seconds()) if latest_ts else None
            if has_record:
                stale_cache_sources.append(src)
                state_lbl = "ERROR_CACHED" if (age_s is not None and age_s <= ttl_cfg) else "ERROR_STALE_CACHE"
                source_check_states[src] = state_lbl
                source_validation[src] = {
                    "state": state_lbl,
                    "validation_mode": "stale_cache_on_error",
                    "within_ttl": False,
                    "stale_cache_present": True,
                    "last_validated_at": latest_ts.isoformat() if latest_ts else None,
                    "age_seconds": round(age_s, 2) if age_s is not None else None,
                    "error": err_msg,
                }
            else:
                source_check_states[src] = "ERROR"
                source_validation[src] = {
                    "state": "ERROR",
                    "validation_mode": "error",
                    "within_ttl": False,
                    "stale_cache_present": False,
                    "last_validated_at": None,
                    "age_seconds": None,
                    "error": err_msg,
                }
            continue

        # Rule 2: OSV batch source (without error)
        if src == "osv":
            if "osv" in batch_checked:
                checked_sources.append("osv")
                live_validated_sources.append("osv")
                state_lbl = "LIVE_FOUND" if has_record else "LIVE_NOT_FOUND"
                source_check_states["osv"] = state_lbl
                source_validation["osv"] = {
                    "state": state_lbl,
                    "validation_mode": "live",
                    "within_ttl": True,
                    "stale_cache_present": False,
                    "last_validated_at": now_naive.isoformat(),
                    "age_seconds": 0.0,
                    "error": None,
                }
            elif has_record:
                latest_ts = _max_record_val_ts("osv")
                age_s = max(0.0, (now_naive - latest_ts).total_seconds()) if latest_ts else None
                if age_s is not None and age_s <= osv_stale_limit:
                    checked_sources.append("osv")
                    cached_sources.append("osv")
                    source_check_states["osv"] = "CACHED_FOUND"
                    source_validation["osv"] = {
                        "state": "CACHED_FOUND",
                        "validation_mode": "cache",
                        "within_ttl": True,
                        "stale_cache_present": False,
                        "last_validated_at": latest_ts.isoformat(),
                        "age_seconds": round(age_s, 2),
                        "error": None,
                    }
                else:
                    missing_sources.append("osv")
                    stale_cache_sources.append("osv")
                    source_check_states["osv"] = "STALE_UNVALIDATED"
                    source_validation["osv"] = {
                        "state": "STALE_UNVALIDATED",
                        "validation_mode": "stale_cache",
                        "within_ttl": False,
                        "stale_cache_present": True,
                        "last_validated_at": latest_ts.isoformat() if latest_ts else None,
                        "age_seconds": round(age_s, 2) if age_s is not None else None,
                        "error": None,
                    }
            else:
                missing_sources.append("osv")
                source_check_states["osv"] = "UNCHECKED"
                source_validation["osv"] = {
                    "state": "UNCHECKED",
                    "validation_mode": "unchecked",
                    "within_ttl": False,
                    "stale_cache_present": False,
                    "last_validated_at": None,
                    "age_seconds": None,
                    "error": None,
                }
            continue

        # Rule 3: Targeted sources (ghsa, nvd, cve_cna) without error
        confirmed_tokens = ("FOUND", "NOT_FOUND", "LIVE_FOUND", "LIVE_NOT_FOUND", "CACHED_FOUND", "CACHED_NOT_FOUND")
        if any(st in confirmed_tokens for st in matched_statuses):
            found_flag = has_record or any(st in ("FOUND", "LIVE_FOUND", "CACHED_FOUND") for st in matched_statuses)
            live_modes = [v for v in matched_vals if v.get("mode") == "live"]
            cache_modes = [v for v in matched_vals if v.get("mode") == "cache"]

            if live_modes or not cache_modes:
                checked_sources.append(src)
                live_validated_sources.append(src)
                state_lbl = "LIVE_FOUND" if found_flag else "LIVE_NOT_FOUND"
                val_ts = (live_modes[0].get("last_checked_at") if live_modes else None) or now_naive.isoformat()
                source_check_states[src] = state_lbl
                source_validation[src] = {
                    "state": state_lbl,
                    "validation_mode": "live",
                    "within_ttl": True,
                    "stale_cache_present": False,
                    "last_validated_at": val_ts,
                    "age_seconds": 0.0,
                    "error": None,
                }
            else:
                v0 = cache_modes[0]
                checked_sources.append(src)
                cached_sources.append(src)
                state_lbl = "CACHED_FOUND" if found_flag else "CACHED_NOT_FOUND"
                source_check_states[src] = state_lbl
                source_validation[src] = {
                    "state": state_lbl,
                    "validation_mode": "cache",
                    "within_ttl": True,
                    "stale_cache_present": False,
                    "last_validated_at": v0.get("last_checked_at"),
                    "age_seconds": v0.get("age_seconds"),
                    "error": None,
                }
        elif has_record:
            # No targeted check status exists (e.g. skipped by max_items cap or direct caller): enforce cache TTL
            latest_ts = _max_record_val_ts(src)
            age_s = max(0.0, (now_naive - latest_ts).total_seconds()) if latest_ts else None
            if age_s is not None and age_s <= ttl_cfg:
                checked_sources.append(src)
                cached_sources.append(src)
                source_check_states[src] = "CACHED_FOUND"
                source_validation[src] = {
                    "state": "CACHED_FOUND",
                    "validation_mode": "cache",
                    "within_ttl": True,
                    "stale_cache_present": False,
                    "last_validated_at": latest_ts.isoformat(),
                    "age_seconds": round(age_s, 2),
                    "error": None,
                }
            else:
                missing_sources.append(src)
                stale_cache_sources.append(src)
                source_check_states[src] = "STALE_UNVALIDATED"
                source_validation[src] = {
                    "state": "STALE_UNVALIDATED",
                    "validation_mode": "stale_cache",
                    "within_ttl": False,
                    "stale_cache_present": True,
                    "last_validated_at": latest_ts.isoformat() if latest_ts else None,
                    "age_seconds": round(age_s, 2) if age_s is not None else None,
                    "error": None,
                }
        else:
            missing_sources.append(src)
            source_check_states[src] = "UNCHECKED"
            source_validation[src] = {
                "state": "UNCHECKED",
                "validation_mode": "unchecked",
                "within_ttl": False,
                "stale_cache_present": False,
                "last_validated_at": None,
                "age_seconds": None,
                "error": None,
            }

    coverage_complete = bool(expected_sources) and (len(missing_sources) == 0) and (not using_local_fallback)
    return {
        "coverage_status": "COMPLETE" if coverage_complete else "INCOMPLETE_SOURCE_COVERAGE",
        "coverage_complete": coverage_complete,
        "expected_sources": expected_sources,
        "present_sources": active_sources,
        "checked_sources": checked_sources,
        "live_validated_sources": live_validated_sources,
        "cached_sources": cached_sources,
        "stale_cache_sources": stale_cache_sources,
        "missing_sources": missing_sources,
        "disabled_sources": disabled_sources,
        "source_check_states": source_check_states,
        "source_validation": source_validation,
        "error_sources": error_sources,
    }


@dataclass
class ReconciledAdvisory:
    """Reconciled vulnerability record with full cross-source provenance, coverage, and conflict visibility."""

    record: VulnerabilityRecord
    authoritative_sources: List[str] = field(default_factory=list)
    source_records: List[Dict[str, Any]] = field(default_factory=list)
    superseded_revisions: List[Dict[str, Any]] = field(default_factory=list)
    source_conflict: Dict[str, Any] = field(default_factory=lambda: {"has_conflict": None, "status": "INCOMPLETE_SOURCE_COVERAGE"})
    source_coverage: Dict[str, Any] = field(default_factory=dict)
    uncertainty: List[str] = field(default_factory=list)
    using_local_fallback: bool = False


def reconcile_component_advisories(
    candidates: List[VulnerabilityRecord],
    *,
    ecosystem: str,
    package_version: str = "",
    expected_sources_config: Optional[Dict[str, bool]] = None,
    targeted_status_by_key: Optional[Dict[Tuple[str, str], str]] = None,
    targeted_errors_by_key: Optional[Dict[Tuple[str, str], str]] = None,
    targeted_validation_by_key: Optional[Dict[Tuple[str, str], Dict[str, Any]]] = None,
    checked_batch_sources: Optional[set[str]] = None,
    live_source_errors: Optional[Dict[str, str]] = None,
    cache_max_age_seconds: Optional[int] = None,
) -> List[ReconciledAdvisory]:
    """
    Cluster, supersede stale revisions, downgrade local fallback fixtures, evaluate version
    applicability against authoritative revisions, and detect genuine cross-source conflicts.
    """
    if not candidates:
        return []

    n = len(candidates)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    token_owner: Dict[str, int] = {}
    for idx, rec in enumerate(candidates):
        tokens = _advisory_tokens(rec)
        if not tokens:
            fallback_tok = f"__NOID__:{rec.source}:{rec.title}"
            tokens = [fallback_tok]
        for tok in tokens:
            if tok in token_owner:
                union(token_owner[tok], idx)
            else:
                token_owner[tok] = idx

    clusters: Dict[int, List[VulnerabilityRecord]] = {}
    for idx, rec in enumerate(candidates):
        clusters.setdefault(find(idx), []).append(rec)

    results: List[ReconciledAdvisory] = []
    for cluster in clusters.values():
        upstream = [r for r in cluster if (r.source or "").lower() != "local"]
        local_recs = [r for r in cluster if (r.source or "").lower() == "local"]

        superseded: List[Dict[str, Any]] = []
        uncertainty: List[str] = []
        using_local_fallback = False

        if upstream:
            pool = upstream
            for lr in local_recs:
                superseded.append(_snapshot_record(lr, "local_fixture_overridden_by_upstream", ecosystem))
        else:
            pool = local_recs
            using_local_fallback = bool(local_recs)
            if using_local_fallback:
                uncertainty.append(
                    "Advisory derived from local fallback fixtures because no upstream intelligence record was present."
                )

        # Collect any historical revisions stored inside DB raw_metadata
        for rec in pool:
            for hist in getattr(rec, "revision_history", None) or []:
                if isinstance(hist, dict):
                    h_copy = dict(hist)
                    h_copy.setdefault("superseded_reason", "historical_db_revision")
                    superseded.append(h_copy)

        # Step B: collapse stale revisions per upstream advisory identity
        by_rev_id: Dict[Tuple[str, str], List[VulnerabilityRecord]] = {}
        for rec in pool:
            by_rev_id.setdefault(_revision_identity_key(rec), []).append(rec)

        winning_records: List[VulnerabilityRecord] = []
        for rev_key, group in by_rev_id.items():
            if len(group) == 1:
                winning_records.append(group[0])
                continue

            # Sort newest first using source_updated_at -> last_fetched_at -> published_at -> direct_bonus
            sorted_grp = sorted(group, key=_record_freshness_key, reverse=True)
            best = sorted_grp[0]
            best_dt = _norm_dt(best.source_updated_at)
            winning_records.append(best)

            for other in sorted_grp[1:]:
                other_dt = _norm_dt(other.source_updated_at)
                if best_dt is not None and (other_dt is None or other_dt < best_dt):
                    superseded.append(_snapshot_record(other, "older_upstream_revision", ecosystem))
                elif best_dt is None and other_dt is None:
                    # Both untimestamped; only retain second if it disagrees meaningfully
                    best_sig = (
                        (best.advisory_status or "ACTIVE").upper(),
                        tuple(clean_verified_fixed_versions(best.fixed_versions, ecosystem=ecosystem)),
                        repr(best.affected_ranges or []),
                    )
                    other_sig = (
                        (other.advisory_status or "ACTIVE").upper(),
                        tuple(clean_verified_fixed_versions(other.fixed_versions, ecosystem=ecosystem)),
                        repr(other.affected_ranges or []),
                    )
                    if best_sig != other_sig:
                        winning_records.append(other)
                    else:
                        superseded.append(_snapshot_record(other, "mirrored_same_advisory", ecosystem))
                else:
                    # Equal source_updated_at across feeds/copies
                    best_sig = (
                        (best.advisory_status or "ACTIVE").upper(),
                        tuple(clean_verified_fixed_versions(best.fixed_versions, ecosystem=ecosystem)),
                        repr(best.affected_ranges or []),
                    )
                    other_sig = (
                        (other.advisory_status or "ACTIVE").upper(),
                        tuple(clean_verified_fixed_versions(other.fixed_versions, ecosystem=ecosystem)),
                        repr(other.affected_ranges or []),
                    )
                    if best_sig != other_sig:
                        winning_records.append(other)
                    else:
                        superseded.append(_snapshot_record(other, "mirrored_same_advisory", ecosystem))

        # Step C: check active vs withdrawn/rejected across winning records
        active_records = [
            r for r in winning_records if (r.advisory_status or "ACTIVE").upper() not in ("WITHDRAWN", "REJECTED")
        ]
        inactive_records = [
            r for r in winning_records if (r.advisory_status or "ACTIVE").upper() in ("WITHDRAWN", "REJECTED")
        ]
        for ir in inactive_records:
            superseded.append(_snapshot_record(ir, f"advisory_{(ir.advisory_status or 'WITHDRAWN').lower()}", ecosystem))

        if not active_records:
            continue

        # Step D: evaluate package version applicability against authoritative winning revisions
        ver_str = (package_version or "").strip()
        if ver_str:
            applicable_records: List[VulnerabilityRecord] = []
            not_affected_count = 0
            for rec in active_records:
                effective = rec.affected_ranges or _extract_range_expressions(rec.affected_versions or [])
                if effective:
                    res = is_version_affected(ver_str, effective, ecosystem=ecosystem)
                    if res is False:
                        not_affected_count += 1
                        continue
                elif rec.affected_versions:
                    if ver_str not in rec.affected_versions:
                        not_affected_count += 1
                        continue
                applicable_records.append(rec)

            if not applicable_records:
                # Authoritative latest revision(s) establish installed version is outside affected range
                continue

            if not_affected_count > 0:
                uncertainty.append(
                    f"Sources disagree on whether installed version {ver_str} falls inside affected range; retained conservatively based on authoritative active range match."
                )
        else:
            applicable_records = active_records

        # Choose primary representative (newest source_updated_at, highest severity rank, direct feed preference)
        ranked_active = sorted(
            applicable_records,
            key=lambda r: (
                *_record_freshness_key(r)[:4],
                _severity_rank(r.severity),
                _record_freshness_key(r)[4],
            ),
            reverse=True,
        )
        primary = ranked_active[0].model_copy(deep=True)

        # Aggregate non-conflicting identity/reference enrichment carefully
        merged_aliases: List[str] = list(primary.aliases or [])
        merged_refs: List[str] = list(primary.references or [])
        merged_cve = primary.cve_id
        merged_ghsa = primary.ghsa_id
        merged_osv = primary.osv_id
        merged_kev = bool(primary.is_kev)
        merged_kev_meta = primary.kev_metadata
        best_sev = primary.severity
        best_cvss = primary.cvss_score
        best_published = primary.published_at
        latest_updated = primary.source_updated_at
        latest_fetched = primary.last_fetched_at
        latest_validated = primary.last_validated_at

        for rec in ranked_active[1:]:
            if not merged_cve and rec.cve_id:
                merged_cve = rec.cve_id
            if not merged_ghsa and rec.ghsa_id:
                merged_ghsa = rec.ghsa_id
            if not merged_osv and rec.osv_id:
                merged_osv = rec.osv_id
            for a in rec.aliases or []:
                if a not in merged_aliases:
                    merged_aliases.append(a)
            for ref in rec.references or []:
                if ref not in merged_refs:
                    merged_refs.append(ref)
            if rec.is_kev:
                merged_kev = True
                if not merged_kev_meta and rec.kev_metadata:
                    merged_kev_meta = rec.kev_metadata
            if _severity_rank(rec.severity) > _severity_rank(best_sev):
                best_sev = rec.severity
            if rec.cvss_score is not None and (best_cvss is None or rec.cvss_score > best_cvss):
                best_cvss = rec.cvss_score
            if rec.published_at and (best_published is None or _norm_dt(rec.published_at) < _norm_dt(best_published)):
                best_published = rec.published_at
            if rec.source_updated_at and (latest_updated is None or _norm_dt(rec.source_updated_at) > _norm_dt(latest_updated)):
                latest_updated = rec.source_updated_at
            if rec.last_fetched_at and (latest_fetched is None or _norm_dt(rec.last_fetched_at) > _norm_dt(latest_fetched)):
                latest_fetched = rec.last_fetched_at
            if rec.last_validated_at and (latest_validated is None or _norm_dt(rec.last_validated_at) > _norm_dt(latest_validated)):
                latest_validated = rec.last_validated_at

        reconciled_fixed, conflict, eval_uncertainty = _evaluate_conflict_and_fixes(
            ranked_active,
            ecosystem=ecosystem,
        )
        uncertainty.extend(eval_uncertainty)

        cluster_tokens: List[str] = []
        for rec in cluster:
            for tok in _advisory_tokens(rec):
                if tok not in cluster_tokens:
                    cluster_tokens.append(tok)

        coverage = _evaluate_source_coverage(
            cluster_tokens=cluster_tokens,
            upstream_records=upstream,
            active_records=ranked_active,
            using_local_fallback=using_local_fallback,
            expected_sources_config=expected_sources_config,
            targeted_status_by_key=targeted_status_by_key,
            targeted_errors_by_key=targeted_errors_by_key,
            targeted_validation_by_key=targeted_validation_by_key,
            checked_batch_sources=checked_batch_sources,
            live_source_errors=live_source_errors,
            cache_max_age_seconds=cache_max_age_seconds,
        )

        # Merge conflict state and coverage completeness cleanly:
        # missing authoritative sources must NEVER silently yield NO_CONFLICT_CONFIRMED / has_conflict=False.
        cov_complete = bool(coverage["coverage_complete"])
        missing_srcs = coverage["missing_sources"]
        conflict = dict(conflict)
        conflict["coverage_complete"] = cov_complete
        conflict["expected_sources"] = coverage["expected_sources"]
        conflict["checked_sources"] = coverage["checked_sources"]
        conflict["live_validated_sources"] = coverage["live_validated_sources"]
        conflict["cached_sources"] = coverage["cached_sources"]
        conflict["stale_cache_sources"] = coverage["stale_cache_sources"]
        conflict["missing_sources"] = missing_srcs
        conflict["error_sources"] = coverage["error_sources"]

        if conflict.get("has_conflict"):
            conflict["confirmed_no_conflict"] = False
            if conflict.get("resolution") == "UNRESOLVED_CONFLICT":
                conflict["status"] = "UNRESOLVED_CONFLICT"
            else:
                conflict["status"] = (
                    "ALL_CONSTRAINTS_SATISFIED" if cov_complete else "INCOMPLETE_SOURCE_COVERAGE"
                )
            if not cov_complete and missing_srcs:
                cov_msg = (
                    f"Partial source coverage (unchecked or errored sources: {', '.join(missing_srcs)}); "
                    "additional authoritative revisions may exist."
                )
                uncertainty.append(cov_msg)
        elif cov_complete:
            conflict["status"] = "NO_CONFLICT_CONFIRMED"
            conflict["resolution"] = "NO_CONFLICT_CONFIRMED"
            conflict["has_conflict"] = False
            conflict["confirmed_no_conflict"] = True
        else:
            conflict["status"] = "INCOMPLETE_SOURCE_COVERAGE"
            conflict["resolution"] = "INCOMPLETE_SOURCE_COVERAGE"
            conflict["has_conflict"] = None
            conflict["confirmed_no_conflict"] = False
            err_hint = (
                "; ".join(f"{k}: {v}" for k, v in coverage["error_sources"].items())
                if coverage["error_sources"]
                else "not queried or no valid within-TTL record"
            )
            cov_msg = (
                f"Incomplete authoritative source coverage (missing/unverified: {', '.join(missing_srcs) or 'upstream'}; {err_hint}); "
                "absence of cross-source conflict cannot be confirmed."
            )
            conflict["details"] = cov_msg
            uncertainty.append(cov_msg)

        # Build concise per-source provenance preserving independent source identities and validation status
        source_val_map = coverage.get("source_validation") or {}
        source_records: List[Dict[str, Any]] = []
        authoritative_sources: List[str] = []
        for rec in ranked_active:
            src_key = (rec.source or "").lower()
            if rec.source not in authoritative_sources:
                authoritative_sources.append(rec.source)
            sv = source_val_map.get(src_key) or {}
            if src_key == "local":
                val_status = "LOCAL_FALLBACK"
                val_mode = "local"
                within_ttl = False
                age_s = None
                val_err = None
            else:
                val_status = sv.get("state") or ("FOUND" if rec.last_validated_at else "UNVERIFIED")
                val_mode = sv.get("validation_mode") or "unknown"
                within_ttl = bool(sv.get("within_ttl", False))
                age_s = sv.get("age_seconds")
                val_err = sv.get("error")
            rec_entry = {
                "source": rec.source,
                "source_advisory_id": rec.source_advisory_id,
                "advisory_status": (rec.advisory_status or "ACTIVE").upper(),
                "severity": rec.severity or "UNKNOWN",
                "cvss_score": rec.cvss_score,
                "fixed_versions": clean_verified_fixed_versions(rec.fixed_versions, ecosystem=ecosystem),
                "affected_versions": list(rec.affected_versions or []),
                "affected_ranges": list(rec.affected_ranges or []),
                "source_updated_at": rec.source_updated_at.isoformat() if rec.source_updated_at else None,
                "published_at": rec.published_at.isoformat() if rec.published_at else None,
                "last_fetched_at": rec.last_fetched_at.isoformat() if rec.last_fetched_at else None,
                "last_validated_at": rec.last_validated_at.isoformat() if rec.last_validated_at else None,
                "validation_status": val_status,
                "validation_mode": val_mode,
                "within_ttl": within_ttl,
                "cache_age_seconds": age_s,
                "validation_error": val_err,
            }
            source_records.append(rec_entry)

        # Preserve independent timestamps without attributing one feed's validation timestamp across missing sources
        primary.cve_id = merged_cve
        primary.ghsa_id = merged_ghsa
        primary.osv_id = merged_osv
        primary.aliases = merged_aliases
        primary.references = merged_refs[:15]
        primary.severity = best_sev
        primary.cvss_score = best_cvss
        primary.fixed_versions = reconciled_fixed
        primary.is_kev = merged_kev
        primary.kev_metadata = merged_kev_meta
        primary.exploitability = "ACTIVE_EXPLOITATION_KEV" if merged_kev else primary.exploitability
        primary.published_at = best_published
        primary.source_updated_at = primary.source_updated_at
        primary.last_fetched_at = primary.last_fetched_at
        primary.last_validated_at = primary.last_validated_at

        results.append(
            ReconciledAdvisory(
                record=primary,
                authoritative_sources=authoritative_sources,
                source_records=source_records,
                superseded_revisions=superseded,
                source_conflict=conflict,
                source_coverage=coverage,
                uncertainty=list(dict.fromkeys(uncertainty)),
                using_local_fallback=using_local_fallback,
            )
        )

    return results
