"""Incremental Vulnerability Intelligence Sync Service & Scan-Time Freshness Orchestrator.

Features:
- Per-source independent scheduling (OSV.dev, GHSA GraphQL, NVD API 2.0, CISA KEV).
- Atomic DB-leased coordination so multiple Uvicorn workers never run duplicate syncs.
- Transactional normalized upserts preserving prior advisories on upstream outages.
- Accurate freshness states (FRESH, STALE, SYNCING, DEGRADED, UNAVAILABLE) without
  fabricating upstream modification timestamps.
- Scan-time batch querying within a bounded timeout budget.
"""
import logging
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import ensure_utc
from app.db import base as db_base
from app.db import repositories as repo
from app.db.models import Component, IntelligenceSourceState, IntelligenceTargetedCheck, VulnerabilityAdvisory
from app.engine.intelligence.base import VulnerabilityProvider, VulnerabilityRecord
from app.engine.intelligence.cve_cna import CVECNAProvider
from app.engine.intelligence.ghsa import GHSAProvider
from app.engine.intelligence.http_client import parse_upstream_timestamp
from app.engine.intelligence.kev import CISAKEVProvider
from app.engine.intelligence.local import LocalProvider
from app.engine.intelligence.nvd import NVDProvider
from app.engine.intelligence.osv import OSVProvider
from app.engine.intelligence.reconciler import ReconciledAdvisory, reconcile_component_advisories
from app.engine.intelligence.versioning import (
    canonicalize_ecosystem,
    clean_verified_fixed_versions,
    is_version_affected,
)
from app.schemas.components import CanonicalComponent

logger = logging.getLogger(__name__)

ALLOWED_INTELLIGENCE_SOURCES = ("osv", "ghsa", "nvd", "cisa_kev", "cve_cna")
_DEFAULT_SYNC_WORKER_ID = f"intel_{os.getpid()}_{uuid.uuid4().hex[:8]}"


def _naive_utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _norm_dt(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def compute_effective_freshness(
    state: IntelligenceSourceState,
    max_stale_seconds: Optional[int] = None,
    now: Optional[datetime] = None,
) -> str:
    """Compute honest source freshness status from persisted timestamps and errors."""
    now_dt = now or _naive_utc_now()
    stale_limit = max(60, int(max_stale_seconds or getattr(settings, "INTELLIGENCE_MAX_STALE_SECONDS", 3600) or 3600))

    if state.status == "SYNCING":
        lease_exp = _norm_dt(state.lease_expires_at)
        if lease_exp is not None and lease_exp >= now_dt:
            return "SYNCING"

    last_success = _norm_dt(state.last_success_at)
    failures = int(state.consecutive_failures or 0)

    if last_success is None:
        if failures > 0 or state.status == "UNAVAILABLE":
            return "UNAVAILABLE"
        return "STALE"

    if failures > 0 or state.status == "DEGRADED":
        return "DEGRADED"

    age_seconds = max(0.0, (now_dt - last_success).total_seconds())
    effective_threshold = max(int(state.sync_interval_seconds or stale_limit), stale_limit)
    if age_seconds > effective_threshold:
        return "STALE"

    return "FRESH"


def _serialize_source_state(state: IntelligenceSourceState, max_stale_seconds: Optional[int] = None) -> Dict[str, Any]:
    freshness = compute_effective_freshness(state, max_stale_seconds=max_stale_seconds)
    has_creds = True
    if state.source == "ghsa":
        has_creds = bool(getattr(settings, "GITHUB_TOKEN", None))
    elif state.source == "nvd":
        has_creds = bool(getattr(settings, "NVD_API_KEY", None))

    def _iso(dt: Optional[datetime]) -> Optional[str]:
        return ensure_utc(dt).isoformat() if dt is not None else None

    if state.source == "osv":
        freshness_scope = "batch_query_cache_validation"
        timestamp_note = (
            "last_success_at reflects the latest OSV batch query; cached validation does not "
            "verify whether GHSA, NVD, or CVE CNA hold newer independent revisions."
        )
    elif state.source == "cve_cna":
        freshness_scope = "targeted_cve_v5_lookup"
        timestamp_note = (
            "Tracks targeted CVE Services v5 CNA lookups; per-CVE dateUpdated comes directly from CVE cveMetadata."
        )
    elif state.source in ("ghsa", "nvd"):
        freshness_scope = "incremental_cursor_plus_targeted"
        timestamp_note = (
            "Incremental cursor tracks newly modified entries after source_cursor; older advisories "
            "require targeted per-advisory revalidation during scans."
        )
    else:
        freshness_scope = "catalog_poll"
        timestamp_note = None

    return {
        "source": state.source,
        "enabled": bool(state.enabled),
        "status": freshness,
        "raw_state": state.status,
        "freshness": freshness,
        "freshness_scope": freshness_scope,
        "timestamp_note": timestamp_note,
        "sync_interval_seconds": int(state.sync_interval_seconds or 0),
        "last_attempt_at": _iso(state.last_attempt_at),
        "last_success_at": _iso(state.last_success_at),
        "last_source_update_at": _iso(state.last_source_update_at),
        "next_scheduled_sync_at": _iso(state.next_scheduled_sync_at),
        "last_duration_ms": state.last_duration_ms,
        "records_fetched": int(state.records_fetched or 0),
        "records_updated": int(state.records_updated or 0),
        "consecutive_failures": int(state.consecutive_failures or 0),
        "last_error": state.last_error,
        "catalog_version": state.catalog_version,
        "has_api_credentials": has_creds,
    }


def get_intelligence_freshness_report(db: Session) -> Dict[str, Any]:
    """Return full freshness report across all configured vulnerability intelligence sources."""
    states = repo.list_intelligence_source_states(db)
    max_stale = int(getattr(settings, "INTELLIGENCE_MAX_STALE_SECONDS", 3600) or 3600)
    serialized = [_serialize_source_state(st, max_stale_seconds=max_stale) for st in states]

    active_count = db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.advisory_status == "ACTIVE").count()
    withdrawn_count = db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.is_withdrawn.is_(True)).count()
    rejected_count = db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.is_rejected.is_(True)).count()
    kev_count = (
        db.query(VulnerabilityAdvisory)
        .filter(
            VulnerabilityAdvisory.source == "cisa_kev",
            VulnerabilityAdvisory.is_kev.is_(True),
            VulnerabilityAdvisory.advisory_status == "ACTIVE",
        )
        .count()
    )

    enabled_sources = [s for s in serialized if s["enabled"]]
    statuses = [s["freshness"] for s in enabled_sources]

    if not enabled_sources:
        overall = "UNAVAILABLE"
    elif all(st == "FRESH" for st in statuses):
        overall = "FRESH"
    elif any(st == "SYNCING" for st in statuses) and not any(st in ("DEGRADED", "UNAVAILABLE") for st in statuses):
        overall = "SYNCING"
    elif any(st in ("DEGRADED", "UNAVAILABLE") for st in statuses):
        overall = "DEGRADED" if any(s["last_success_at"] for s in enabled_sources) else "UNAVAILABLE"
    else:
        overall = "STALE"

    stale_sources = [s["source"] for s in enabled_sources if s["freshness"] in ("STALE", "DEGRADED", "UNAVAILABLE")]
    stale_warning = None
    if stale_sources:
        stale_warning = (
            f"Cached intelligence for [{', '.join(stale_sources)}] is {overall}; "
            f"records may lag upstream publication or exceed SCS_INTELLIGENCE_MAX_STALE_SECONDS ({max_stale}s)."
        )

    return {
        "overall_status": overall,
        "stale_warning": stale_warning,
        "stale_sources": stale_sources,
        "max_stale_seconds": max_stale,
        "advisory_counts": {
            "active": active_count,
            "withdrawn": withdrawn_count,
            "rejected": rejected_count,
            "cisa_kev": kev_count,
        },
        "sources": serialized,
    }


def _load_osv_cached_modified_map(db: Session) -> Dict[str, Optional[datetime]]:
    rows = (
        db.query(
            VulnerabilityAdvisory.source_advisory_id,
            VulnerabilityAdvisory.source_updated_at,
        )
        .filter(VulnerabilityAdvisory.source == "osv")
        .all()
    )
    out: Dict[str, Optional[datetime]] = {}
    for adv_id, mod_at in rows:
        if adv_id:
            prev = out.get(adv_id)
            norm_m = _norm_dt(mod_at)
            if prev is None or (norm_m is not None and norm_m > prev):
                out[adv_id] = norm_m
    return out


def _load_osv_stale_advisory_ids(db: Session, max_stale_seconds: Optional[int] = None) -> set[str]:
    """Identify cached OSV advisory IDs whose validation timestamp exceeded configured staleness."""
    stale_threshold = int(
        max_stale_seconds
        if max_stale_seconds is not None
        else (getattr(settings, "INTELLIGENCE_MAX_STALE_SECONDS", 3600) or 3600)
    )
    rows = (
        db.query(
            VulnerabilityAdvisory.source_advisory_id,
            VulnerabilityAdvisory.last_validated_at,
            VulnerabilityAdvisory.last_fetched_at,
        )
        .filter(VulnerabilityAdvisory.source == "osv")
        .all()
    )
    latest_val_by_id: Dict[str, Optional[datetime]] = {}
    for adv_id, val_at, fetch_at in rows:
        if not adv_id:
            continue
        ts = _norm_dt(val_at) or _norm_dt(fetch_at)
        prev = latest_val_by_id.get(adv_id)
        if prev is None or (ts is not None and ts > prev):
            latest_val_by_id[adv_id] = ts

    now_dt = _naive_utc_now()
    stale_ids: set[str] = set()
    for adv_id, ts in latest_val_by_id.items():
        if ts is None or (now_dt - ts).total_seconds() > stale_threshold:
            stale_ids.add(adv_id)
    return stale_ids


def _load_osv_pkg_cache_state(
    db: Session,
    package_names: List[str],
) -> Dict[Tuple[str, str], Tuple[Optional[datetime], Optional[datetime]]]:
    """Load OSV cache freshness scoped by (source_advisory_id, package_name) so unrelated packages never mask stale/missing entries."""
    clean_pkgs = sorted({str(p).strip().lower() for p in package_names if p and str(p).strip()})
    if not clean_pkgs:
        return {}
    out: Dict[Tuple[str, str], Tuple[Optional[datetime], Optional[datetime]]] = {}
    for i in range(0, len(clean_pkgs), 200):
        chunk = clean_pkgs[i : i + 200]
        rows = (
            db.query(
                VulnerabilityAdvisory.source_advisory_id,
                VulnerabilityAdvisory.package_name,
                VulnerabilityAdvisory.source_updated_at,
                VulnerabilityAdvisory.last_validated_at,
                VulnerabilityAdvisory.last_fetched_at,
            )
            .filter(
                VulnerabilityAdvisory.source == "osv",
                VulnerabilityAdvisory.package_name.in_(chunk),
            )
            .all()
        )
        for adv_id, pkg_name, mod_at, val_at, fetch_at in rows:
            if not adv_id or not pkg_name:
                continue
            key = (adv_id, pkg_name.lower())
            mod_dt = _norm_dt(mod_at)
            val_dt = _norm_dt(val_at) or _norm_dt(fetch_at)
            prev = out.get(key)
            if prev is None:
                out[key] = (mod_dt, val_dt)
            else:
                prev_mod, prev_val = prev
                best_mod = mod_dt if prev_mod is None or (mod_dt is not None and mod_dt > prev_mod) else prev_mod
                best_val = val_dt if prev_val is None or (val_dt is not None and val_dt > prev_val) else prev_val
                out[key] = (best_mod, best_val)
    return out


def sync_source(
    db: Session,
    source: str,
    *,
    worker_id: Optional[str] = None,
    trigger: str = "scheduled",
    triggered_by: Optional[str] = None,
    components_override: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Synchronize a single intelligence source using an atomic DB lease and history tracking."""
    src = (source or "").strip().lower()
    if src not in ALLOWED_INTELLIGENCE_SOURCES:
        raise ValueError(f"Unsupported intelligence source: {source}")

    claimant = worker_id or _DEFAULT_SYNC_WORKER_ID
    lease = repo.claim_intelligence_sync_lease(db, src, claimant)
    if not lease:
        return {
            "source": src,
            "status": "SKIPPED_LOCKED",
            "message": f"Synchronization lease for '{src}' is currently held by another worker.",
            "records_fetched": 0,
            "records_updated": 0,
        }

    _, lease_gen = lease
    history = repo.start_sync_history(db, src, trigger=trigger, triggered_by=triggered_by)
    started = time.perf_counter()

    try:
        state_row = db.query(IntelligenceSourceState).filter(IntelligenceSourceState.source == src).first()
        current_cursor = state_row.source_cursor if state_row else None

        records: List[VulnerabilityRecord] = []
        meta: Dict[str, Any] = {}
        err_msg: Optional[str] = None
        last_source_update_at: Optional[datetime] = None
        new_cursor: Optional[str] = None
        catalog_version: Optional[str] = None

        if src == "osv":
            if components_override is not None:
                comp_list = components_override
            else:
                comp_rows = (
                    db.query(Component.ecosystem, Component.name, Component.version)
                    .filter(Component.scope != "root")
                    .distinct()
                    .order_by(Component.ecosystem.asc(), Component.name.asc(), Component.version.asc())
                    .limit(2500)
                    .all()
                )
                comp_list = [
                    {"ecosystem": canonicalize_ecosystem(c[0]), "name": c[1], "version": c[2] or ""}
                    for c in comp_rows
                    if c[1]
                ]
            cached_map = _load_osv_cached_modified_map(db)
            stale_ids = _load_osv_stale_advisory_ids(db)
            pkg_cache = _load_osv_pkg_cache_state(db, [c["name"] for c in comp_list])
            max_stale = int(getattr(settings, "INTELLIGENCE_MAX_STALE_SECONDS", 3600) or 3600)
            records, meta, err_msg = OSVProvider().query_batch(
                comp_list,
                cached_modified_by_id=cached_map,
                stale_advisory_ids=stale_ids,
                cached_pkg_state=pkg_cache,
                max_stale_seconds=max_stale,
                timeout_budget=max(5.0, float(settings.OSV_TIMEOUT_SECONDS)),
            )
            last_source_update_at = meta.get("max_source_updated_at")
            if meta.get("unchanged_ids"):
                try:
                    repo.touch_validated_advisories(db, source="osv", advisory_ids=meta["unchanged_ids"])
                except Exception as touch_exc:
                    logger.warning("Non-fatal error refreshing validated OSV timestamps: %s", touch_exc)

        elif src == "ghsa":
            cursor_dt = parse_upstream_timestamp(current_cursor) if current_cursor else None
            records, meta, err_msg = GHSAProvider().sync_advisories(updated_since=cursor_dt)
            last_source_update_at = meta.get("max_updated_at")
            if last_source_update_at:
                new_cursor = ensure_utc(last_source_update_at).isoformat().replace("+00:00", "Z")

        elif src == "nvd":
            cursor_dt = parse_upstream_timestamp(current_cursor) if current_cursor else None
            records, meta, err_msg = NVDProvider().sync_modified(last_mod_start=cursor_dt)
            last_source_update_at = meta.get("max_last_modified")
            win_end = meta.get("window_end") or last_source_update_at
            if win_end:
                new_cursor = ensure_utc(win_end).isoformat().replace("+00:00", "Z")

        elif src == "cisa_kev":
            records, meta, err_msg = CISAKEVProvider().sync_catalog()
            last_source_update_at = meta.get("date_released")
            catalog_version = meta.get("catalog_version")
            if last_source_update_at:
                new_cursor = ensure_utc(last_source_update_at).isoformat().replace("+00:00", "Z")

        elif src == "cve_cna":
            cve_rows = (
                db.query(VulnerabilityAdvisory.cve_id)
                .filter(VulnerabilityAdvisory.cve_id.isnot(None))
                .order_by(VulnerabilityAdvisory.last_validated_at.asc().nullsfirst())
                .limit(min(200, max(20, int(getattr(settings, "TARGETED_REFRESH_MAX_ITEMS", 15) or 15) * 4)))
                .all()
            )
            target_cves = list(dict.fromkeys(
                str(r[0]).strip().upper()
                for r in cve_rows
                if r and r[0] and str(r[0]).strip().upper().startswith("CVE-")
            ))[:min(50, max(10, int(getattr(settings, "TARGETED_REFRESH_MAX_ITEMS", 15) or 15) * 2))]
            records, status_by_cve, errors_by_cve = CVECNAProvider().query_by_ids(
                target_cves,
                timeout_budget=max(5.0, float(settings.CVE_CNA_TIMEOUT_SECONDS)),
            )
            max_cna_upd = None
            check_entries = []
            for cid, cstatus in status_by_cve.items():
                matched_upd = max(
                    (r.source_updated_at for r in records if (r.cve_id or "").upper() == cid and r.source_updated_at),
                    default=None,
                )
                if matched_upd and (max_cna_upd is None or matched_upd > max_cna_upd):
                    max_cna_upd = matched_upd
                check_entries.append(
                    {
                        "source": "cve_cna",
                        "identifier": cid,
                        "check_status": cstatus,
                        "source_updated_at": matched_upd,
                        "detail": errors_by_cve.get(cid),
                    }
                )
            if check_entries:
                try:
                    repo.record_targeted_check_results(db, check_entries)
                except Exception as chk_exc:
                    logger.warning("Non-fatal error recording cve_cna check results: %s", chk_exc)
            last_source_update_at = max_cna_upd
            meta = {
                "cve_ids_checked": len(target_cves),
                "found": sum(1 for v in status_by_cve.values() if v == "FOUND"),
                "not_found": sum(1 for v in status_by_cve.values() if v == "NOT_FOUND"),
                "errors": len(errors_by_cve),
            }
            if errors_by_cve and not records:
                err_msg = next(iter(errors_by_cve.values()))

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)

        if err_msg and not records:
            repo.fail_intelligence_sync_lease(
                db,
                src,
                claimant,
                lease_gen,
                error_message=err_msg,
                duration_ms=duration_ms,
            )
            repo.finish_sync_history(
                db,
                history.id,
                status="FAILED",
                duration_ms=duration_ms,
                records_fetched=0,
                records_upserted=0,
                error_message=err_msg,
                details=meta,
            )
            return {
                "source": src,
                "status": "FAILED",
                "error": err_msg,
                "duration_ms": duration_ms,
                "records_fetched": 0,
                "records_updated": 0,
            }

        upsert_stats = repo.upsert_normalized_advisories(db, records)
        fetched_n = upsert_stats["fetched"]
        upserted_n = upsert_stats["upserted"]

        # Automatically match newly synced advisories against historical project scans (ISS-05 / ISS-19 / ISS-32)
        if upserted_n > 0:
            try:
                from app.engine.monitoring.service import MonitoringService

                adv_ids = list({r.source_advisory_id for r in records if getattr(r, "source_advisory_id", None)})
                newly_synced = (
                    db.query(VulnerabilityAdvisory)
                    .filter(
                        VulnerabilityAdvisory.source == src,
                        VulnerabilityAdvisory.source_advisory_id.in_(adv_ids),
                        VulnerabilityAdvisory.advisory_status == "ACTIVE",
                    )
                    .all()
                    if adv_ids
                    else []
                )
                if newly_synced:
                    match_stats = MonitoringService.match_advisories_against_projects(
                        db,
                        newly_synced,
                        dispatch_notifications=(settings.ENVIRONMENT or "").lower() not in ("test", "testing"),
                    )
                    meta["historical_alerts"] = match_stats
            except Exception as match_exc:
                logger.warning("Non-fatal historical advisory matching error (%s)", type(match_exc).__name__)

        if err_msg:
            # Partial/degraded success: keep fetched advisories AND mark source DEGRADED
            repo.fail_intelligence_sync_lease(
                db,
                src,
                claimant,
                lease_gen,
                error_message=err_msg,
                duration_ms=duration_ms,
            )
            repo.finish_sync_history(
                db,
                history.id,
                status="DEGRADED",
                duration_ms=duration_ms,
                records_fetched=fetched_n,
                records_upserted=upserted_n,
                source_updated_at=last_source_update_at,
                error_message=err_msg,
                details=meta,
            )
            return {
                "source": src,
                "status": "DEGRADED",
                "error": err_msg,
                "duration_ms": duration_ms,
                "records_fetched": fetched_n,
                "records_updated": upserted_n,
            }

        repo.complete_intelligence_sync_lease(
            db,
            src,
            claimant,
            lease_gen,
            records_fetched=fetched_n,
            records_updated=upserted_n,
            duration_ms=duration_ms,
            last_source_update_at=last_source_update_at,
            source_cursor=new_cursor,
            catalog_version=catalog_version,
        )
        repo.finish_sync_history(
            db,
            history.id,
            status="SUCCESS",
            duration_ms=duration_ms,
            records_fetched=fetched_n,
            records_upserted=upserted_n,
            source_updated_at=last_source_update_at,
            details={k: str(v) if isinstance(v, datetime) else v for k, v in meta.items()},
        )
        return {
            "source": src,
            "status": "SUCCESS",
            "duration_ms": duration_ms,
            "records_fetched": fetched_n,
            "records_updated": upserted_n,
            "last_source_update_at": ensure_utc(last_source_update_at).isoformat() if last_source_update_at else None,
        }
    except Exception as exc:
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        safe_err = f"{type(exc).__name__}: {str(exc)[:250]}"
        logger.warning("Intelligence sync failed for source=%s: %s", src, safe_err)
        try:
            db.rollback()
        except Exception:
            pass
        repo.fail_intelligence_sync_lease(
            db,
            src,
            claimant,
            lease_gen,
            error_message=safe_err,
            duration_ms=duration_ms,
        )
        repo.finish_sync_history(
            db,
            history.id,
            status="FAILED",
            duration_ms=duration_ms,
            error_message=safe_err,
        )
        return {
            "source": src,
            "status": "FAILED",
            "error": safe_err,
            "duration_ms": duration_ms,
            "records_fetched": 0,
            "records_updated": 0,
        }


def sync_sources(
    sources: Optional[List[str]] = None,
    *,
    worker_id: Optional[str] = None,
    trigger: str = "manual",
    triggered_by: Optional[str] = None,
    max_concurrency: int = 3,
) -> List[Dict[str, Any]]:
    """Run incremental sync across selected sources using isolated per-thread SQLAlchemy sessions."""
    target_sources = [s.strip().lower() for s in (sources or list(ALLOWED_INTELLIGENCE_SOURCES)) if s and s.strip()]
    for src in target_sources:
        if src not in ALLOWED_INTELLIGENCE_SOURCES:
            raise ValueError(f"Unsupported intelligence source: '{src}'")

    claimant = worker_id or _DEFAULT_SYNC_WORKER_ID
    workers = min(max(1, max_concurrency), max(1, len(target_sources)))

    def _run_one(src_name: str) -> Dict[str, Any]:
        thread_db = db_base.SessionLocal()
        try:
            return sync_source(
                thread_db,
                src_name,
                worker_id=claimant,
                trigger=trigger,
                triggered_by=triggered_by,
            )
        finally:
            thread_db.close()

    if workers == 1:
        return [_run_one(s) for s in target_sources]

    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for item in ex.map(_run_one, target_sources):
            results.append(item)
    return results


def sync_due_sources(worker_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Poll DB for due intelligence sources and execute leased syncs once across workers."""
    db = db_base.SessionLocal()
    try:
        due = repo.list_due_intelligence_sources(db)
        due_names = [s.source for s in due]
    finally:
        db.close()
    if not due_names:
        return []
    return sync_sources(due_names, worker_id=worker_id, trigger="scheduled", triggered_by="scheduler")


def _advisory_row_to_record(adv: VulnerabilityAdvisory) -> VulnerabilityRecord:
    return VulnerabilityRecord(
        cve_id=adv.cve_id or adv.source_advisory_id,
        source_advisory_id=adv.source_advisory_id,
        ghsa_id=adv.ghsa_id,
        osv_id=adv.osv_id,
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
        source=adv.source,
        is_kev=bool(adv.is_kev),
        kev_metadata=adv.kev_metadata,
        advisory_status=adv.advisory_status or "ACTIVE",
        exploitability="ACTIVE_EXPLOITATION_KEV" if adv.is_kev else "UNKNOWN",
        published_at=adv.published_at,
        source_updated_at=adv.source_updated_at,
        last_fetched_at=adv.last_fetched_at,
        last_validated_at=adv.last_validated_at,
        revision_history=list((adv.raw_metadata or {}).get("revision_history") or [])
        if isinstance(adv.raw_metadata, dict)
        else [],
    )


def _severity_to_score(severity: str, is_kev: bool = False) -> float:
    base = {
        "CRITICAL": 95,
        "HIGH": 75,
        "MEDIUM": 50,
        "LOW": 25,
        "NONE": 5,
        "UNKNOWN": 40,
    }.get((severity or "UNKNOWN").upper(), 40)
    if is_kev:
        base = min(100, base + 10)
    return float(base)


def _severity_rank(sev: str) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get((sev or "").upper(), 0)


def _extract_advisory_tokens_for_scan(rec: VulnerabilityRecord) -> List[str]:
    tokens: List[str] = []
    for raw in [rec.cve_id, rec.ghsa_id, rec.osv_id, rec.source_advisory_id, *(rec.aliases or [])]:
        if isinstance(raw, str) and raw.strip():
            up = raw.strip().upper()
            if up not in tokens:
                tokens.append(up)
    return tokens


def _advisory_applies_to_component(row: VulnerabilityAdvisory, eco: str, pkg_key: str) -> bool:
    """Restrict identifier-matched DB rows to matching ecosystem+package or canonical CVE-level GLOBAL metadata."""
    row_eco = (row.ecosystem or "GLOBAL").strip()
    row_pkg = (row.package_name or "").strip().lower()
    if row_eco.upper() == "GLOBAL":
        cve_lower = (row.cve_id or row.source_advisory_id or "").strip().lower()
        if row_pkg == pkg_key or (cve_lower and row_pkg == cve_lower):
            return True
        return row_pkg.replace("_", "-") == pkg_key.replace("_", "-")
    if row_pkg != pkg_key:
        return False
    canon_row_eco = canonicalize_ecosystem(row_eco)
    return canon_row_eco == eco or row_eco.upper() == "UNKNOWN"


def _record_applies_to_component(rec: VulnerabilityRecord, eco: str, pkg_key: str) -> bool:
    rec_eco = (rec.ecosystem or "GLOBAL").strip()
    rec_pkg = (rec.package_name or "").strip().lower()
    if rec_eco.upper() == "GLOBAL":
        cve_lower = (rec.cve_id or rec.source_advisory_id or "").strip().lower()
        if rec_pkg == pkg_key or (cve_lower and rec_pkg == cve_lower):
            return True
        return rec_pkg.replace("_", "-") == pkg_key.replace("_", "-")
    return rec_pkg == pkg_key and canonicalize_ecosystem(rec_eco) == eco


def _run_targeted_revalidation(
    db: Session,
    *,
    discovered_clusters: List[Dict[str, Any]],
    hints_by_cve: Dict[str, Dict[str, str]],
    budget: float,
) -> Tuple[
    List[VulnerabilityRecord],
    Dict[Tuple[str, str], str],
    Dict[Tuple[str, str], str],
    Dict[Tuple[str, str], Dict[str, Any]],
    Dict[str, Any],
]:
    """Perform bounded, cursor-independent targeted checks across GHSA, NVD, and CVE CNA for discovered advisories."""
    ttl = max(0, int(getattr(settings, "TARGETED_REFRESH_TTL_SECONDS", 900) or 0))
    err_cooldown = max(0, int(getattr(settings, "TARGETED_REFRESH_ERROR_COOLDOWN_SECONDS", 60) or 0))
    max_items = max(1, int(getattr(settings, "TARGETED_REFRESH_MAX_ITEMS", 15) or 15))

    enabled_targeted = {
        "ghsa": bool(getattr(settings, "ENABLE_GHSA", True)),
        "nvd": bool(getattr(settings, "ENABLE_NVD", True)),
        "cve_cna": bool(getattr(settings, "ENABLE_CVE_CNA", True)),
    }
    now_dt = _naive_utc_now()

    all_idents: List[str] = []
    cve_set: set[str] = set()
    ghsa_targets_map: Dict[str, Dict[str, Any]] = {}
    for cl in discovered_clusters[: max_items * 2]:
        cves = list(dict.fromkeys(cl.get("cves") or []))
        ghsas = list(dict.fromkeys(cl.get("ghsas") or []))
        for tok in cves + ghsas:
            if tok not in all_idents:
                all_idents.append(tok)
        for cid in cves:
            cve_set.add(cid)
        if ghsas:
            gid = ghsas[0]
            entry = ghsa_targets_map.setdefault(gid, {"ghsa_id": gid, "cve_id": cves[0] if cves else None, "cve_ids": []})
            for cid in cves:
                if cid not in entry["cve_ids"]:
                    entry["cve_ids"].append(cid)
                if not entry.get("cve_id"):
                    entry["cve_id"] = cid
        elif cves:
            cid = cves[0]
            entry = ghsa_targets_map.setdefault(cid, {"ghsa_id": None, "cve_id": cid, "cve_ids": []})
            for c_item in cves:
                if c_item not in entry["cve_ids"]:
                    entry["cve_ids"].append(c_item)

    if not all_idents:
        return (
            [],
            {},
            {},
            {},
            {"sources_checked": [], "identifiers_targeted": 0, "live_hits": 0, "cache_hits": 0, "error_count": 0, "records_upserted": 0, "errors": {}},
        )

    active_targeted_sources = [s for s, on in enabled_targeted.items() if on]
    cached_advs = (
        repo.query_advisories_by_identifiers(
            db,
            identifiers=all_idents,
            sources=active_targeted_sources,
            include_inactive=True,
        )
        if active_targeted_sources
        else []
    )
    cached_checks = (
        repo.get_targeted_checks_map(
            db,
            sources=active_targeted_sources,
            identifiers=all_idents,
        )
        if active_targeted_sources
        else {}
    )

    # Index latest DB validation timestamp per (source, identifier)
    adv_fresh_ts: Dict[Tuple[str, str], datetime] = {}
    for row in cached_advs:
        val_ts = _norm_dt(row.last_validated_at) or _norm_dt(row.last_fetched_at)
        if val_ts is None:
            continue
        r_src = (row.source or "").lower()
        for raw_tok in [row.cve_id, row.ghsa_id, row.osv_id, row.source_advisory_id, *(row.aliases or [])]:
            if isinstance(raw_tok, str) and raw_tok.strip():
                k = (r_src, raw_tok.strip().upper())
                prev = adv_fresh_ts.get(k)
                if prev is None or val_ts > prev:
                    adv_fresh_ts[k] = val_ts

    status_by_key: Dict[Tuple[str, str], str] = {}
    errors_by_key: Dict[Tuple[str, str], str] = {}
    validation_by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
    cache_hits = 0

    def _val_meta(
        mode: str,
        status: str,
        checked_at: Optional[datetime],
        age_seconds: Optional[float],
        within_ttl: bool,
        error: Optional[str] = None,
    ) -> Dict[str, Any]:
        return {
            "mode": mode,
            "status": status,
            "last_checked_at": ensure_utc(checked_at).isoformat() if checked_at else None,
            "age_seconds": round(float(age_seconds), 2) if age_seconds is not None else None,
            "within_ttl": within_ttl,
            "error": error,
        }

    def _is_cached_fresh(src_name: str, ident: str) -> bool:
        nonlocal cache_hits
        tch = cached_checks.get((src_name, ident))
        adv_ts = adv_fresh_ts.get((src_name, ident))
        if tch is not None:
            chk_dt = _norm_dt(tch.last_checked_at)
            age = max(0.0, (now_dt - chk_dt).total_seconds()) if chk_dt else float(ttl + 1)
            if tch.check_status == "NOT_FOUND" and age <= ttl:
                status_by_key[(src_name, ident)] = "NOT_FOUND"
                validation_by_key[(src_name, ident)] = _val_meta("cache", "CACHED_NOT_FOUND", chk_dt, age, True)
                cache_hits += 1
                return True
            if tch.check_status == "FOUND" and adv_ts is not None and age <= ttl:
                status_by_key[(src_name, ident)] = "FOUND"
                validation_by_key[(src_name, ident)] = _val_meta("cache", "CACHED_FOUND", chk_dt or adv_ts, age, True)
                cache_hits += 1
                return True
            if tch.check_status == "ERROR" and err_cooldown > 0 and age <= err_cooldown:
                status_by_key[(src_name, ident)] = "ERROR"
                if tch.detail:
                    errors_by_key[(src_name, ident)] = tch.detail
                validation_by_key[(src_name, ident)] = _val_meta("error", "ERROR", chk_dt, age, False, error=tch.detail)
                return True
            # Explicit targeted check exists and its TTL/cooldown has expired: do NOT fall back to advisory timestamps.
            return False
        if adv_ts is not None:
            age = max(0.0, (now_dt - adv_ts).total_seconds())
            if age <= ttl:
                status_by_key[(src_name, ident)] = "FOUND"
                validation_by_key[(src_name, ident)] = _val_meta("cache", "CACHED_FOUND", adv_ts, age, True)
                cache_hits += 1
                return True
        return False

    def _mirror_ghsa_state(source_key_id: str, target_cids: List[str]) -> None:
        st_val = status_by_key.get(("ghsa", source_key_id))
        err_val = errors_by_key.get(("ghsa", source_key_id))
        val_meta = validation_by_key.get(("ghsa", source_key_id))
        all_targets = [source_key_id, *target_cids]
        for dst in all_targets:
            if st_val is not None:
                status_by_key[("ghsa", dst)] = st_val
            if err_val is not None:
                errors_by_key[("ghsa", dst)] = err_val
            if val_meta is not None:
                validation_by_key[("ghsa", dst)] = dict(val_meta)

    ghsa_to_fetch: List[Dict[str, Optional[str]]] = []
    if enabled_targeted["ghsa"]:
        for key_id, tgt in ghsa_targets_map.items():
            if len(ghsa_to_fetch) >= max_items:
                break
            cids = [str(c).upper() for c in (tgt.get("cve_ids") or []) if c]
            matched_cached_key: Optional[str] = None
            if _is_cached_fresh("ghsa", key_id):
                matched_cached_key = key_id
            else:
                for cid in cids:
                    if _is_cached_fresh("ghsa", cid):
                        matched_cached_key = cid
                        break
            if matched_cached_key is not None:
                _mirror_ghsa_state(matched_cached_key, [key_id, *cids])
                continue
            ghsa_to_fetch.append({"ghsa_id": tgt.get("ghsa_id"), "cve_id": tgt.get("cve_id")})

    nvd_to_fetch: List[str] = []
    cve_cna_to_fetch: List[str] = []
    for cid in sorted(cve_set):
        if enabled_targeted["nvd"] and len(nvd_to_fetch) < max_items:
            if not _is_cached_fresh("nvd", cid):
                nvd_to_fetch.append(cid)
        if enabled_targeted["cve_cna"] and len(cve_cna_to_fetch) < max_items:
            if not _is_cached_fresh("cve_cna", cid):
                cve_cna_to_fetch.append(cid)

    fetched_records: List[VulnerabilityRecord] = []
    check_entries_to_save: List[Dict[str, Any]] = []
    provider_errors: Dict[str, str] = {}
    live_hits = 0

    if ghsa_to_fetch or nvd_to_fetch or cve_cna_to_fetch:
        per_provider_budget = max(0.5, min(2.5, float(budget) / 2.0))

        def _fetch_ghsa():
            if not ghsa_to_fetch:
                return [], {}, {}
            return GHSAProvider(timeout=per_provider_budget).query_targeted(
                ghsa_to_fetch,
                timeout_budget=per_provider_budget,
            )

        def _fetch_nvd():
            if not nvd_to_fetch:
                return [], {}, {}
            return NVDProvider(timeout=per_provider_budget).query_targeted(
                nvd_to_fetch,
                timeout_budget=per_provider_budget,
            )

        def _fetch_cna():
            if not cve_cna_to_fetch:
                return [], {}, {}
            return CVECNAProvider(timeout=per_provider_budget).query_by_ids(
                cve_cna_to_fetch,
                hints_by_cve=hints_by_cve,
                timeout_budget=per_provider_budget,
            )

        with ThreadPoolExecutor(max_workers=3) as ex:
            f_ghsa = ex.submit(_fetch_ghsa)
            f_nvd = ex.submit(_fetch_nvd)
            f_cna = ex.submit(_fetch_cna)
            src_outputs = [
                ("ghsa", f_ghsa.result()),
                ("nvd", f_nvd.result()),
                ("cve_cna", f_cna.result()),
            ]

        for src_name, (recs, st_map, err_map) in src_outputs:
            fetched_records.extend(recs)
            for ident, chk_st in st_map.items():
                status_by_key[(src_name, ident)] = chk_st
                err_detail = err_map.get(ident)
                if chk_st in ("FOUND", "NOT_FOUND"):
                    live_hits += 1
                    lbl = "LIVE_FOUND" if chk_st == "FOUND" else "LIVE_NOT_FOUND"
                    validation_by_key[(src_name, ident)] = _val_meta("live", lbl, now_dt, 0.0, True)
                else:
                    validation_by_key[(src_name, ident)] = _val_meta("error", "ERROR", now_dt, 0.0, False, error=err_detail)
                matched_upd = max(
                    (
                        r.source_updated_at
                        for r in recs
                        if ident in _extract_advisory_tokens_for_scan(r) and r.source_updated_at
                    ),
                    default=None,
                )
                check_entries_to_save.append(
                    {
                        "source": src_name,
                        "identifier": ident,
                        "check_status": chk_st,
                        "last_checked_at": now_dt,
                        "source_updated_at": matched_upd,
                        "detail": err_detail,
                    }
                )
                # Mirror ghsa lookup status onto associated CVE keys so cluster coverage resolves deterministically
                if src_name == "ghsa":
                    tgt = ghsa_targets_map.get(ident)
                    for cid in (tgt.get("cve_ids") or []) if tgt else []:
                        cid_up = str(cid).upper()
                        status_by_key[(src_name, cid_up)] = chk_st
                        validation_by_key[(src_name, cid_up)] = dict(validation_by_key[(src_name, ident)])
                        if err_detail:
                            errors_by_key[(src_name, cid_up)] = err_detail
                        check_entries_to_save.append(
                            {
                                "source": src_name,
                                "identifier": cid_up,
                                "check_status": chk_st,
                                "last_checked_at": now_dt,
                                "source_updated_at": matched_upd,
                                "detail": err_detail,
                            }
                        )
            for ident, err_val in err_map.items():
                errors_by_key[(src_name, ident)] = err_val
                provider_errors.setdefault(src_name, err_val)

    upserted_count = 0
    if fetched_records:
        try:
            up_res = repo.upsert_normalized_advisories(db, fetched_records)
            upserted_count = int(up_res.get("upserted", 0))
        except Exception as exc:
            logger.warning("Non-fatal error caching targeted advisories: %s", exc)
            try:
                db.rollback()
            except Exception:
                pass

    if check_entries_to_save:
        try:
            repo.record_targeted_check_results(db, check_entries_to_save)
        except Exception as exc:
            logger.warning("Non-fatal error saving targeted check metadata: %s", exc)
            try:
                db.rollback()
            except Exception:
                pass

    summary = {
        "sources_checked": sorted({s for s in active_targeted_sources}),
        "identifiers_targeted": len(ghsa_to_fetch) + len(nvd_to_fetch) + len(cve_cna_to_fetch),
        "live_hits": live_hits,
        "cache_hits": cache_hits,
        "error_count": sum(1 for v in validation_by_key.values() if v.get("mode") == "error"),
        "records_upserted": upserted_count,
        "errors": provider_errors,
    }
    return fetched_records, status_by_key, errors_by_key, validation_by_key, summary


def enrich_scan_with_intelligence(
    db: Session,
    components: List[CanonicalComponent],
    *,
    timeout_budget: Optional[float] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Scan-time vulnerability matching with OSV batch, targeted GHSA/NVD/CVE CNA revalidation, reconciliation & provenance."""
    repo.ensure_intelligence_source_states(db)
    budget = float(timeout_budget or getattr(settings, "SCAN_INTELLIGENCE_TIMEOUT_SECONDS", 5.0) or 5.0)
    non_root = [c for c in components if c.scope != "root" and c.name]

    local_provider = LocalProvider()
    osv_provider = OSVProvider()
    live_osv_error: Optional[str] = None
    live_osv_records: List[VulnerabilityRecord] = []
    osv_batch_checked = False

    live_osv_meta: Dict[str, Any] = {}

    # 1. Batch OSV lookup within timeout budget when OSV is enabled (no sequential per-package spam)
    if osv_provider.is_available() and non_root:
        osv_inputs = [
            {
                "ecosystem": canonicalize_ecosystem(c.ecosystem),
                "name": c.name,
                "version": c.version or "",
            }
            for c in non_root
        ]
        cached_map = _load_osv_cached_modified_map(db)
        stale_ids = _load_osv_stale_advisory_ids(db)
        pkg_cache = _load_osv_pkg_cache_state(db, [c["name"] for c in osv_inputs])
        max_stale = int(getattr(settings, "INTELLIGENCE_MAX_STALE_SECONDS", 3600) or 3600)
        live_osv_records, osv_meta, live_osv_error = osv_provider.query_batch(
            osv_inputs,
            cached_modified_by_id=cached_map,
            stale_advisory_ids=stale_ids,
            cached_pkg_state=pkg_cache,
            max_stale_seconds=max_stale,
            timeout_budget=budget,
        )
        live_osv_meta = osv_meta or {}
        failed_chunks = int(live_osv_meta.get("failed_batch_chunks") or 0)
        hydrate_errs = live_osv_meta.get("hydrate_errors_by_id") or {}
        if failed_chunks > 0 and not live_osv_error:
            live_osv_error = "Partial OSV /querybatch failure"
        osv_batch_checked = (live_osv_error is None) and (failed_chunks == 0)
        if live_osv_records:
            try:
                repo.upsert_normalized_advisories(db, live_osv_records)
            except Exception as exc:
                logger.warning("Non-fatal error caching scan-time OSV records: %s", exc)
                try:
                    db.rollback()
                except Exception:
                    pass
        if osv_meta.get("unchanged_ids"):
            try:
                repo.touch_validated_advisories(db, source="osv", advisory_ids=osv_meta["unchanged_ids"])
            except Exception as touch_exc:
                logger.warning("Non-fatal error refreshing scan-time OSV validation timestamps: %s", touch_exc)

        # Reflect scan-time OSV batch poll status strictly for OSV itself
        try:
            st_osv = db.query(IntelligenceSourceState).filter(IntelligenceSourceState.source == "osv").first()
            if st_osv:
                now_dt = _naive_utc_now()
                st_osv.last_attempt_at = now_dt
                if live_osv_error and not live_osv_records:
                    st_osv.consecutive_failures = int(st_osv.consecutive_failures or 0) + 1
                    st_osv.last_error = live_osv_error[:500]
                    st_osv.status = "DEGRADED" if st_osv.last_success_at else "UNAVAILABLE"
                elif not live_osv_error:
                    st_osv.last_success_at = now_dt
                    st_osv.consecutive_failures = 0
                    st_osv.last_error = None
                    st_osv.status = "FRESH"
                    st_osv.records_fetched = int(osv_meta.get("vuln_ids_found", 0))
                    st_osv.records_updated = len(live_osv_records)
                    if osv_meta.get("max_source_updated_at"):
                        st_osv.last_source_update_at = _norm_dt(osv_meta["max_source_updated_at"])
                    st_osv.next_scheduled_sync_at = now_dt + timedelta(seconds=max(60, int(st_osv.sync_interval_seconds or 600)))
                db.commit()
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass

    # Index ALL live batch records (including WITHDRAWN/REJECTED) so withdrawals supersede cached/local records
    live_by_pkg: Dict[str, List[VulnerabilityRecord]] = {}
    for rec in live_osv_records:
        if rec.package_name:
            live_by_pkg.setdefault(rec.package_name.lower(), []).append(rec)

    # 2. Gather initial component candidates and discover all advisory IDs & aliases for targeted revalidation
    initial_by_comp: Dict[int, List[VulnerabilityRecord]] = {}
    comp_idents_map: Dict[int, List[str]] = {}
    discovered_clusters: List[Dict[str, Any]] = []
    hints_by_cve: Dict[str, Dict[str, str]] = {}

    for idx, comp in enumerate(non_root):
        eco = canonicalize_ecosystem(comp.ecosystem)
        pkg_key = comp.name.lower()

        candidates: List[VulnerabilityRecord] = []
        candidates.extend(local_provider.get_vulnerabilities(ecosystem=eco, name=comp.name, version=comp.version or ""))

        cached_rows = repo.query_normalized_advisories(
            db,
            ecosystem=eco,
            package_name=comp.name,
            sources=["osv", "ghsa", "nvd", "cve_cna"],
            include_inactive=True,
            include_global_package_match=True,
        )
        for row in cached_rows:
            candidates.append(_advisory_row_to_record(row))

        candidates.extend(live_by_pkg.get(pkg_key, []))
        initial_by_comp[idx] = candidates

        idents: List[str] = []
        for rec in candidates:
            tokens = _extract_advisory_tokens_for_scan(rec)
            cves = [t for t in tokens if t.startswith("CVE-")]
            ghsas = [t for t in tokens if t.startswith("GHSA-")]
            for tok in tokens:
                if tok not in idents:
                    idents.append(tok)
            for cid in cves:
                hints_by_cve.setdefault(cid, {"ecosystem": eco, "package_name": comp.name})
            if cves or ghsas:
                discovered_clusters.append({"cves": cves, "ghsas": ghsas})
        comp_idents_map[idx] = idents

    # 3. Cursor-independent targeted revalidation for discovered advisory IDs/aliases across GHSA, NVD & CVE CNA
    targeted_records, targeted_status_by_key, targeted_errors_by_key, targeted_validation_by_key, targeted_summary = (
        _run_targeted_revalidation(
            db,
            discovered_clusters=discovered_clusters,
            hints_by_cve=hints_by_cve,
            budget=budget,
        )
    )

    expected_sources_config = {
        "osv": bool(getattr(settings, "ENABLE_OSV", True)),
        "ghsa": bool(getattr(settings, "ENABLE_GHSA", True)),
        "nvd": bool(getattr(settings, "ENABLE_NVD", True)),
        "cve_cna": bool(getattr(settings, "ENABLE_CVE_CNA", True)),
    }
    checked_batch_sources = {"osv"} if osv_batch_checked else set()
    live_source_errors: Dict[str, str] = {}
    if live_osv_error:
        live_source_errors["osv"] = live_osv_error

    # Surface partial OSV hydration failures on exact IDs and their cached aliases so failures never mask as coverage
    osv_hydrate_errs = live_osv_meta.get("hydrate_errors_by_id") or {}
    if osv_hydrate_errs:
        osv_token_groups: Dict[str, List[str]] = {}
        for idx_recs in initial_by_comp.values():
            for rec in idx_recs:
                if (rec.source or "").lower() == "osv":
                    toks = _extract_advisory_tokens_for_scan(rec)
                    for t in toks:
                        osv_token_groups[t] = toks
        for vid_up, err_msg in osv_hydrate_errs.items():
            for tok in osv_token_groups.get(vid_up, [vid_up]):
                targeted_status_by_key[("osv", tok)] = "ERROR"
                targeted_errors_by_key[("osv", tok)] = err_msg
                targeted_validation_by_key[("osv", tok)] = {
                    "mode": "error",
                    "status": "ERROR",
                    "within_ttl": False,
                    "error": err_msg,
                }

    # Index freshly fetched targeted records by package/token in case DB write was bypassed in non-persistent unit test
    targeted_by_token: Dict[str, List[VulnerabilityRecord]] = {}
    for rec in targeted_records:
        for tok in _extract_advisory_tokens_for_scan(rec):
            targeted_by_token.setdefault(tok, []).append(rec)

    # 4. Reconcile full candidate pools (including identifier-matched GLOBAL CVE CNA / NVD rows)
    reconciled_by_comp: List[Tuple[CanonicalComponent, ReconciledAdvisory]] = []
    all_candidate_cves: List[str] = []
    targeted_ttl = max(0, int(getattr(settings, "TARGETED_REFRESH_TTL_SECONDS", 900) or 0))

    for idx, comp in enumerate(non_root):
        eco = canonicalize_ecosystem(comp.ecosystem)
        pkg_key = comp.name.lower()
        candidates = list(initial_by_comp.get(idx, []))

        idents = comp_idents_map.get(idx, [])
        if idents:
            ident_rows = repo.query_advisories_by_identifiers(
                db,
                identifiers=idents,
                sources=["osv", "ghsa", "nvd", "cve_cna"],
                include_inactive=True,
            )
            for row in ident_rows:
                if _advisory_applies_to_component(row, eco, pkg_key):
                    candidates.append(_advisory_row_to_record(row))

            for tok in idents:
                for rec in targeted_by_token.get(tok, []):
                    if _record_applies_to_component(rec, eco, pkg_key):
                        candidates.append(rec)

        reconciled_list = reconcile_component_advisories(
            candidates,
            ecosystem=eco,
            package_version=comp.version or "",
            expected_sources_config=expected_sources_config,
            targeted_status_by_key=targeted_status_by_key,
            targeted_errors_by_key=targeted_errors_by_key,
            targeted_validation_by_key=targeted_validation_by_key,
            checked_batch_sources=checked_batch_sources,
            live_source_errors=live_source_errors,
            cache_max_age_seconds=targeted_ttl,
        )
        for reconciled_adv in reconciled_list:
            reconciled_by_comp.append((comp, reconciled_adv))
            r_rec = reconciled_adv.record
            for tok in [r_rec.cve_id, *(r_rec.aliases or [])]:
                if isinstance(tok, str) and tok.strip().upper().startswith("CVE-"):
                    all_candidate_cves.append(tok.strip().upper())

    # 5. Apply authoritative CISA KEV enrichment strictly by exact CVE ID lookup
    kev_map = repo.get_active_kev_map(db, all_candidate_cves) if getattr(settings, "ENABLE_CISA_KEV", True) else {}

    freshness_report = get_intelligence_freshness_report(db)
    source_status_lookup = {s["source"]: s for s in freshness_report.get("sources", [])}

    findings: List[Dict[str, Any]] = []
    reconciled_conflict_count = 0
    incomplete_coverage_count = 0
    for comp, reconciled_adv in reconciled_by_comp:
        vuln = reconciled_adv.record
        eco = canonicalize_ecosystem(comp.ecosystem)
        kev_entry = None
        for tok in [vuln.cve_id, *(vuln.aliases or [])]:
            if isinstance(tok, str) and tok.strip().upper() in kev_map:
                kev_entry = kev_map[tok.strip().upper()]
                break
        is_kev = bool(vuln.is_kev or kev_entry is not None)
        upstream_severity = (vuln.severity or "UNKNOWN").upper()
        risk_severity = upstream_severity if upstream_severity != "UNKNOWN" else "MEDIUM"
        severity = upstream_severity
        score = _severity_to_score(risk_severity, is_kev)
        verified_fixed = clean_verified_fixed_versions(vuln.fixed_versions, ecosystem=eco)

        auth_sources = reconciled_adv.authoritative_sources or [
            s.strip().lower() for s in (vuln.source or "local").split(",") if s.strip()
        ]
        primary_src = auth_sources[0] if auth_sources else "local"
        src_info = source_status_lookup.get(primary_src, {})
        pub_iso = ensure_utc(vuln.published_at).isoformat() if vuln.published_at else None
        upd_iso = ensure_utc(vuln.source_updated_at).isoformat() if vuln.source_updated_at else None
        fetched_iso = ensure_utc(vuln.last_fetched_at).isoformat() if vuln.last_fetched_at else None
        validated_iso = ensure_utc(vuln.last_validated_at).isoformat() if vuln.last_validated_at else None

        conflict_info = reconciled_adv.source_conflict or {
            "has_conflict": None,
            "status": "INCOMPLETE_SOURCE_COVERAGE",
        }
        coverage_info = reconciled_adv.source_coverage or {}
        cov_complete = bool(coverage_info.get("coverage_complete", False))
        cov_status = coverage_info.get("coverage_status") or (
            "COMPLETE" if cov_complete else "INCOMPLETE_SOURCE_COVERAGE"
        )
        if not cov_complete:
            incomplete_coverage_count += 1

        has_conflict = bool(conflict_info.get("has_conflict") is True)
        if has_conflict:
            reconciled_conflict_count += 1

        uncertainty_notes = list(reconciled_adv.uncertainty or [])
        live_srcs = list(coverage_info.get("live_validated_sources") or [])
        cached_srcs = list(coverage_info.get("cached_sources") or [])
        stale_cache_srcs = list(coverage_info.get("stale_cache_sources") or [])
        err_srcs = coverage_info.get("error_sources") or {}
        raw_primary_freshness = src_info.get("freshness", "LOCAL_FIXTURE" if primary_src == "local" else "STALE")

        if primary_src == "local" or reconciled_adv.using_local_fallback:
            source_freshness = "LOCAL_FIXTURE"
            validation_status = "LOCAL_FALLBACK"
        elif not cov_complete:
            if live_srcs or cached_srcs:
                source_freshness = "PARTIAL_COVERAGE"
                validation_status = "PARTIAL_COVERAGE"
            elif err_srcs or live_osv_error:
                source_freshness = (
                    raw_primary_freshness
                    if raw_primary_freshness in ("DEGRADED", "UNAVAILABLE")
                    else "DEGRADED"
                )
                validation_status = "DEGRADED_STALE_CACHE" if stale_cache_srcs else "ERROR"
            else:
                source_freshness = "STALE"
                validation_status = "STALE_UNVALIDATED"
        elif cached_srcs:
            source_freshness = "CACHED_WITHIN_TTL"
            validation_status = "PARTIAL_CACHE_WITHIN_TTL" if live_srcs else "CACHED_WITHIN_TTL"
        else:
            source_freshness = "FRESH"
            validation_status = "LIVE_VALIDATED"

        if live_osv_error and primary_src != "local" and source_freshness in ("STALE", "DEGRADED", "UNAVAILABLE", "PARTIAL_COVERAGE"):
            msg = f"Live OSV scan-time lookup returned an error ({live_osv_error}); evaluated cached/synced record."
            if msg not in uncertainty_notes:
                uncertainty_notes.append(msg)

        # Keep confirmed upstream vulnerability existence confidence >= 0.80 so threat floors apply cleanly;
        # use source_coverage & source_conflict fields to expose fix/source completeness uncertainty.
        confidence = (
            0.80
            if (has_conflict or not cov_complete)
            else (0.95 if verified_fixed and cov_complete else 0.85)
        )
        if conflict_info.get("status") == "UNRESOLVED_CONFLICT":
            action = "investigate_conflict"
        elif verified_fixed:
            action = "upgrade"
        else:
            action = "investigate_mitigation"

        if not cov_complete:
            validation_scope_note = (
                "Incomplete coverage: stale or failed provider lookups are NOT counted as confirmed coverage; "
                "unchecked/errored feeds may carry newer revisions."
            )
        elif cached_srcs:
            validation_scope_note = (
                f"All configured authoritative feeds validated within policy (live: {', '.join(live_srcs) or 'none'}; "
                f"cached within TTL: {', '.join(cached_srcs)})."
            )
        else:
            validation_scope_note = "All configured authoritative feeds checked live during this scan."

        findings.append(
            {
                "component_purl": comp.purl,
                "component_name": comp.name,
                "category": "VULNERABILITY",
                "severity": severity,
                "score": score,
                "confidence": confidence,
                "title": vuln.title or f"Known vulnerability in {comp.name}",
                "description": vuln.description or f"{vuln.cve_id} affects {comp.name}@{comp.version}",
                "cve_id": vuln.cve_id,
                "evidence": {
                    "signal_type": "KNOWN_VULNERABILITY",
                    "component": comp.name,
                    "version": comp.version,
                    "ecosystem": eco,
                    "cve_id": vuln.cve_id,
                    "source_advisory_id": vuln.source_advisory_id or vuln.cve_id,
                    "aliases": vuln.aliases,
                    "severity": severity,
                    "upstream_severity": upstream_severity,
                    "risk_fallback_applied": upstream_severity == "UNKNOWN",
                    "cvss_score": vuln.cvss_score,
                    "source": ",".join(auth_sources),
                    "authoritative_sources": auth_sources,
                    "source_records": reconciled_adv.source_records,
                    "superseded_revisions": reconciled_adv.superseded_revisions,
                    "source_conflict": conflict_info,
                    "source_coverage": coverage_info,
                    "source_coverage_status": cov_status,
                    "source_validation": coverage_info.get("source_validation", {}),
                    "validation_status": validation_status,
                    "uncertainty": uncertainty_notes,
                    "using_local_fallback": reconciled_adv.using_local_fallback,
                    "is_kev": is_kev,
                    "kev_metadata": kev_entry,
                    "advisory_status": vuln.advisory_status or "ACTIVE",
                    "exploitability": "ACTIVE_EXPLOITATION_KEV" if is_kev else vuln.exploitability,
                    "fixed_versions": verified_fixed,
                    "affected_versions": vuln.affected_versions,
                    "affected_ranges": vuln.affected_ranges,
                    "references": vuln.references,
                    "published_at": pub_iso,
                    "source_updated_at": upd_iso,
                    "last_fetched_at": fetched_iso,
                    "last_validated_at": validated_iso,
                    "source_freshness": source_freshness,
                    "validation_scope_note": validation_scope_note,
                },
                "remediation": {
                    "action": action,
                    "reason": f"{vuln.cve_id or 'Known vulnerability'} affects this version",
                    "target_version": verified_fixed[0] if verified_fixed else None,
                    "conflict_detected": conflict_info.get("has_conflict"),
                    "conflict_status": conflict_info.get("status"),
                    "source_coverage_complete": cov_complete,
                    "missing_sources": coverage_info.get("missing_sources", []),
                    "uncertainty": uncertainty_notes,
                    "verification": "Re-scan after updating to verify the vulnerability is resolved",
                },
            }
        )

    cov_warning = None
    if incomplete_coverage_count > 0:
        cov_warning = (
            f"{incomplete_coverage_count} finding(s) have INCOMPLETE_SOURCE_COVERAGE across configured authoritative sources; "
            "targeted errors or unverified feeds may omit newer revisions."
        )

    stale_parts = [
        part
        for part in (
            freshness_report.get("stale_warning"),
            f"Live OSV scan-time verification failed ({live_osv_error}); used cached/local records."
            if live_osv_error
            else None,
            cov_warning,
        )
        if part
    ]

    provenance = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "overall_freshness": (
            "PARTIAL_COVERAGE"
            if (incomplete_coverage_count > 0 and freshness_report.get("overall_status") == "FRESH")
            else freshness_report.get("overall_status")
        ),
        "reconciled_with_conflicts": reconciled_conflict_count,
        "incomplete_coverage_count": incomplete_coverage_count,
        "targeted_revalidation": targeted_summary,
        "stale_warning": " | ".join(stale_parts) if stale_parts else None,
        "live_osv_error": live_osv_error,
        "sources": {
            s["source"]: {
                "status": s["freshness"],
                "freshness_scope": s.get("freshness_scope"),
                "timestamp_note": s.get("timestamp_note"),
                "last_success_at": s["last_success_at"],
                "last_source_update_at": s["last_source_update_at"],
                "last_error": s["last_error"],
            }
            for s in freshness_report.get("sources", [])
        },
    }
    return findings, provenance
