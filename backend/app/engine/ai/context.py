"""SecurityContext builder for AI Security Analyst.

Constructs comprehensive, ground-truth security context from the database,
active scan report, dependency graph, and intelligence findings.
Zero hallucination — missing data is explicitly recorded as UNKNOWN or UNAVAILABLE.
"""
import json
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.db import repositories as repo
from app.engine.intelligence.versioning import clean_verified_fixed_versions, resolve_component_safe_target_version

_PURL_ECOSYSTEM_MAP = {
    "npm": "npm",
    "pypi": "PyPI",
    "maven": "Maven",
    "golang": "Go",
    "go": "Go",
    "cargo": "Cargo",
    "nuget": "NuGet",
    "gem": "RubyGems",
    "composer": "Composer",
}

_META_ECOSYSTEM_MAP = {
    "npm": "npm",
    "node": "npm",
    "nodejs": "npm",
    "javascript": "npm",
    "typescript": "npm",
    "yarn": "npm",
    "pnpm": "npm",
    "pypi": "PyPI",
    "pip": "PyPI",
    "python": "PyPI",
    "poetry": "PyPI",
    "maven": "Maven",
    "java": "Maven",
    "golang": "Go",
    "go": "Go",
    "cargo": "Cargo",
    "rust": "Cargo",
    "crates.io": "Cargo",
    "nuget": "NuGet",
    "dotnet": "NuGet",
    "rubygems": "RubyGems",
    "gem": "RubyGems",
    "ruby": "RubyGems",
    "composer": "Composer",
    "packagist": "Composer",
    "php": "Composer",
}

_NPM_FORMATS = {"package_json", "package_lock_json", "yarn_lock", "pnpm_lock"}
_PYPI_FORMATS = {"requirements_txt", "poetry_lock", "pyproject_toml"}


def infer_component_ecosystem(
    purl: Optional[str] = None,
    raw_ecosystem: Optional[str] = None,
    input_format: Optional[str] = None,
) -> str:
    """Resolve canonical package ecosystem from PURL first, then component metadata, then unambiguous manifest format."""
    if isinstance(purl, str):
        stripped_purl = purl.strip()
        if stripped_purl.lower().startswith("pkg:"):
            purl_type = (
                stripped_purl[4:]
                .split("/", 1)[0]
                .split("@", 1)[0]
                .split("?", 1)[0]
                .split("#", 1)[0]
                .strip()
                .lower()
            )
            if purl_type in _PURL_ECOSYSTEM_MAP:
                return _PURL_ECOSYSTEM_MAP[purl_type]
            if purl_type and purl_type not in {"generic", "unknown"}:
                return purl_type

    if isinstance(raw_ecosystem, str):
        clean_raw = raw_ecosystem.strip()
        lower_raw = clean_raw.lower()
        if lower_raw in _META_ECOSYSTEM_MAP:
            return _META_ECOSYSTEM_MAP[lower_raw]
        if clean_raw and lower_raw not in {"unknown", "generic", "none", "n/a"}:
            return clean_raw

    fmt = (input_format or "").strip().lower()
    if fmt in _NPM_FORMATS or "package_json" in fmt or "package_lock" in fmt:
        return "npm"
    if fmt in _PYPI_FORMATS or "requirements" in fmt or "poetry" in fmt:
        return "PyPI"

    # Never assume CycloneDX/SPDX/unknown SBOMs default to Python
    return "UNKNOWN"


def clean_fixed_versions(raw_versions: Any, ecosystem: str = "") -> List[str]:
    """Normalize and filter verified fixed version strings from backend intelligence."""
    return clean_verified_fixed_versions(raw_versions, ecosystem=ecosystem)


def _infer_project_language(components: list, scans: list) -> str:
    """Derive project language/stack from observed component ecosystems rather than assuming Python."""
    ecosystems: List[str] = []
    for comp in components:
        eco = infer_component_ecosystem(
            getattr(comp, "purl", None),
            getattr(comp, "ecosystem", None),
        )
        if eco != "UNKNOWN" and eco not in ecosystems:
            ecosystems.append(eco)

    if ecosystems:
        label_map = {"npm": "JavaScript / TypeScript", "PyPI": "Python"}
        labels = [label_map.get(eco, eco) for eco in ecosystems]
        return ", ".join(labels)

    formats = {(getattr(s, "input_format", None) or "").lower() for s in scans}
    has_npm = any(fmt in _NPM_FORMATS or "package_json" in fmt or "package_lock" in fmt for fmt in formats)
    has_py = any(fmt in _PYPI_FORMATS or "requirements" in fmt or "poetry" in fmt for fmt in formats)
    if has_npm and has_py:
        return "JavaScript / TypeScript, Python"
    if has_npm:
        return "JavaScript / TypeScript"
    if has_py:
        return "Python"
    return "UNKNOWN"


def build_security_context(
    db: Session,
    project_id: str,
    scan_id: Optional[str] = None,
    finding_id: Optional[str] = None,
    component_purl: Optional[str] = None,
) -> Dict[str, Any]:
    """Construct canonical SecurityContext dictionary for AI analysis."""
    project = repo.get_project(db, project_id)
    if not project:
        raise ValueError(f"Project {project_id} not found")

    scans = repo.list_scans(db, project_id)
    scan = None
    if scan_id:
        scan = repo.get_scan(db, scan_id)
    elif scans:
        scan = scans[0]

    if not scan:
        return {
            "project": {
                "id": project.id,
                "name": project.name,
                "environment": project.environment,
                "criticality": project.criticality,
                "repository": project.repo_url or "UNKNOWN",
                "language": "UNKNOWN",
                "ecosystems": [],
            },
            "scan": {"status": "NO_SCANS_AVAILABLE", "evidence_scope": "STATIC_SBOM_ONLY"},
            "risk": {
                "score": 0.0,
                "level": "LOW",
                "confidence": 0.5,
                "evidence": [],
                "uncertainty": ["No scans available"],
            },
        }

    all_findings = repo.get_findings(db, scan.id)
    all_components = repo.get_components(db, scan.id)
    all_dependencies = repo.get_dependencies(db, scan.id)

    detected_ecosystems: List[str] = []
    for comp in all_components:
        eco = infer_component_ecosystem(comp.purl, comp.ecosystem)
        if eco != "UNKNOWN" and eco not in detected_ecosystems:
            detected_ecosystems.append(eco)

    context: Dict[str, Any] = {
        "project": {
            "id": project.id,
            "name": project.name,
            "environment": project.environment,
            "criticality": project.criticality,
            "repository": project.repo_url or "UNKNOWN",
            "language": _infer_project_language(all_components, scans),
            "ecosystems": detected_ecosystems,
        }
    }

    # 1. Scan details
    scan_provenance = getattr(scan, "provenance", None)
    manifest_path = scan_provenance.get("manifest_path") if isinstance(scan_provenance, dict) else None
    has_dependency_edges = len(all_dependencies) > 0
    explicit_manifest_fmt = (scan.input_format or "").lower() in {
        "package_json",
        "package_lock_json",
        "yarn_lock",
        "pnpm_lock",
        "requirements_txt",
        "poetry_lock",
        "pipfile_lock",
    }
    directness_verified = has_dependency_edges or explicit_manifest_fmt

    context["scan"] = {
        "scan_id": scan.id,
        "status": scan.status,
        "timestamp": str(scan.created_at),
        "input_format": scan.input_format or "UNKNOWN",
        "manifest_path": manifest_path,
        "data_quality": scan.data_quality or "UNKNOWN",
        "evidence_scope": "STATIC_SBOM_ONLY",
        "has_dependency_edges": has_dependency_edges,
        "directness_verified": directness_verified,
    }

    # 2. Risk breakdown
    metrics_breakdown = {}
    if scan.metrics_breakdown:
        try:
            metrics_breakdown = (
                json.loads(scan.metrics_breakdown)
                if isinstance(scan.metrics_breakdown, str)
                else scan.metrics_breakdown
            )
        except Exception:
            metrics_breakdown = {}

    project_uncertainties: List[str] = [
        "Dynamic runtime exploitability telemetry is NOT OBSERVED in static SBOM/manifest scans."
    ]
    has_dependency_edges = context["scan"]["has_dependency_edges"]
    if not has_dependency_edges:
        project_uncertainties.append(
            "Dependency relationship edges are unavailable in this scan; transitive blast radius cannot be determined."
        )

    context["risk"] = {
        "score": scan.overall_score or 0.0,
        "level": scan.risk_level or "LOW",
        "confidence": scan.confidence if scan.confidence is not None else None,
        "metrics_breakdown": metrics_breakdown,
        "uncertainty": project_uncertainties,
    }

    # 3. Policy details
    policies = repo.get_policies(db, project_id)
    active_policy = policies[0] if policies else None
    policy_rules = {}
    if active_policy and active_policy.rules:
        try:
            policy_rules = (
                json.loads(active_policy.rules)
                if isinstance(active_policy.rules, str)
                else active_policy.rules
            )
        except Exception:
            policy_rules = {}

    context["policy"] = {
        "decision": scan.policy_decision or "ALLOW",
        "rules_configured": policy_rules,
        "active_policy_name": active_policy.name if active_policy else "Default Security Gate",
    }

    # 4. Ingested components, dependency edges & findings
    context["summary"] = {
        "total_components": len(all_components),
        "total_dependency_edges": len(all_dependencies),
        "has_dependency_edges": has_dependency_edges,
        "dependency_graph_status": "AVAILABLE" if has_dependency_edges else "UNAVAILABLE",
        "total_findings": len(all_findings),
        "critical_count": sum(1 for f in all_findings if f.severity == "CRITICAL"),
        "high_count": sum(1 for f in all_findings if f.severity == "HIGH"),
        "medium_count": sum(1 for f in all_findings if f.severity in ("MEDIUM", "MODERATE")),
        "low_count": sum(1 for f in all_findings if f.severity == "LOW"),
    }

    comp_by_purl = {c.purl: c for c in all_components if c.purl}
    comp_by_name = {c.name.lower(): c for c in all_components if c.name}

    context["components"] = [
        {
            "name": c.name,
            "version": c.version,
            "purl": c.purl,
            "ecosystem": infer_component_ecosystem(c.purl, c.ecosystem, scan.input_format),
            "direct": c.is_direct if directness_verified else None,
            "directness_verified": directness_verified,
            "scope": c.scope,
        }
        for c in all_components
    ]

    # Precompute project-level dependency graph blast radius strictly from observed edges
    dependents_map: Dict[str, List[str]] = {}
    for edge in all_dependencies:
        if edge.child_purl and edge.parent_purl:
            dependents_map.setdefault(edge.child_purl, []).append(edge.parent_purl)

    if has_dependency_edges:
        top_dependencies = []
        for child_purl, parents in dependents_map.items():
            comp_obj = comp_by_purl.get(child_purl)
            top_dependencies.append(
                {
                    "component_purl": child_purl,
                    "component_name": comp_obj.name if comp_obj else child_purl,
                    "direct_dependents": len(set(parents)),
                    "affected_purls": sorted(set(parents)),
                }
            )
        top_dependencies.sort(key=lambda item: item["direct_dependents"], reverse=True)
        context["blast_radius"] = {
            "has_dependency_edges": True,
            "edge_count": len(all_dependencies),
            "status": "AVAILABLE",
            "top_dependencies": top_dependencies[:5],
        }
    else:
        context["blast_radius"] = {
            "has_dependency_edges": False,
            "edge_count": 0,
            "status": "DEPENDENCY_EDGES_MISSING",
            "top_dependencies": [],
            "note": (
                "Dependency relationship edges are missing in this scan; "
                "no dependency can be claimed to have the largest blast radius."
            ),
        }

    context["findings_catalog"] = []
    for f in all_findings:
        comp_obj = comp_by_purl.get(f.component_purl) or (
            comp_by_name.get(f.component_name.lower()) if f.component_name else None
        )
        f_ev = f.evidence or {}
        f_eco = infer_component_ecosystem(
            f.component_purl or (comp_obj.purl if comp_obj else None),
            comp_obj.ecosystem if comp_obj else f_ev.get("ecosystem"),
            scan.input_format,
        )
        context["findings_catalog"].append(
            {
                "id": f.id,
                "category": f.category,
                "component_name": f.component_name,
                "component_purl": f.component_purl,
                "ecosystem": f_eco,
                "severity": f.severity,
                "cve_id": f.cve_id or f.title,
                "title": f.title,
                "description": f.description or f.title,
                "score": f.score,
                "exploitability": f_ev.get("exploitability", "UNKNOWN"),
                "is_kev": bool(f_ev.get("is_kev", False)),
                "reachability": getattr(f, "reachability", None) or f_ev.get("reachability", "UNKNOWN"),
                "affected_versions": f_ev.get("affected_versions", []),
                "affected_ranges": f_ev.get("affected_ranges", []),
                "fixed_versions": clean_fixed_versions(f_ev.get("fixed_versions", []), ecosystem=f_eco),
                "source_conflict": f_ev.get("source_conflict"),
                "source_coverage": f_ev.get("source_coverage"),
            }
        )

    # Precompute deterministic per-component remediation target versions across ALL applicable findings
    comp_vuln_buckets: Dict[str, List[Dict[str, Any]]] = {}
    comp_eco_map: Dict[str, str] = {}
    comp_name_map: Dict[str, str] = {}
    for entry in context["findings_catalog"]:
        if (entry.get("category") or "").upper() not in ("VULNERABILITY", "KNOWN_VULNERABILITY"):
            continue
        ckey = (entry.get("component_purl") or (entry.get("component_name") or "").lower()).strip()
        if not ckey:
            continue
        comp_vuln_buckets.setdefault(ckey, []).append(entry)
        comp_eco_map.setdefault(ckey, entry.get("ecosystem") or "UNKNOWN")
        comp_name_map.setdefault(ckey, entry.get("component_name") or ckey)

    component_remediations: Dict[str, Dict[str, Any]] = {}
    for ckey, cfindings in comp_vuln_buckets.items():
        ceco = comp_eco_map[ckey]
        agg = resolve_component_safe_target_version(cfindings, ecosystem=ceco)
        component_remediations[ckey] = {
            "component_name": comp_name_map[ckey],
            "ecosystem": ceco,
            "target_version": agg.get("target_version"),
            "covered_cves": agg.get("covered_cves", []),
            "uncovered_cves": agg.get("uncovered_cves", []),
            "blocking_reasons": agg.get("blocking_reasons", []),
            "per_finding_fixed": agg.get("per_finding_fixed", {}),
            "source_coverage_complete": agg.get("source_coverage_complete", True),
            "missing_sources": agg.get("missing_sources", []),
        }
    context["component_remediations"] = component_remediations

    # 5. Targeted Finding / Component context if specified
    target_finding = None
    if finding_id:
        target_finding = next((f for f in all_findings if f.id == finding_id), None)
    elif component_purl:
        target_finding = next((f for f in all_findings if f.component_purl == component_purl), None)

    if target_finding:
        f_evidence = target_finding.evidence or {}
        f_remediation = target_finding.remediation or {}
        comp_obj = comp_by_purl.get(target_finding.component_purl) or (
            comp_by_name.get(target_finding.component_name.lower()) if target_finding.component_name else None
        )
        resolved_purl = target_finding.component_purl or (comp_obj.purl if comp_obj else None)
        resolved_eco = infer_component_ecosystem(
            resolved_purl,
            comp_obj.ecosystem if comp_obj else f_evidence.get("ecosystem"),
            scan.input_format,
        )
        verified_fixed = clean_fixed_versions(f_evidence.get("fixed_versions", []), ecosystem=resolved_eco)
        comp_key = (resolved_purl or (target_finding.component_name or "").lower()).strip()
        comp_agg = component_remediations.get(comp_key) or resolve_component_safe_target_version(
            [target_finding], ecosystem=resolved_eco
        )

        context["component"] = {
            "name": target_finding.component_name or (comp_obj.name if comp_obj else "unknown"),
            "version": f_evidence.get("version") or (comp_obj.version if comp_obj else "unknown"),
            "ecosystem": resolved_eco,
            "purl": resolved_purl,
            "scope": comp_obj.scope if comp_obj else "runtime",
            "direct": (comp_obj.is_direct if directness_verified else None) if comp_obj else None,
            "directness_verified": directness_verified,
            "safe_target_version": comp_agg.get("target_version"),
        }

        context["finding"] = {
            "finding_id": target_finding.id,
            "category": target_finding.category or "VULNERABILITY",
            "signal_type": target_finding.category or "KNOWN_VULNERABILITY",
            "component_purl": resolved_purl,
            "cve_id": target_finding.cve_id or target_finding.title,
            "severity": target_finding.severity,
            "finding_score": target_finding.score,
            "cvss_score": f_evidence.get("cvss_score"),
            "exploitability": f_evidence.get("exploitability", "UNKNOWN"),
            "is_kev": bool(f_evidence.get("is_kev", False)),
            "source": f_evidence.get("source", "OSV.dev"),
        }

        context["vulnerability"] = {
            "description": target_finding.description or target_finding.title,
            "affected_versions": f_evidence.get("affected_versions", []),
            "affected_ranges": f_evidence.get("affected_ranges", []),
            "fixed_versions": verified_fixed,
            "component_safe_target_version": comp_agg.get("target_version"),
            "co_occurring_cves": list((comp_agg.get("per_finding_fixed") or {}).keys()),
            "aggregation_blocking_reasons": comp_agg.get("blocking_reasons", []),
            "authoritative_sources": f_evidence.get("authoritative_sources", []),
            "source_records": f_evidence.get("source_records", []),
            "superseded_revisions": f_evidence.get("superseded_revisions", []),
            "source_conflict": f_evidence.get("source_conflict") or {"has_conflict": None, "status": "INCOMPLETE_SOURCE_COVERAGE"},
            "source_coverage": f_evidence.get("source_coverage") or {},
            "source_coverage_status": f_evidence.get("source_coverage_status"),
            "source_validation": f_evidence.get("source_validation") or {},
            "validation_status": f_evidence.get("validation_status"),
            "source_updated_at": f_evidence.get("source_updated_at"),
            "last_fetched_at": f_evidence.get("last_fetched_at"),
            "last_validated_at": f_evidence.get("last_validated_at"),
            "source_freshness": f_evidence.get("source_freshness"),
            "validation_scope_note": f_evidence.get("validation_scope_note"),
            "references": f_evidence.get("references", []),
        }

        dependents = [d for d in all_dependencies if d.child_purl == target_finding.component_purl]
        context["dependency"] = {
            "direct_dependents": len(dependents),
            "is_direct": (comp_obj.is_direct if directness_verified else None) if comp_obj else None,
            "directness_verified": directness_verified,
            "dependents_count": len(dependents),
            "has_dependency_edges": has_dependency_edges,
            "edge_count": len(all_dependencies),
        }

        context["reachability"] = {
            "status": getattr(target_finding, "reachability", None)
            or f_evidence.get("reachability", "UNKNOWN" if not has_dependency_edges else "DEPENDENCY_EDGE_ONLY"),
        }

        context["blast_radius"].update(
            {
                "affected_purls": [d.parent_purl for d in dependents],
                "impact_tier": (
                    "DIRECT"
                    if (comp_obj and comp_obj.is_direct)
                    else ("TRANSITIVE" if has_dependency_edges else "UNKNOWN")
                ),
            }
        )

        context["provenance"] = {
            "status": "INTEGRITY_SEALED" if scan.sbom_hash else "UNKNOWN",
            "hash": scan.sbom_hash or "NOT_AVAILABLE",
        }

        context["behavior"] = {
            "signals": [
                f.title
                for f in all_findings
                if f.category == "BEHAVIORAL" and f.component_purl == target_finding.component_purl
            ],
        }

        context["health"] = {
            "signals": [
                f.title
                for f in all_findings
                if f.category == "DEPENDENCY_HEALTH" and f.component_purl == target_finding.component_purl
            ],
        }

        context["remediation"] = {
            "action": f_remediation.get("action", "upgrade" if verified_fixed else "investigate_mitigation"),
            "recommended_action": f_remediation.get("recommended_action"),
            "target_versions": verified_fixed,
            "conflict_detected": (f_evidence.get("source_conflict") or {}).get("has_conflict"),
            "conflict_status": (f_evidence.get("source_conflict") or {}).get("status"),
            "source_coverage_complete": f_remediation.get("source_coverage_complete"),
            "missing_sources": f_remediation.get("missing_sources", []),
            "priority": f_remediation.get(
                "priority",
                "immediate" if target_finding.severity in ("CRITICAL", "HIGH") else "planned",
            ),
        }

        # Preserve deterministic uncertainty ordering while explicitly disclosing missing data, coverage gaps, and conflicts
        uncertainties: List[str] = []
        for u_note in f_evidence.get("uncertainty") or []:
            if isinstance(u_note, str) and u_note and u_note not in uncertainties:
                uncertainties.append(u_note)
        f_conflict = f_evidence.get("source_conflict") or {}
        if f_conflict.get("details") and (
            f_conflict.get("has_conflict") or f_conflict.get("status") == "INCOMPLETE_SOURCE_COVERAGE"
        ) and f_conflict["details"] not in uncertainties:
            uncertainties.append(str(f_conflict["details"]))
        f_coverage = f_evidence.get("source_coverage") or {}
        if f_coverage.get("coverage_complete") is False and not any("incomplete" in u.lower() for u in uncertainties):
            miss_list = ", ".join(f_coverage.get("missing_sources") or ["upstream feeds"])
            uncertainties.append(
                f"Authoritative source coverage is incomplete (unverified: {miss_list}); additional revisions may exist."
            )
        if f_evidence.get("source_freshness") in ("STALE", "DEGRADED", "UNAVAILABLE", "PARTIAL_COVERAGE"):
            stale_note = f"Source freshness is {f_evidence['source_freshness']}; verify upstream advisories if timely patching is critical."
            if stale_note not in uncertainties:
                uncertainties.append(stale_note)
        if f_evidence.get("exploitability", "UNKNOWN") == "UNKNOWN":
            uncertainties.append(
                "Exploitability has not been established from available evidence (exploitability: UNKNOWN)."
            )
        if not verified_fixed:
            if f_conflict.get("has_conflict"):
                uncertainties.append(
                    "Conflicting upstream advisory sources prevented selecting a single verified target version."
                )
            else:
                uncertainties.append("No verified fixed version is available in the current intelligence data.")
        if not has_dependency_edges:
            uncertainties.append(
                "Dependency relationship edges are unavailable in this scan; transitive blast radius is UNKNOWN."
            )
        uncertainties.append(
            "Static SBOM evidence only: runtime execution and dynamic exploitability are NOT OBSERVED."
        )
        context["risk"]["uncertainty"] = uncertainties

    elif component_purl:
        comp_obj = comp_by_purl.get(component_purl)
        if comp_obj:
            context["component"] = {
                "name": comp_obj.name,
                "version": comp_obj.version,
                "ecosystem": infer_component_ecosystem(comp_obj.purl, comp_obj.ecosystem, scan.input_format),
                "purl": comp_obj.purl,
                "scope": comp_obj.scope,
                "direct": comp_obj.is_direct,
            }

    return context
