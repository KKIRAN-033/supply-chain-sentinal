"""Remediation engine.

Generates verified, ecosystem-specific remediation guidance for each finding
using validated fixed version constraints and preserved manifest paths.
"""
import logging
import re
from typing import Optional

from app.engine.ai.context import infer_component_ecosystem
from app.engine.intelligence.versioning import (
    clean_verified_fixed_versions,
    is_target_version_safe,
    pick_primary_fixed_version,
    resolve_component_safe_target_version,
)

logger = logging.getLogger(__name__)

_SAFE_PKG_RE = re.compile(r"^[A-Za-z0-9@._/\-]+$")
_SAFE_VER_RE = re.compile(r"^[A-Za-z0-9._+\-~]+$")


def _build_ecosystem_fix_meta(
    ecosystem: str,
    package_name: Optional[str],
    target_version: Optional[str],
    manifest_path: Optional[str] = None,
    input_format: Optional[str] = None,
) -> tuple[list[str], list[str]]:
    eco_lower = (ecosystem or "").strip().lower()
    pkg = package_name.strip() if isinstance(package_name, str) else ""
    ver = target_version.strip() if isinstance(target_version, str) else ""
    safe_pkg = pkg if (pkg and _SAFE_PKG_RE.fullmatch(pkg)) else ""
    safe_ver = ver if (ver and _SAFE_VER_RE.fullmatch(ver)) else ""

    clean_path = manifest_path.strip() if isinstance(manifest_path, str) and manifest_path.strip() else None

    if eco_lower == "npm":
        files = [clean_path] if clean_path else ["package.json", "package-lock.json"]
        if clean_path and clean_path.endswith("package.json") and "package-lock.json" not in files:
            lock_sib = clean_path[: -len("package.json")] + "package-lock.json"
            files.append(lock_sib)
        commands = [f"npm install {safe_pkg}@{safe_ver}"] if (safe_pkg and safe_ver) else []
        return files, commands

    if eco_lower == "pypi":
        files = [clean_path] if clean_path else ["requirements.txt"]
        commands = [f"pip install {safe_pkg}=={safe_ver}"] if (safe_pkg and safe_ver) else []
        return files, commands

    if eco_lower == "maven":
        return ([clean_path] if clean_path else ["pom.xml"]), []
    if eco_lower == "go":
        return ([clean_path] if clean_path else ["go.mod"]), (
            [f"go get {safe_pkg}@v{safe_ver.lstrip('v')}"] if (safe_pkg and safe_ver) else []
        )
    if eco_lower == "cargo":
        return ([clean_path] if clean_path else ["Cargo.toml"]), (
            [f"cargo update -p {safe_pkg} --precise {safe_ver}"] if (safe_pkg and safe_ver) else []
        )
    if clean_path:
        return [clean_path], []
    fmt = (input_format or "").lower()
    if fmt in ("package_json", "package_lock_json", "yarn_lock", "pnpm_lock"):
        return ["package.json", "package-lock.json"], []
    if fmt in ("requirements_txt", "poetry_lock"):
        return ["requirements.txt"], []
    if fmt in ("cyclonedx", "spdx"):
        return ["sbom.json"], []
    return [], []


def generate_remediation(
    findings: list[dict],
    manifest_path: Optional[str] = None,
    input_format: Optional[str] = None,
) -> list[dict]:
    """Enrich findings with verified, component-aggregated, ecosystem-specific remediation guidance."""
    # Precompute aggregated safe upgrade target per (component, ecosystem) across ALL active VULNERABILITY findings
    vuln_groups: dict[tuple[str, str], list[dict]] = {}
    finding_keys: dict[int, tuple[str, str, str]] = {}

    for idx, finding in enumerate(findings):
        evidence = finding.get("evidence") or {}
        comp_purl = finding.get("component_purl")
        comp_name = finding.get("component_name") or evidence.get("component") or ""
        ecosystem = infer_component_ecosystem(
            purl=comp_purl,
            raw_ecosystem=evidence.get("ecosystem"),
            input_format=input_format,
        )
        comp_key = (comp_purl or comp_name.lower() or f"finding_{idx}").strip()
        grp_key = (comp_key, ecosystem)
        finding_keys[idx] = (comp_key, ecosystem, str(comp_name))
        if (finding.get("category") or "").upper() in ("VULNERABILITY", "KNOWN_VULNERABILITY"):
            vuln_groups.setdefault(grp_key, []).append(finding)

    group_resolutions = {
        grp_key: resolve_component_safe_target_version(grp_findings, ecosystem=grp_key[1])
        for grp_key, grp_findings in vuln_groups.items()
    }

    for idx, finding in enumerate(findings):
        existing = dict(finding.get("remediation") or {})
        category = finding.get("category", "")
        severity = finding.get("severity", "")
        evidence = finding.get("evidence") or {}

        comp_key, ecosystem, comp_name = finding_keys[idx]

        if category in ("VULNERABILITY", "KNOWN_VULNERABILITY"):
            agg = group_resolutions.get((comp_key, ecosystem)) or resolve_component_safe_target_version(
                [finding], ecosystem=ecosystem
            )
            verified_fixed = clean_verified_fixed_versions(evidence.get("fixed_versions", []), ecosystem=ecosystem)
            affected_ranges = evidence.get("affected_versions", []) or []
            single_candidate = pick_primary_fixed_version(verified_fixed, ecosystem=ecosystem)
            if single_candidate and not is_target_version_safe(
                single_candidate, affected_ranges, verified_fixed, ecosystem=ecosystem
            )[0]:
                single_candidate = None

            target_version = agg.get("target_version")
            blocking_reasons = agg.get("blocking_reasons") or []
            covered_cves = agg.get("covered_cves") or []
            src_cov = evidence.get("source_coverage") if isinstance(evidence.get("source_coverage"), dict) else {}
            cov_complete = bool(agg.get("source_coverage_complete", src_cov.get("coverage_complete", True)))
            missing_srcs = list(
                dict.fromkeys([*(agg.get("missing_sources") or []), *(src_cov.get("missing_sources") or [])])
            )
            src_conflict = evidence.get("source_conflict") if isinstance(evidence.get("source_conflict"), dict) else {}
            conflict_status = src_conflict.get("status") or (
                "COMPLETE" if cov_complete else "INCOMPLETE_SOURCE_COVERAGE"
            )

            files, commands = _build_ecosystem_fix_meta(
                ecosystem,
                comp_name,
                target_version,
                manifest_path=manifest_path,
                input_format=input_format,
            )

            existing["ecosystem"] = ecosystem
            existing["files"] = files
            existing["commands"] = commands
            existing["advisory_fixed_version"] = single_candidate
            existing["aggregated_cves"] = covered_cves or list((agg.get("per_finding_fixed") or {}).keys())
            existing["blocking_reasons"] = blocking_reasons
            existing["source_coverage_complete"] = cov_complete
            existing["missing_sources"] = missing_srcs
            existing["coverage_status"] = "COMPLETE" if cov_complete else "INCOMPLETE_SOURCE_COVERAGE"
            existing["conflict_status"] = src_conflict.get("status") or existing.get("conflict_status") or (
                "NO_CONFLICT_CONFIRMED" if cov_complete else "INCOMPLETE_SOURCE_COVERAGE"
            )
            if not cov_complete and missing_srcs:
                cov_warn = (
                    f"Authoritative source coverage is incomplete (unverified sources: {', '.join(missing_srcs)}); "
                    "target version reflects currently available sources only."
                )
                rem_unc = list(existing.get("uncertainty") or [])
                if cov_warn not in rem_unc:
                    rem_unc.append(cov_warn)
                existing["uncertainty"] = rem_unc

            if target_version:
                existing["action"] = "upgrade"
                existing["target_version"] = target_version
                if not cov_complete:
                    auth_label = ", ".join(evidence.get("authoritative_sources") or []) or "available upstream"
                    miss_label = ", ".join(missing_srcs) or "unverified authoritative feeds"
                    existing["recommended_action"] = (
                        f"Upgrade {comp_name} to {target_version} based on partial upstream coverage ({auth_label}) "
                        f"covering {', '.join(existing['aggregated_cves'])}; source coverage is incomplete "
                        f"(unverified: {miss_label}) — verify unchecked advisories before final sign-off"
                    )
                elif len(existing["aggregated_cves"]) > 1:
                    existing["recommended_action"] = (
                        f"Upgrade {comp_name} to {target_version} to remediate all "
                        f"{len(existing['aggregated_cves'])} applicable findings ({', '.join(existing['aggregated_cves'])})"
                    )
                else:
                    existing["recommended_action"] = f"Upgrade {comp_name} to verified fixed version {target_version}"
            else:
                existing["action"] = "investigate_mitigation"
                existing["target_version"] = None
                if blocking_reasons:
                    existing["recommended_action"] = (
                        f"No verified upgrade version covers all findings on {comp_name}: "
                        + "; ".join(blocking_reasons[:2])
                    )
                else:
                    existing["recommended_action"] = (
                        "No verified fixed version available in upstream intelligence; inspect advisory mitigations"
                    )
            existing["priority"] = "immediate" if severity in ("CRITICAL", "HIGH") else "planned"
            existing["verification"] = "Re-scan after updating to confirm vulnerability is resolved"

        elif category == "BEHAVIORAL":
            existing["ecosystem"] = ecosystem
            existing["recommended_action"] = "Review install scripts for suspicious behavior"
            existing["priority"] = "immediate" if severity in ("CRITICAL", "HIGH") else "soon"

        elif category == "TYPOSQUATTING":
            similar_to = evidence.get("similar_to", "")
            existing["ecosystem"] = ecosystem
            existing["recommended_action"] = f"Verify package identity. Did you mean '{similar_to}'?"
            existing["priority"] = "immediate"

        elif category == "REPUTATION":
            existing["ecosystem"] = ecosystem
            existing["recommended_action"] = "Replace with a trusted, maintained alternative"
            existing["priority"] = "immediate" if severity == "CRITICAL" else "planned"

        elif category == "DEPENDENCY_HEALTH":
            existing["ecosystem"] = ecosystem
            existing["recommended_action"] = "Pin dependency versions for reproducible builds"
            existing["priority"] = "planned"

        finding["remediation"] = existing

    return findings
