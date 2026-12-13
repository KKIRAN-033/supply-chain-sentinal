"""Ecosystem-aware version parser, range matcher, and verified-fix validator.

Uses `packaging.version` for PEP 440 (PyPI) and strict SemVer 2.0.0 rules
for npm/Go/Cargo/generic packages so pre-release precedence, compound ranges,
and multi-branch fixes are evaluated accurately without naive digit stripping.
"""
import re
from functools import cmp_to_key
from typing import Any, List, Optional, Tuple

from packaging.version import InvalidVersion, Version

_SEMVER_RE = re.compile(
    r"^v?(?P<major>0|[1-9]\d*)(?:\.(?P<minor>0|[1-9]\d*))?(?:\.(?P<patch>0|[1-9]\d*))?"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+(?P<build>[0-9A-Za-z.-]+))?$"
)

_ECOSYSTEM_ALIAS = {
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
    "go": "Go",
    "golang": "Go",
    "cargo": "Cargo",
    "rust": "Cargo",
    "crates.io": "Cargo",
    "rubygems": "RubyGems",
    "gem": "RubyGems",
    "nuget": "NuGet",
    "composer": "Composer",
    "global": "GLOBAL",
}


def canonicalize_ecosystem(ecosystem: Optional[str]) -> str:
    """Normalize ecosystem strings consistently."""
    if not ecosystem or not isinstance(ecosystem, str):
        return "UNKNOWN"
    raw = ecosystem.strip()
    if not raw:
        return "UNKNOWN"
    return _ECOSYSTEM_ALIAS.get(raw.lower(), raw)


_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")


def clean_verified_fixed_versions(raw_versions: Any, ecosystem: str = "") -> List[str]:
    """Filter valid, non-placeholder, non-commit-SHA fixed version strings from advisory metadata."""
    if not raw_versions or not isinstance(raw_versions, list):
        return []
    out: List[str] = []
    seen = set()
    for item in raw_versions:
        if not isinstance(item, str):
            continue
        ver = item.strip()
        if not ver or ver.lower() in {"none", "null", "unknown", "n/a", "na", "*"}:
            continue
        if _GIT_SHA_RE.fullmatch(ver) or not is_valid_version(ver, ecosystem):
            continue
        if ver not in seen:
            seen.add(ver)
            out.append(ver)
    return out


def _parse_semver(raw: str) -> Optional[Tuple[Tuple[int, int, int], int, Tuple[Tuple[int, Any], ...]]]:
    """Parse SemVer string into comparable tuple with proper pre-release precedence (build ignored per SemVer 2.0.0)."""
    m = _SEMVER_RE.match(raw.strip())
    if not m:
        return None
    major = int(m.group("major"))
    minor = int(m.group("minor") or 0)
    patch = int(m.group("patch") or 0)
    pre_str = m.group("pre")
    if not pre_str:
        # Stable release sorts strictly higher than any pre-release (tag=1)
        return ((major, minor, patch), 1, ())
    parts: List[Tuple[int, Any]] = []
    for tok in pre_str.split("."):
        if tok.isdigit():
            parts.append((0, int(tok)))
        else:
            parts.append((1, tok))
    return ((major, minor, patch), 0, tuple(parts))


def _compare_semver_tuples(a: Tuple, b: Tuple) -> int:
    if a[0] != b[0]:
        return -1 if a[0] < b[0] else 1
    if a[1] != b[1]:
        return -1 if a[1] < b[1] else 1
    # Both pre-releases: compare identifiers left to right per SemVer section 11.4
    pa, pb = a[2], b[2]
    for ida, idb in zip(pa, pb):
        if ida[0] != idb[0]:
            # Numeric identifiers ALWAYS have lower precedence than non-numeric
            return -1 if ida[0] < idb[0] else 1
        if ida[1] != idb[1]:
            return -1 if ida[1] < idb[1] else 1
    if len(pa) == len(pb):
        return 0
    return -1 if len(pa) < len(pb) else 1


def is_valid_version(version: Optional[str], ecosystem: str = "") -> bool:
    """Verify whether a string is a valid parseable version in its ecosystem."""
    if not version or not isinstance(version, str):
        return False
    cleaned = version.strip()
    if not cleaned or cleaned in {"*", "latest", "unknown", "None"}:
        return False
    eco = canonicalize_ecosystem(ecosystem).lower()
    if eco == "pypi":
        try:
            Version(cleaned)
            return True
        except InvalidVersion:
            return _parse_semver(cleaned) is not None
    if _parse_semver(cleaned) is not None:
        return True
    try:
        Version(cleaned)
        return True
    except InvalidVersion:
        return False


def compare_versions(v1: str, v2: str, ecosystem: str = "") -> Optional[int]:
    """Compare two version strings (-1, 0, 1), or None if either cannot be parsed safely."""
    s1 = (v1 or "").strip()
    s2 = (v2 or "").strip()
    if not s1 or not s2:
        return None
    eco = canonicalize_ecosystem(ecosystem).lower()

    if eco == "pypi":
        try:
            pv1, pv2 = Version(s1), Version(s2)
            return -1 if pv1 < pv2 else (1 if pv1 > pv2 else 0)
        except InvalidVersion:
            pass

    sv1 = _parse_semver(s1)
    sv2 = _parse_semver(s2)
    if sv1 is not None and sv2 is not None:
        return _compare_semver_tuples(sv1, sv2)

    try:
        pv1, pv2 = Version(s1.lstrip("v")), Version(s2.lstrip("v"))
        return -1 if pv1 < pv2 else (1 if pv1 > pv2 else 0)
    except InvalidVersion:
        return None


def _expand_caret(base_ver: str) -> Optional[List[str]]:
    sv = _parse_semver(base_ver)
    if not sv:
        return None
    major, minor, patch = sv[0]
    if major > 0:
        upper = f"{major + 1}.0.0-0"
    elif minor > 0:
        upper = f"0.{minor + 1}.0-0"
    else:
        upper = f"0.0.{patch + 1}-0"
    return [f">={base_ver}", f"<{upper}"]


def _expand_tilde(base_ver: str) -> Optional[List[str]]:
    sv = _parse_semver(base_ver)
    if not sv:
        return None
    major, minor, _ = sv[0]
    return [f">={base_ver}", f"<{major}.{minor + 1}.0-0"]


def _eval_single_comparator(version: str, clause: str, ecosystem: str = "") -> Optional[bool]:
    c = clause.strip()
    if not c:
        return None
    if c == "*":
        return True

    if c.startswith("^"):
        expanded = _expand_caret(c[1:].strip())
        if not expanded:
            return None
        return all(_eval_single_comparator(version, sub, ecosystem) is True for sub in expanded)

    if c.startswith("~") and not c.startswith("~="):
        expanded = _expand_tilde(c[1:].strip())
        if not expanded:
            return None
        return all(_eval_single_comparator(version, sub, ecosystem) is True for sub in expanded)

    if c.startswith("~="):
        base = c[2:].strip()
        parts = base.split(".")
        cmp_ge = compare_versions(version, base, ecosystem)
        if cmp_ge is None:
            return None
        if len(parts) >= 2:
            prefix = ".".join(parts[:-1])
            upper_parts = [int(p) for p in prefix.split(".") if p.isdigit()]
            if upper_parts:
                upper_parts[-1] += 1
                upper = ".".join(str(x) for x in upper_parts)
                cmp_lt = compare_versions(version, upper, ecosystem)
                if cmp_lt is None:
                    return None
                return cmp_ge >= 0 and cmp_lt < 0
        return cmp_ge >= 0

    for op in ("<=", ">=", "!=", "==", "<", ">", "="):
        if c.startswith(op):
            rhs = c[len(op) :].strip()
            cmp_res = compare_versions(version, rhs, ecosystem)
            if cmp_res is None:
                return None
            if op == "<=":
                return cmp_res <= 0
            if op == ">=":
                return cmp_res >= 0
            if op == "<":
                return cmp_res < 0
            if op == ">":
                return cmp_res > 0
            if op == "!=":
                return cmp_res != 0
            return cmp_res == 0

    cmp_eq = compare_versions(version, c, ecosystem)
    if cmp_eq is not None:
        return cmp_eq == 0
    return version == c


def _eval_osv_range_dict(version: str, range_obj: dict, ecosystem: str = "") -> Optional[bool]:
    """Evaluate structured OSV range events: [{introduced}, {fixed}|{last_affected}], ignoring GIT commit SHAs."""
    if str(range_obj.get("type") or "").strip().upper() == "GIT":
        return None
    events = range_obj.get("events")
    if (not isinstance(events, list) or not events) and any(
        k in range_obj for k in ("introduced", "fixed", "last_affected")
    ):
        synth_events = []
        if "introduced" in range_obj and range_obj.get("introduced") is not None:
            synth_events.append({"introduced": range_obj.get("introduced")})
        else:
            synth_events.append({"introduced": "0"})
        if "fixed" in range_obj and range_obj.get("fixed") is not None:
            synth_events.append({"fixed": range_obj.get("fixed")})
        if "last_affected" in range_obj and range_obj.get("last_affected") is not None:
            synth_events.append({"last_affected": range_obj.get("last_affected")})
        events = synth_events
    if not isinstance(events, list) or not events:
        return None

    in_span = False
    resolved_any = False
    for ev in events:
        if not isinstance(ev, dict):
            continue
        if "introduced" in ev:
            intro = str(ev["introduced"]).strip()
            if intro == "0":
                in_span = True
                resolved_any = True
            else:
                cmp_val = compare_versions(version, intro, ecosystem)
                if cmp_val is None:
                    return None
                resolved_any = True
                if cmp_val >= 0:
                    in_span = True
        elif "fixed" in ev:
            fixed = str(ev["fixed"]).strip()
            cmp_val = compare_versions(version, fixed, ecosystem)
            if cmp_val is None:
                return None
            resolved_any = True
            if in_span and cmp_val >= 0:
                in_span = False
        elif "last_affected" in ev:
            last_aff = str(ev["last_affected"]).strip()
            cmp_val = compare_versions(version, last_aff, ecosystem)
            if cmp_val is None:
                return None
            resolved_any = True
            if in_span and cmp_val > 0:
                in_span = False

    return in_span if resolved_any else None


def is_version_in_range(version: str, expr: Any, ecosystem: str = "") -> Optional[bool]:
    """Evaluate whether `version` satisfies an affected version range expression or OSV range dict."""
    if not is_valid_version(version, ecosystem):
        return None

    if isinstance(expr, dict):
        return _eval_osv_range_dict(version, expr, ecosystem)

    if not isinstance(expr, str):
        return None
    raw = expr.strip()
    if not raw:
        return None

    # Support OR expressions (`||`)
    if "||" in raw:
        branch_results = [is_version_in_range(version, part.strip(), ecosystem) for part in raw.split("||")]
        if any(r is True for r in branch_results):
            return True
        if all(r is False for r in branch_results if branch_results):
            return False
        return None

    # Comma-separated or space-separated AND clauses (e.g. ">=1.0.0, <1.2.3" or ">= 1.0.0 < 1.2.3")
    if "," in raw:
        tokens = [t.strip() for t in raw.split(",") if t.strip()]
    else:
        tokens = re.findall(r"(?:<=|>=|!=|==|~=|[<>=\^~])\s*[^\s,]+|[^\s,]+", raw)
        # Rejoin bare operator tokens if split by whitespace (e.g., "< 4.17.21")
        merged: List[str] = []
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok in {"<=", ">=", "!=", "==", "~=", "<", ">", "=", "^", "~"} and i + 1 < len(tokens):
                merged.append(f"{tok}{tokens[i + 1]}")
                i += 2
            else:
                merged.append(tok)
                i += 1
        tokens = merged

    if not tokens:
        return None

    results = [_eval_single_comparator(version, tok, ecosystem) for tok in tokens]
    if any(r is None for r in results):
        return None
    return all(r is True for r in results)


def is_version_affected(version: str, affected_ranges: list, ecosystem: str = "") -> Optional[bool]:
    """Return True if affected, False if confirmed unaffected by all ranges, or None if indeterminate."""
    if not affected_ranges or not is_valid_version(version, ecosystem):
        return None

    filtered_ranges = [
        expr
        for expr in affected_ranges
        if not (isinstance(expr, dict) and str(expr.get("type") or "").strip().upper() == "GIT")
    ]
    if not filtered_ranges:
        return None

    saw_unknown = False
    for expr in filtered_ranges:
        matched = is_version_in_range(version, expr, ecosystem)
        if matched is True:
            return True
        if matched is None:
            saw_unknown = True

    return None if saw_unknown else False


def pick_primary_fixed_version(fixed_versions: list, ecosystem: str = "") -> Optional[str]:
    """Return the lowest verified fixed version that respects ecosystem ordering (safe non-breaking preference)."""
    cleaned = clean_verified_fixed_versions(fixed_versions)
    if not cleaned:
        return None
    if len(cleaned) == 1:
        return cleaned[0] if is_valid_version(cleaned[0], ecosystem) else None

    valid = [v for v in cleaned if is_valid_version(v, ecosystem)]
    if not valid:
        return None

    def _cmp(a: str, b: str) -> int:
        res = compare_versions(a, b, ecosystem)
        return res if res is not None else 0

    return sorted(valid, key=cmp_to_key(_cmp))[0]


def is_target_version_safe(
    target_version: Optional[str],
    affected_ranges: list,
    verified_fixed_versions: list,
    ecosystem: str = "",
) -> Tuple[bool, str]:
    """Strictly verify whether `target_version` mitigates an advisory without inventing fixes.

    Rules:
    - If `verified_fixed_versions` is empty, NO target version can be verified safe.
    - If `target_version` falls inside any `affected_ranges`, reject.
    - Never assume a numerically higher version is fixed unless either explicitly listed in
      `verified_fixed_versions` OR strictly outside finite parsed `affected_ranges` and >= a fixed version.
    """
    cleaned_fixed = clean_verified_fixed_versions(verified_fixed_versions)
    if not cleaned_fixed:
        return False, "No verified fixed version is declared for this finding."

    if not target_version or not is_valid_version(target_version, ecosystem):
        return False, "Target version is missing or invalid for this package ecosystem."

    target_clean = target_version.strip()

    # Check if target matches an explicit verified fixed version
    explicit_match = any(compare_versions(target_clean, fx, ecosystem) == 0 for fx in cleaned_fixed)

    # Validate against known affected ranges
    if affected_ranges:
        aff_check = is_version_affected(target_clean, affected_ranges, ecosystem)
        if aff_check is True:
            return False, f"Target version {target_clean} remains inside affected range ({affected_ranges})."
        if aff_check is None and not explicit_match:
            return False, f"Target version {target_clean} could not be verified outside unparsed advisory ranges."

        # Check at least one verified fixed version is <= target_clean
        meets_fixed = False
        for fx in cleaned_fixed:
            if is_valid_version(fx, ecosystem):
                cmp_res = compare_versions(target_clean, fx, ecosystem)
                if cmp_res is not None and cmp_res >= 0:
                    meets_fixed = True
                    break
        if not explicit_match and not meets_fixed:
            return False, f"Target version {target_clean} is below verified fixed version(s) {cleaned_fixed}."

        # Without explicit match in verified_fixed_versions, ensure it does not exceed fixed merely across unverified constraints
        if not explicit_match:
            # Verify all affected ranges explicitly evaluated False AND compare >= verified fixed
            return True, f"Target version {target_clean} is verified outside affected range and >= verified fixed version."
        return True, f"Target version {target_clean} matches verified fixed version and is outside affected range."

    # Without affected_ranges, require an explicit match in verified_fixed_versions rather than assuming higher numbers are safe
    if explicit_match:
        return True, f"Target version {target_clean} matches verified fixed version."
    return (
        False,
        f"Target version {target_clean} is not in verified fixed versions {cleaned_fixed} and affected range bounds are missing.",
    )


def _extract_finding_constraints(finding: Any, ecosystem: str = "") -> Tuple[str, str, bool, list, list]:
    """Normalize finding dict or ORM object into (cve_id, category, is_suppressed, affected_ranges, fixed_versions)."""
    if isinstance(finding, dict):
        cat = str(finding.get("category") or finding.get("signal_type") or "VULNERABILITY").strip().upper()
        suppressed = bool(finding.get("is_suppressed", False))
        cve = str(finding.get("cve_id") or finding.get("title") or finding.get("id") or "FINDING").strip()
        ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        affected = list(
            ev.get("affected_ranges")
            or ev.get("affected_versions")
            or finding.get("affected_ranges")
            or finding.get("affected_versions")
            or []
        )
        raw_fixed = ev.get("fixed_versions") if "fixed_versions" in ev else finding.get("fixed_versions", [])
        return cve, cat, suppressed, affected, clean_verified_fixed_versions(raw_fixed, ecosystem=ecosystem)

    cat = str(getattr(finding, "category", None) or "VULNERABILITY").strip().upper()
    suppressed = bool(getattr(finding, "is_suppressed", False))
    cve = str(getattr(finding, "cve_id", None) or getattr(finding, "title", None) or getattr(finding, "id", None) or "FINDING").strip()
    ev = getattr(finding, "evidence", None)
    ev = ev if isinstance(ev, dict) else {}
    affected = list(ev.get("affected_ranges") or ev.get("affected_versions") or [])
    raw_fixed = ev.get("fixed_versions", [])
    return cve, cat, suppressed, affected, clean_verified_fixed_versions(raw_fixed, ecosystem=ecosystem)


def _extract_finding_conflict(finding: Any) -> dict:
    if isinstance(finding, dict):
        ev = finding.get("evidence")
        ev = ev if isinstance(ev, dict) else {}
        sc = ev.get("source_conflict") or finding.get("source_conflict")
        return sc if isinstance(sc, dict) else {}
    ev = getattr(finding, "evidence", None)
    ev = ev if isinstance(ev, dict) else {}
    sc = ev.get("source_conflict")
    return sc if isinstance(sc, dict) else {}


def _extract_finding_coverage(finding: Any) -> dict:
    if isinstance(finding, dict):
        ev = finding.get("evidence")
        ev = ev if isinstance(ev, dict) else {}
        cov = ev.get("source_coverage") or finding.get("source_coverage")
        if isinstance(cov, dict) and cov:
            return cov
        sc = ev.get("source_conflict") or finding.get("source_conflict")
        if isinstance(sc, dict) and "coverage_complete" in sc:
            return {
                "coverage_complete": bool(sc.get("coverage_complete")),
                "missing_sources": list(sc.get("missing_sources") or []),
                "coverage_status": sc.get("status") or ("COMPLETE" if sc.get("coverage_complete") else "INCOMPLETE_SOURCE_COVERAGE"),
            }
        return {}
    ev = getattr(finding, "evidence", None)
    ev = ev if isinstance(ev, dict) else {}
    cov = ev.get("source_coverage")
    if isinstance(cov, dict) and cov:
        return cov
    sc = ev.get("source_conflict")
    if isinstance(sc, dict) and "coverage_complete" in sc:
        return {
            "coverage_complete": bool(sc.get("coverage_complete")),
            "missing_sources": list(sc.get("missing_sources") or []),
            "coverage_status": sc.get("status") or ("COMPLETE" if sc.get("coverage_complete") else "INCOMPLETE_SOURCE_COVERAGE"),
        }
    return {}


def resolve_component_safe_target_version(component_findings: list, ecosystem: str = "") -> dict:
    """Compute a deterministic target version that satisfies ALL applicable vulnerability advisories on a component.

    Never invents a fixed version when advisory metadata is missing or unreconciled across sources,
    and explicitly tracks whether authoritative source coverage was complete or partial.
    """
    applicable: List[Tuple[str, list, list]] = []
    per_finding_fixed: dict[str, Optional[str]] = {}
    blocking_reasons: List[str] = []
    missing_fix_cves: List[str] = []
    source_conflicts: List[dict] = []
    missing_sources_set: set[str] = set()
    coverage_warnings: List[str] = []
    all_cov_complete = True

    for item in component_findings or []:
        cve, cat, suppressed, affected, fixed = _extract_finding_constraints(item, ecosystem=ecosystem)
        if suppressed or cat not in {"VULNERABILITY", "KNOWN_VULNERABILITY"}:
            continue
        applicable.append((cve, affected, fixed))
        per_finding_fixed[cve] = pick_primary_fixed_version(fixed, ecosystem=ecosystem)
        conflict = _extract_finding_conflict(item)
        if conflict.get("has_conflict"):
            source_conflicts.append({"cve_id": cve, **conflict})
        cov = _extract_finding_coverage(item)
        if cov and cov.get("coverage_complete") is False:
            all_cov_complete = False
            for ms in cov.get("missing_sources") or []:
                missing_sources_set.add(str(ms))
            coverage_warnings.append(
                f"{cve}: incomplete authoritative source coverage (missing: {', '.join(cov.get('missing_sources') or ['upstream'])})"
            )
        if not fixed:
            missing_fix_cves.append(cve)
            if conflict.get("has_conflict") and conflict.get("resolution") == "UNRESOLVED_CONFLICT":
                blocking_reasons.append(
                    conflict.get("details")
                    or f"Conflicting upstream advisory fixed versions for {cve} could not be reconciled cleanly."
                )
            else:
                blocking_reasons.append(f"No verified fixed version is declared in upstream advisory metadata for {cve}.")

    missing_sources = sorted(missing_sources_set)

    if not applicable:
        return {
            "target_version": None,
            "blocking_reasons": [],
            "covered_cves": [],
            "uncovered_cves": [],
            "per_finding_fixed": {},
            "candidates_evaluated": [],
            "source_conflicts": [],
            "source_coverage_complete": True,
            "missing_sources": [],
            "coverage_warnings": [],
        }

    all_cves = [cve for cve, _, _ in applicable]

    if missing_fix_cves:
        return {
            "target_version": None,
            "blocking_reasons": blocking_reasons,
            "covered_cves": [],
            "uncovered_cves": missing_fix_cves,
            "per_finding_fixed": per_finding_fixed,
            "candidates_evaluated": [],
            "source_conflicts": source_conflicts,
            "source_coverage_complete": all_cov_complete,
            "missing_sources": missing_sources,
            "coverage_warnings": coverage_warnings,
        }

    # Collect and sort all unique valid candidate fixed versions ascending
    candidate_set = []
    seen = set()
    for _, _, fixed in applicable:
        for ver in fixed:
            if ver not in seen and is_valid_version(ver, ecosystem):
                seen.add(ver)
                candidate_set.append(ver)

    def _cmp(a: str, b: str) -> int:
        res = compare_versions(a, b, ecosystem)
        return res if res is not None else 0

    candidates = sorted(candidate_set, key=cmp_to_key(_cmp))

    for cand in candidates:
        all_ok = True
        for cve, affected, fixed in applicable:
            safe, _ = is_target_version_safe(cand, affected, fixed, ecosystem=ecosystem)
            if not safe:
                all_ok = False
                break
        if all_ok:
            return {
                "target_version": cand,
                "blocking_reasons": [],
                "covered_cves": all_cves,
                "uncovered_cves": [],
                "per_finding_fixed": per_finding_fixed,
                "candidates_evaluated": candidates,
                "source_conflicts": source_conflicts,
                "source_coverage_complete": all_cov_complete,
                "missing_sources": missing_sources,
                "coverage_warnings": coverage_warnings,
            }

    # Explain clearly why no single candidate satisfies all constraints (e.g., missing range bounds or disjoint branches)
    highest = candidates[-1] if candidates else None
    fail_reasons: List[str] = []
    uncovered: List[str] = []
    if highest:
        for cve, affected, fixed in applicable:
            safe, why = is_target_version_safe(highest, affected, fixed, ecosystem=ecosystem)
            if not safe:
                uncovered.append(cve)
                fail_reasons.append(f"{cve}: {why}")
    return {
        "target_version": None,
        "blocking_reasons": fail_reasons or ["No verified version satisfies every applicable advisory constraint."],
        "covered_cves": [c for c in all_cves if c not in uncovered],
        "uncovered_cves": uncovered or all_cves,
        "per_finding_fixed": per_finding_fixed,
        "candidates_evaluated": candidates,
        "source_conflicts": source_conflicts,
        "source_coverage_complete": all_cov_complete,
        "missing_sources": missing_sources,
        "coverage_warnings": coverage_warnings,
    }
