"""Format detection and multi-format SBOM / manifest parser.

Supports:
1. package.json
2. requirements.txt
3. package-lock.json (v1, v2, v3)
4. poetry.lock
5. CycloneDX JSON SBOM
6. SPDX JSON SBOM
7. go.mod (Go modules)
8. Cargo.toml (Rust / crates.io)

All formats converge into a list of CanonicalComponent with real dependency relationships.
ZERO hardcoding. Real structural relationships only.
"""
import json
import re
import logging
import tomllib
from typing import Optional, Dict, Any, List, Tuple
from urllib.parse import quote

from app.core.constants import InputFormat
from app.schemas.components import CanonicalComponent

logger = logging.getLogger(__name__)


def detect_format(raw_content: str, hint: str = "auto") -> InputFormat:
    """Detect input format strictly from content and schema.
    
    File extensions or hints alone are NEVER sufficient.
    Content structure and schema are validated.
    """
    if not raw_content or not raw_content.strip():
        return InputFormat.UNKNOWN

    content = raw_content.strip()

    # 1. Check for poetry.lock (TOML format with [[package]])
    if "[[package]]" in content and ("name =" in content or "version =" in content):
        try:
            parsed_toml = tomllib.loads(content)
            if isinstance(parsed_toml.get("package"), list) and any(
                isinstance(p, dict) and p.get("name") for p in parsed_toml["package"]
            ):
                return InputFormat.POETRY_LOCK
        except tomllib.TOMLDecodeError:
            return InputFormat.UNKNOWN

    # 1b. Check for Cargo.toml (Rust TOML manifest with [package] or [dependencies])
    if ("[package]" in content or "[dependencies]" in content or "[dev-dependencies]" in content or "[workspace]" in content) and "[[package]]" not in content:
        try:
            parsed_toml = tomllib.loads(content)
            has_pkg = isinstance(parsed_toml.get("package"), dict) and bool(parsed_toml["package"].get("name"))
            has_deps = any(
                isinstance(parsed_toml.get(sec), dict)
                for sec in ("dependencies", "dev-dependencies", "build-dependencies")
            )
            if has_pkg and (has_deps or "edition" in parsed_toml["package"]):
                return InputFormat.CARGO_TOML
            if has_deps:
                return InputFormat.CARGO_TOML
        except tomllib.TOMLDecodeError:
            return InputFormat.UNKNOWN

    # 2. Check for JSON content
    if content.startswith("{") or (content.startswith("[") and not content.startswith("[[")):
        try:
            data = json.loads(content)
        except (json.JSONDecodeError, RecursionError):
            return InputFormat.MALFORMED_JSON

        if isinstance(data, dict):
            # CycloneDX Detection
            bom_format = str(data.get("bomFormat", "")).lower()
            schema = str(data.get("$schema", "")).lower()
            if bom_format == "cyclonedx" or "cyclonedx" in schema or ("specVersion" in data and "components" in data):
                return InputFormat.CYCLONEDX_JSON

            # SPDX Detection
            if "spdxVersion" in data or "SPDXID" in data or "spdx" in schema or ("packages" in data and "dataLicense" in data):
                return InputFormat.SPDX_JSON

            # package-lock.json Detection (v1, v2, v3)
            if "lockfileVersion" in data:
                return InputFormat.PACKAGE_LOCK_JSON

            # package.json Detection — require dependency objects or explicit npm package indicators
            npm_dep_keys = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
            has_npm_deps = any(isinstance(data.get(k), dict) for k in npm_dep_keys)
            has_npm_manifest_shape = (
                isinstance(data.get("scripts"), dict)
                or (isinstance(data.get("name"), str) and isinstance(data.get("version"), str) and ("main" in data or "module" in data or "exports" in data or "private" in data or "license" in data or "engines" in data))
            )
            if has_npm_deps or has_npm_manifest_shape:
                return InputFormat.PACKAGE_JSON

            # If a valid JSON hint was given, honor it
            if hint and hint != "auto":
                mapping = {
                    "cyclonedx": InputFormat.CYCLONEDX_JSON,
                    "cyclonedx_json": InputFormat.CYCLONEDX_JSON,
                    "spdx": InputFormat.SPDX_JSON,
                    "spdx_json": InputFormat.SPDX_JSON,
                    "package_json": InputFormat.PACKAGE_JSON,
                    "package_lock": InputFormat.PACKAGE_LOCK_JSON,
                    "package_lock_json": InputFormat.PACKAGE_LOCK_JSON,
                }
                if hint.lower() in mapping:
                    return mapping[hint.lower()]

            # Unknown JSON (valid JSON object, but unsupported schema)
            return InputFormat.UNKNOWN_JSON
        elif isinstance(data, list):
            # Unknown JSON array
            return InputFormat.UNKNOWN_JSON

    # 3. Check for requirements.txt (Python dependencies)
    lines = [l.strip() for l in content.split("\n") if l.strip()]
    if lines:
        meaningful = [l for l in lines if not l.startswith(("#", "-r", "-c", "-i", "--"))]
        req_with_spec = re.compile(
            r'^[a-zA-Z0-9][a-zA-Z0-9._\-\[\]]*\s*(?:===|==|~=|!=|<=|>=|<|>|@)\s*[^\s;]+(?:\s*,\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[^\s;]+)*(?:\s*;.*)?$'
        )
        req_bare = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._\-\[\]]*(?:\s*;.*)?$')
        if meaningful:
            strong_matches = sum(1 for l in meaningful if req_with_spec.match(l.split(" #")[0].strip()))
            all_valid = sum(1 for l in meaningful if req_with_spec.match(l.split(" #")[0].strip()) or req_bare.match(l.split(" #")[0].strip()))
            if strong_matches >= 1 and (all_valid / len(meaningful)) >= 0.4:
                return InputFormat.REQUIREMENTS_TXT

    # 4. Check for go.mod (Go modules manifest)
    if _looks_like_go_mod(content):
        return InputFormat.GO_MOD

    # Check hint fallback
    if hint and hint != "auto":
        mapping = {
            "cyclonedx": InputFormat.CYCLONEDX_JSON,
            "cyclonedx_json": InputFormat.CYCLONEDX_JSON,
            "spdx": InputFormat.SPDX_JSON,
            "spdx_json": InputFormat.SPDX_JSON,
            "package_json": InputFormat.PACKAGE_JSON,
            "requirements_txt": InputFormat.REQUIREMENTS_TXT,
            "package_lock": InputFormat.PACKAGE_LOCK_JSON,
            "package_lock_json": InputFormat.PACKAGE_LOCK_JSON,
            "poetry_lock": InputFormat.POETRY_LOCK,
            "go_mod": InputFormat.GO_MOD,
            "go.mod": InputFormat.GO_MOD,
            "cargo_toml": InputFormat.CARGO_TOML,
            "cargo.toml": InputFormat.CARGO_TOML,
        }
        if hint.lower() in mapping:
            return mapping[hint.lower()]

    return InputFormat.UNKNOWN


def parse(raw_content: str, fmt: InputFormat) -> list[CanonicalComponent]:
    """Route to the appropriate parser."""
    parsers = {
        InputFormat.CYCLONEDX_JSON: _parse_cyclonedx,
        InputFormat.SPDX_JSON: _parse_spdx,
        InputFormat.PACKAGE_JSON: _parse_package_json,
        InputFormat.REQUIREMENTS_TXT: _parse_requirements_txt,
        InputFormat.PACKAGE_LOCK_JSON: _parse_package_lock,
        InputFormat.POETRY_LOCK: _parse_poetry_lock,
        InputFormat.GO_MOD: _parse_go_mod,
        InputFormat.CARGO_TOML: _parse_cargo_toml,
    }
    parser_fn = parsers.get(fmt)
    if not parser_fn:
        raise ValueError(f"Unsupported format: {fmt.value if hasattr(fmt, 'value') else fmt}")
    return parser_fn(raw_content)


def extract_provenance(raw_content: str, fmt: InputFormat) -> dict:
    """Extract provenance and specification metadata from SBOM content."""
    meta = {
        "format": fmt.value if hasattr(fmt, "value") else str(fmt),
        "spec_version": None,
        "serial_number": None,
        "tools": [],
        "authors": [],
        "timestamp": None,
    }
    try:
        if fmt == InputFormat.CYCLONEDX_JSON:
            data = json.loads(raw_content)
            meta["spec_version"] = str(data.get("specVersion", "")) or None
            meta["serial_number"] = data.get("serialNumber")
            metadata = data.get("metadata", {})
            meta["timestamp"] = metadata.get("timestamp")
            tools = metadata.get("tools", [])
            if isinstance(tools, list):
                meta["tools"] = [t.get("name", str(t)) if isinstance(t, dict) else str(t) for t in tools]
            elif isinstance(tools, dict):
                components = tools.get("components", [])
                meta["tools"] = [c.get("name", "") for c in components if isinstance(c, dict)]
            authors = metadata.get("authors", [])
            if isinstance(authors, list):
                meta["authors"] = [a.get("name", str(a)) if isinstance(a, dict) else str(a) for a in authors]

        elif fmt == InputFormat.SPDX_JSON:
            data = json.loads(raw_content)
            meta["spec_version"] = data.get("spdxVersion")
            meta["serial_number"] = data.get("documentNamespace") or data.get("SPDXID")
            creation = data.get("creationInfo", {})
            meta["timestamp"] = creation.get("created")
            creators = creation.get("creators", [])
            for c in creators:
                if str(c).startswith("Tool:"):
                    meta["tools"].append(str(c).replace("Tool:", "").strip())
                elif str(c).startswith("Person:") or str(c).startswith("Organization:"):
                    meta["authors"].append(str(c).strip())
    except Exception as e:
        logger.warning(f"Error extracting provenance: {e}")
    return meta


# ---------- 1. CycloneDX JSON ----------

def _infer_cyclonedx_ecosystem(comp: dict, purl: str = "") -> str:
    """Determine CycloneDX component ecosystem strictly from PURL first, then properties (never group/language)."""
    from_purl = _ecosystem_from_purl(purl)
    if from_purl:
        return from_purl
    for prop in comp.get("properties") or []:
        if not isinstance(prop, dict):
            continue
        pname = str(prop.get("name") or "").lower()
        pval = str(prop.get("value") or "").strip().lower()
        if any(k in pname for k in ("ecosystem", "package:type")) and pval:
            return pval
    return "generic"


def _parse_cyclonedx(raw: str) -> list[CanonicalComponent]:
    data = json.loads(raw)
    components = []
    comp_by_ref: Dict[str, CanonicalComponent] = {}

    # 1. Root component from metadata if present
    metadata = data.get("metadata", {})
    root_comp_data = metadata.get("component")
    root_ref = None
    if root_comp_data and isinstance(root_comp_data, dict):
        r_name = root_comp_data.get("name", "application")
        r_version = root_comp_data.get("version", "")
        r_purl = root_comp_data.get("purl", "")
        r_eco = _infer_cyclonedx_ecosystem(root_comp_data, r_purl)
        if not r_purl:
            child_ecos = {
                _ecosystem_from_purl(c.get("purl", ""))
                for c in data.get("components", [])
                if isinstance(c, dict) and _ecosystem_from_purl(c.get("purl", ""))
            }
            if len(child_ecos) == 1:
                r_eco = next(iter(child_ecos))
            r_purl = _generate_purl(r_eco, r_name, r_version)
        root_ref = root_comp_data.get("bom-ref") or r_purl or r_name
        root_comp = CanonicalComponent(
            component_id=root_ref,
            name=r_name,
            version=r_version,
            ecosystem=r_eco,
            purl=r_purl,
            scope="root",
            is_direct=True,
            dependencies=[],
        )
        components.append(root_comp)
        comp_by_ref[root_ref] = root_comp
        if r_purl:
            comp_by_ref[r_purl] = root_comp
        comp_by_ref[r_name] = root_comp

    # 2. Components list — default is_direct=False unless relationships explicitly establish directness
    raw_components = data.get("components", [])
    if not isinstance(raw_components, list):
        raw_components = []
    name_to_comp: Dict[str, CanonicalComponent] = {}
    for comp in raw_components:
        if not isinstance(comp, dict):
            continue
        name = comp.get("name", "")
        version = comp.get("version", "")
        purl = comp.get("purl", "")
        ecosystem = _infer_cyclonedx_ecosystem(comp, purl)
        scope = str(comp.get("scope", "required") or "required").lower()
        if scope == "excluded":
            continue
        scope_mapped = "development" if scope == "optional" else "runtime"
        bom_ref = comp.get("bom-ref") or purl or name

        licenses = []
        raw_licenses = comp.get("licenses", [])
        if isinstance(raw_licenses, list):
            for lic in raw_licenses:
                if isinstance(lic, dict) and isinstance(lic.get("license"), dict):
                    lid = lic["license"].get("id", lic["license"].get("name", ""))
                    if lid:
                        licenses.append(lid)

        c = CanonicalComponent(
            component_id=bom_ref,
            name=name,
            version=version,
            ecosystem=ecosystem,
            purl=purl or _generate_purl(ecosystem, name, version),
            scope=scope_mapped,
            is_direct=False,
            licenses=licenses,
            dependencies=[],
        )
        components.append(c)
        comp_by_ref[bom_ref] = c
        if purl:
            comp_by_ref[purl] = c
        if name:
            name_to_comp.setdefault(name, c)

    # 3. Explicit dependency relationships from "dependencies" array
    dep_entries = data.get("dependencies", [])
    if not isinstance(dep_entries, list):
        dep_entries = []
    all_child_refs = set()
    has_explicit_edges = False
    for dep_entry in dep_entries:
        if not isinstance(dep_entry, dict):
            continue
        parent_ref = dep_entry.get("ref", "")
        depends_on = dep_entry.get("dependsOn", [])
        parent_comp = comp_by_ref.get(parent_ref) or name_to_comp.get(parent_ref)
        if parent_comp and isinstance(depends_on, list) and depends_on:
            for child_ref in depends_on:
                if not isinstance(child_ref, str) or not child_ref:
                    continue
                has_explicit_edges = True
                all_child_refs.add(child_ref)
                child_comp = comp_by_ref.get(child_ref) or name_to_comp.get(child_ref)
                if child_comp:
                    target_identifier = child_comp.purl or child_comp.name
                    if target_identifier not in parent_comp.dependencies:
                        parent_comp.dependencies.append(target_identifier)

    if root_ref and root_ref in comp_by_ref and has_explicit_edges:
        root_deps = set(comp_by_ref[root_ref].dependencies)
        for c in components:
            if c != comp_by_ref[root_ref]:
                c.is_direct = (c.purl in root_deps or c.name in root_deps or c.component_id in root_deps)
    elif has_explicit_edges:
        for c in components:
            if c.scope != "root" and (c.purl in all_child_refs or c.component_id in all_child_refs or c.name in all_child_refs):
                c.is_direct = False
            elif c.scope != "root" and c.dependencies:
                c.is_direct = True

    return components


# ---------- 2. SPDX JSON ----------

def _parse_spdx(raw: str) -> list[CanonicalComponent]:
    data = json.loads(raw)
    components = []
    packages = data.get("packages", [])
    if not isinstance(packages, list):
        packages = []
    relationships = data.get("relationships", [])
    if not isinstance(relationships, list):
        relationships = []

    spdx_map: Dict[str, CanonicalComponent] = {}
    name_map: Dict[str, CanonicalComponent] = {}
    doc_direct_ids: set[str] = set()

    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        spdx_id = pkg.get("SPDXID", "")
        name = pkg.get("name", "")
        version = pkg.get("versionInfo", "")
        purl = ""
        ext_refs = pkg.get("externalRefs", [])
        if isinstance(ext_refs, list):
            for ref in ext_refs:
                if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                    purl = ref.get("referenceLocator", "")
                    break
        ecosystem = _ecosystem_from_purl(purl) or "generic"

        licenses = []
        concluded = pkg.get("licenseConcluded")
        if concluded and concluded != "NOASSERTION":
            licenses.append(concluded)
        declared = pkg.get("licenseDeclared")
        if declared and declared != "NOASSERTION" and declared not in licenses:
            licenses.append(declared)

        c = CanonicalComponent(
            component_id=spdx_id,
            name=name,
            version=version,
            ecosystem=ecosystem,
            purl=purl or _generate_purl(ecosystem, name, version),
            is_direct=False,
            licenses=licenses,
            dependencies=[],
        )
        components.append(c)
        if spdx_id:
            spdx_map[spdx_id] = c
        if purl:
            spdx_map[purl] = c
        if name:
            name_map.setdefault(name, c)

    doc_id = str(data.get("SPDXID") or "SPDXRef-DOCUMENT")
    for rel in relationships:
        if not isinstance(rel, dict):
            continue
        elem = rel.get("spdxElementId", "")
        rel_type = rel.get("relationshipType", "")
        related = rel.get("relatedSpdxElement", "")

        parent_id = None
        child_id = None

        if rel_type in ("DEPENDS_ON", "DESCRIBES"):
            parent_id = elem
            child_id = related
        elif rel_type == "DEPENDENCY_OF":
            parent_id = related
            child_id = elem
        elif rel_type == "CONTAINS" and elem == doc_id:
            parent_id = elem
            child_id = related

        if parent_id == doc_id:
            child_comp = spdx_map.get(child_id) or name_map.get(child_id)
            if child_comp:
                child_comp.is_direct = True
                doc_direct_ids.add(child_comp.purl or child_comp.component_id)
            continue

        if parent_id and child_id:
            parent_comp = spdx_map.get(parent_id) or name_map.get(parent_id)
            child_comp = spdx_map.get(child_id) or name_map.get(child_id)
            if parent_comp and child_comp:
                child_target = child_comp.purl or child_comp.name
                if child_target not in parent_comp.dependencies:
                    parent_comp.dependencies.append(child_target)
                # Preserve is_direct if explicitly described by SPDXRef-DOCUMENT
                if (child_comp.purl or child_comp.component_id) not in doc_direct_ids and rel_type in ("DEPENDS_ON", "DEPENDENCY_OF"):
                    child_comp.is_direct = False

    return components


# ---------- 3. package.json ----------

def _parse_package_json(raw: str) -> list[CanonicalComponent]:
    data = json.loads(raw)
    components = []

    app_name = data.get("name", "app")
    app_version = data.get("version", "1.0.0")
    app_purl = f"pkg:npm/{app_name}@{app_version}" if app_version else f"pkg:npm/{app_name}"

    root_deps: List[str] = []

    dep_sections = [
        ("dependencies", "runtime", True),
        ("devDependencies", "development", True),
        ("peerDependencies", "runtime", True),
        ("optionalDependencies", "runtime", True),
    ]

    for dep_type, scope, is_direct in dep_sections:
        deps = data.get(dep_type, {})
        if isinstance(deps, dict):
            for name, version_spec in deps.items():
                raw_spec = str(version_spec).strip() if version_spec else ""
                clean_ver = re.sub(r'^[><=!~^]+', '', raw_spec).strip()
                purl = _generate_purl("npm", name, clean_ver or raw_spec)
                is_pinned = _is_npm_pinned(raw_spec)

                components.append(CanonicalComponent(
                    component_id=name,
                    name=name,
                    version=clean_ver or raw_spec,
                    version_requirement=raw_spec,
                    resolved_version=(clean_ver or raw_spec) if is_pinned is True else None,
                    ecosystem="npm",
                    purl=purl,
                    scope=scope,
                    is_direct=is_direct,
                    is_pinned=is_pinned,
                    dependencies=[],
                ))
                root_deps.append(purl)

    # Create root application component so that root -> direct dependency edges exist in graph
    root_comp = CanonicalComponent(
        component_id=app_name,
        name=app_name,
        version=app_version,
        ecosystem="npm",
        purl=app_purl,
        scope="root",
        is_direct=True,
        dependencies=root_deps,
    )
    components.insert(0, root_comp)

    # Attach package.json scripts strictly to the ROOT component (ISS-28)
    scripts = data.get("scripts", {})
    if isinstance(scripts, dict):
        script_names_of_interest = ["preinstall", "postinstall", "install", "prepare", "prepublish"]
        install_scripts = [f"{k}: {scripts[k]}" for k in script_names_of_interest if k in scripts]
        if install_scripts:
            root_comp.install_scripts = install_scripts

    return components


# ---------- 4. requirements.txt ----------

def _parse_requirements_txt(raw: str) -> list[CanonicalComponent]:
    components = []
    root_deps: List[str] = []

    for line in raw.strip().split("\n"):
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Split inline comments (handles both " #" and "\t#")
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        if not line:
            continue

        match = re.match(
            r'^([a-zA-Z0-9._-]+)(?:\[[^\]]*\])?\s*([><=!~^]=?\s*[\d.a-zA-Z*+-]+(?:\s*,\s*[><=!~^]=?\s*[\d.a-zA-Z*+-]+)*)?',
            line,
        )
        if match:
            name = match.group(1).strip()
            version_spec = (match.group(2) or "").strip()
            is_pinned = _is_python_pinned(version_spec)
            # Only treat exact == pins as installed exact versions (never turn >=2.0,<3.0 into 2.0 — ISS-40)
            version = ""
            if is_pinned:
                version = re.sub(r'^===?\s*', '', version_spec.split(",")[0]).strip()
            purl = _generate_purl("pypi", name, version)

            components.append(CanonicalComponent(
                component_id=name,
                name=name,
                version=version,
                version_requirement=version_spec,
                resolved_version=version if is_pinned else None,
                ecosystem="pypi",
                purl=purl,
                scope="runtime",
                is_direct=True,
                is_pinned=is_pinned,
                dependencies=[],
            ))
            root_deps.append(purl)

    # Root application node: Project -> direct dependencies
    root_comp = CanonicalComponent(
        component_id="project-root",
        name="project-root",
        version="1.0.0",
        ecosystem="pypi",
        purl="pkg:pypi/project-root@1.0.0",
        scope="root",
        is_direct=True,
        dependencies=root_deps,
    )
    components.insert(0, root_comp)

    return components


# ---------- 5. package-lock.json (v1, v2, v3) ----------

def _parse_package_lock(raw: str) -> list[CanonicalComponent]:
    data = json.loads(raw)
    components = []
    seen_purls = set()
    comp_map: Dict[str, CanonicalComponent] = {}

    root_name = data.get("name", "app")
    root_version = data.get("version", "1.0.0")
    root_purl = f"pkg:npm/{root_name}@{root_version}" if root_version else f"pkg:npm/{root_name}"

    root_comp = CanonicalComponent(
        component_id=root_name,
        name=root_name,
        version=root_version,
        ecosystem="npm",
        purl=root_purl,
        scope="root",
        is_direct=True,
        dependencies=[],
    )
    components.append(root_comp)
    comp_map[root_name] = root_comp
    comp_map[""] = root_comp

    # Lockfile v2 & v3 format ("packages" key)
    packages = data.get("packages", {})
    if packages and isinstance(packages, dict):
        root_pkg = packages.get("", {}) if isinstance(packages.get(""), dict) else {}
        root_declared_deps = dict(root_pkg.get("dependencies") or {})
        root_declared_dev_deps = dict(root_pkg.get("devDependencies") or {})
        root_declared_opt_deps = dict(root_pkg.get("optionalDependencies") or {})
        root_declared_peer_deps = dict(root_pkg.get("peerDependencies") or {})
        all_root_declared = (
            set(root_declared_deps)
            | set(root_declared_dev_deps)
            | set(root_declared_opt_deps)
            | set(root_declared_peer_deps)
        )
        path_map: Dict[str, CanonicalComponent] = {"": root_comp}

        # First pass: Create all components keyed strictly by full path (ISS-29)
        for path, info in packages.items():
            if not path or path == "" or not isinstance(info, dict):
                continue
            parts = path.split("node_modules/")
            name = parts[-1]
            if not name:
                continue

            version = str(info.get("version") or "")
            # Direct ONLY if declared in root package.json (never assume len(parts) == 2 — hoisted transitives!)
            is_direct = name in all_root_declared and len(parts) == 2
            dev = bool(info.get("dev", False)) or (
                is_direct and name in root_declared_dev_deps and name not in root_declared_deps
            )
            scope = "development" if dev else "runtime"
            is_pinned = _is_npm_pinned(version)
            purl = _generate_purl("npm", name, version)

            comp = CanonicalComponent(
                component_id=path,
                name=name,
                version=version,
                ecosystem="npm",
                purl=purl,
                scope=scope,
                is_direct=is_direct,
                is_pinned=is_pinned,
                dependencies=[],
            )
            if purl not in seen_purls:
                seen_purls.add(purl)
                components.append(comp)
            path_map[path] = comp

        def _resolve_npm_path(parent_path: str, child_name: str) -> Optional[CanonicalComponent]:
            # Walk up the node_modules nesting chain per Node.js resolution rules
            if parent_path:
                prefix = parent_path
                while prefix:
                    candidate = f"{prefix}/node_modules/{child_name}"
                    if candidate in path_map:
                        return path_map[candidate]
                    idx = prefix.rfind("/node_modules/")
                    if idx == -1:
                        break
                    prefix = prefix[:idx]
            return path_map.get(f"node_modules/{child_name}")

        # Link root dependencies
        for dep_name in dict.fromkeys(
            list(root_declared_deps)
            + list(root_declared_dev_deps)
            + list(root_declared_opt_deps)
            + list(root_declared_peer_deps)
        ):
            target = _resolve_npm_path("", dep_name)
            if target and target.purl not in root_comp.dependencies:
                root_comp.dependencies.append(target.purl)

        # Second pass: Extract real dependencies per package using full path lookup
        for path, info in packages.items():
            if not path or path == "" or not isinstance(info, dict):
                continue
            parent_comp = path_map.get(path)
            if not parent_comp:
                continue

            for dep_key in ("dependencies", "optionalDependencies", "peerDependencies"):
                pkg_deps = info.get(dep_key)
                if isinstance(pkg_deps, dict):
                    for child_name in pkg_deps.keys():
                        child_comp = _resolve_npm_path(path, child_name)
                        if child_comp:
                            target_id = child_comp.purl
                            if target_id not in parent_comp.dependencies:
                                parent_comp.dependencies.append(target_id)

    # Lockfile v1 fallback ("dependencies" key) — two-pass to resolve forward requires & preserve nested deps
    elif "dependencies" in data and isinstance(data.get("dependencies"), dict):
        v1_nodes: list[tuple[CanonicalComponent, dict, str]] = []
        v1_path_map: Dict[str, CanonicalComponent] = {}

        def _collect_v1(deps_dict: dict, parent_node: CanonicalComponent, parent_key: str, is_root: bool):
            for name, info in deps_dict.items():
                if not isinstance(info, dict):
                    continue
                version = str(info.get("version") or "")
                dev = bool(info.get("dev", False))
                scope = "development" if dev else "runtime"
                is_pinned = _is_npm_pinned(version)
                purl = _generate_purl("npm", name, version)
                node_key = f"{parent_key}/node_modules/{name}" if parent_key else f"node_modules/{name}"

                comp = CanonicalComponent(
                    component_id=node_key,
                    name=name,
                    version=version,
                    ecosystem="npm",
                    purl=purl,
                    scope=scope,
                    is_direct=is_root,
                    is_pinned=is_pinned,
                    dependencies=[],
                )
                if purl not in seen_purls:
                    seen_purls.add(purl)
                    components.append(comp)
                if comp.purl not in parent_node.dependencies:
                    parent_node.dependencies.append(comp.purl)
                v1_path_map[node_key] = comp
                v1_nodes.append((comp, info, node_key))

                sub_deps = info.get("dependencies")
                if isinstance(sub_deps, dict) and sub_deps:
                    _collect_v1(sub_deps, comp, node_key, is_root=False)

        def _resolve_v1(parent_key: str, req_name: str) -> Optional[CanonicalComponent]:
            prefix = parent_key
            while prefix:
                cand = f"{prefix}/node_modules/{req_name}"
                if cand in v1_path_map:
                    return v1_path_map[cand]
                idx = prefix.rfind("/node_modules/")
                if idx == -1:
                    break
                prefix = prefix[:idx]
            return v1_path_map.get(f"node_modules/{req_name}")

        _collect_v1(data["dependencies"], root_comp, "", is_root=True)
        for comp, info, node_key in v1_nodes:
            reqs = info.get("requires")
            if isinstance(reqs, dict):
                for req_name in reqs.keys():
                    req_comp = _resolve_v1(node_key, req_name)
                    if req_comp and req_comp.purl not in comp.dependencies:
                        comp.dependencies.append(req_comp.purl)

    return components


# ---------- 6. poetry.lock ----------

def _pep503_normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").strip()).lower()


def _parse_poetry_lock(raw: str) -> list[CanonicalComponent]:
    """Parse poetry.lock via Python 3.11 stdlib tomllib (supports Poetry 1.2+ groups — ISS-40)."""
    components = []
    comps_by_norm: Dict[str, List[CanonicalComponent]] = {}
    dep_mappings: list[tuple[CanonicalComponent, List[str]]] = []

    root_comp = CanonicalComponent(
        component_id="poetry-project",
        name="poetry-project",
        version="1.0.0",
        ecosystem="pypi",
        purl="pkg:pypi/poetry-project@1.0.0",
        scope="root",
        is_direct=True,
        dependencies=[],
    )
    components.append(root_comp)

    data = tomllib.loads(raw)
    for pkg in data.get("package", []):
        if not isinstance(pkg, dict) or not pkg.get("name"):
            continue
        name = str(pkg["name"]).strip()
        version = str(pkg.get("version") or "").strip()
        groups = pkg.get("groups")
        category = str(pkg.get("category") or "main").strip().lower()
        if isinstance(groups, list) and groups:
            is_dev = all(str(g).lower() in ("dev", "test", "lint", "docs") for g in groups)
        else:
            is_dev = category == "dev"
        scope = "development" if is_dev else "runtime"
        is_pinned = bool(version)
        purl = _generate_purl("pypi", name, version)
        norm = _pep503_normalize(name)

        comp = CanonicalComponent(
            component_id=purl,
            name=name,
            version=version,
            ecosystem="pypi",
            purl=purl,
            scope=scope,
            is_direct=False,
            is_pinned=is_pinned,
            dependencies=[],
        )
        components.append(comp)
        comps_by_norm.setdefault(norm, []).append(comp)

        pkg_deps = pkg.get("dependencies")
        if isinstance(pkg_deps, dict):
            dep_mappings.append((comp, [_pep503_normalize(d) for d in pkg_deps.keys()]))

    transitive_purls = set()
    for parent_comp, children in dep_mappings:
        for child_norm in children:
            for child_comp in comps_by_norm.get(child_norm, []):
                if child_comp.purl not in parent_comp.dependencies:
                    parent_comp.dependencies.append(child_comp.purl)
                transitive_purls.add(child_comp.purl)

    for comp in components:
        if comp is not root_comp:
            if comp.purl not in transitive_purls:
                comp.is_direct = True
                if comp.purl not in root_comp.dependencies:
                    root_comp.dependencies.append(comp.purl)

    return components


_GO_MODULE_RE = re.compile(r"^module\s+(?:\"([^\"]+)\"|([^\s]+))")
_GO_DIRECTIVE_RE = re.compile(r"^go\s+\d+\.\d+(?:\.\d+)?\s*(?://.*)?$")
_GO_REQUIRE_SINGLE_RE = re.compile(
    r"^require\s+(?:\"([^\"]+)\"|([^\s]+))\s+(v\d+\.\d+\.\d+[^\s]*)\s*(?://(.*))?$"
)
_GO_REQUIRE_ENTRY_RE = re.compile(
    r"^(?:\"([^\"]+)\"|([^\s]+))\s+(v\d+\.\d+\.\d+[^\s]*)\s*(?://(.*))?$"
)


def _looks_like_go_mod(content: str) -> bool:
    """Strictly detect Go module manifests from content (requires module line + go or require directive)."""
    has_module = False
    has_go_or_require = False
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if _GO_MODULE_RE.match(line):
            has_module = True
        elif _GO_DIRECTIVE_RE.match(line) or line.startswith("require ") or line == "require (" or line == "require(":
            has_go_or_require = True
        if has_module and has_go_or_require:
            return True
    return False


def _parse_go_mod(raw: str) -> list[CanonicalComponent]:
    """Parse go.mod extracting module root, direct requires, and // indirect requires.

    Never fabricates parent->child edges for indirect dependencies since go.mod does not
    declare the transitive dependency graph itself.
    """
    module_name = ""
    entries: dict[tuple[str, str], bool] = {}  # (module_path, version) -> is_direct
    in_require_block = False

    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue

        if in_require_block:
            if line.startswith(")"):
                in_require_block = False
                continue
            m = _GO_REQUIRE_ENTRY_RE.match(line)
            if m:
                mod_path = (m.group(1) or m.group(2) or "").strip()
                ver = (m.group(3) or "").strip()
                comment = (m.group(4) or "").lower()
                is_direct = "indirect" not in comment
                key = (mod_path, ver)
                if mod_path and ver:
                    entries[key] = entries.get(key, False) or is_direct
            continue

        mod_match = _GO_MODULE_RE.match(line)
        if mod_match and not module_name:
            module_name = (mod_match.group(1) or mod_match.group(2) or "").strip()
            continue

        if re.match(r"^require\s*\(\s*(?://.*)?$", line):
            in_require_block = True
            continue

        single_match = _GO_REQUIRE_SINGLE_RE.match(line)
        if single_match:
            mod_path = (single_match.group(1) or single_match.group(2) or "").strip()
            ver = (single_match.group(3) or "").strip()
            comment = (single_match.group(4) or "").lower()
            is_direct = "indirect" not in comment
            key = (mod_path, ver)
            if mod_path and ver:
                entries[key] = entries.get(key, False) or is_direct

    root_name = module_name or "go-module"
    root_purl = _generate_purl("golang", root_name, "")
    root_comp = CanonicalComponent(
        component_id=root_purl,
        name=root_name,
        version="",
        ecosystem="golang",
        purl=root_purl,
        scope="root",
        is_direct=True,
        dependencies=[],
    )
    components: list[CanonicalComponent] = [root_comp]

    for (mod_path, ver), is_direct in entries.items():
        purl = _generate_purl("golang", mod_path, ver)
        comp = CanonicalComponent(
            component_id=purl,
            name=mod_path,
            version=ver,
            version_requirement=ver,
            resolved_version=None,  # go.mod declares MVS requirements; exact graph requires go list -m all
            ecosystem="golang",
            purl=purl,
            scope="runtime",
            is_direct=is_direct,
            is_pinned=True,
            dependencies=[],
        )
        components.append(comp)
        if is_direct and purl not in root_comp.dependencies:
            root_comp.dependencies.append(purl)

    return components


def _is_cargo_pinned(version: str) -> bool:
    """Return True if a Cargo version requirement is strictly pinned (=1.2.3 or exact semver)."""
    v = (version or "").strip()
    if not v or v == "*":
        return False
    if v.startswith("="):
        return bool(re.fullmatch(r"=\s*\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", v))
    if v.startswith(("^", "~", ">", "<")):
        return False
    # Bare semver in Cargo.toml acts as caret requirement (^1.2.3), not strictly exact
    return False


def _parse_cargo_toml(raw: str) -> list[CanonicalComponent]:
    """Parse Cargo.toml via Python 3.11 stdlib tomllib (direct dependencies only, no fabricated edges)."""
    data = tomllib.loads(raw)
    pkg_meta = data.get("package") if isinstance(data.get("package"), dict) else {}
    root_name = str(pkg_meta.get("name") or "cargo-project").strip()
    root_version = str(pkg_meta.get("version") or "").strip()
    root_purl = _generate_purl("cargo", root_name, root_version)

    root_comp = CanonicalComponent(
        component_id=root_purl,
        name=root_name,
        version=root_version,
        ecosystem="cargo",
        purl=root_purl,
        scope="root",
        is_direct=True,
        dependencies=[],
    )
    components: list[CanonicalComponent] = [root_comp]
    seen_purls: set[str] = set()

    sections = (
        ("dependencies", "runtime"),
        ("dev-dependencies", "development"),
        ("build-dependencies", "development"),
    )
    for sec_name, scope in sections:
        sec = data.get(sec_name)
        if not isinstance(sec, dict):
            continue
        for dep_name, spec in sec.items():
            clean_dep = str(dep_name).strip()
            if not clean_dep:
                continue
            ver = ""
            if isinstance(spec, str):
                ver = spec.strip()
            elif isinstance(spec, dict):
                raw_pkg = spec.get("package")
                if isinstance(raw_pkg, str) and raw_pkg.strip():
                    clean_dep = raw_pkg.strip()
                if isinstance(spec.get("version"), str):
                    ver = spec["version"].strip()
            is_pinned = _is_cargo_pinned(ver)
            clean_ver = re.sub(r"^[><=!~^]+\s*", "", ver).strip() if ver else ""
            purl = _generate_purl("cargo", clean_dep, clean_ver)
            if purl in seen_purls:
                continue
            seen_purls.add(purl)
            comp = CanonicalComponent(
                component_id=purl,
                name=clean_dep,
                version=clean_ver,
                version_requirement=ver,
                resolved_version=clean_ver if is_pinned else None,
                ecosystem="cargo",
                purl=purl,
                scope=scope,
                is_direct=True,
                is_pinned=is_pinned,
                dependencies=[],
            )
            components.append(comp)
            if purl not in root_comp.dependencies:
                root_comp.dependencies.append(purl)

    return components


# ---------- Helpers ----------

def _generate_purl(ecosystem: str, name: str, version: str = "") -> str:
    """Generate a canonical Package URL (PEP 503 for PyPI, %40 encoding for scoped npm — ISS-40)."""
    eco_map = {"npm": "npm", "pypi": "pypi", "maven": "maven", "golang": "golang", "cargo": "cargo"}
    purl_type = eco_map.get((ecosystem or "").lower(), (ecosystem or "generic").lower())
    clean_name = (name or "").strip()
    if purl_type == "pypi":
        clean_name = _pep503_normalize(clean_name)
    elif purl_type == "npm" and clean_name.startswith("@"):
        clean_name = "%40" + clean_name[1:]
    clean_v = re.sub(r'^[><=!~^]+', '', version).strip() if version else ""
    if clean_v:
        return f"pkg:{purl_type}/{clean_name}@{clean_v}"
    return f"pkg:{purl_type}/{clean_name}"


def _ecosystem_from_purl(purl: str) -> str:
    """Extract ecosystem from a PURL string."""
    if not purl:
        return ""
    match = re.match(r'^pkg:([^/]+)/', purl)
    return match.group(1) if match else ""


def _is_npm_pinned(version: str) -> Optional[bool]:
    """Check if an npm version specifier is strictly pinned (exact semver only)."""
    if not version:
        return None
    v = version.strip()
    if v in ("*", "latest") or "||" in v or " " in v:
        return False
    if v.startswith(("^", "~", ">", "<", "workspace:", "file:", "git+", "http:", "https:")):
        return False
    if re.fullmatch(r'v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?', v):
        return True
    return False


def _is_python_pinned(version_spec: str) -> Optional[bool]:
    """Check if a Python version specifier is pinned."""
    if not version_spec:
        return False
    spec = version_spec.strip()
    if "==" in spec and not any(op in spec for op in (">=", "<=", ">", "<", "~=", "!=")):
        return True
    return False
