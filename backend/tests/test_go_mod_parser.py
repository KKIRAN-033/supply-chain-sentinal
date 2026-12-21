"""Unit and integration tests for go.mod format detection, parsing, and webhook/project mapping."""
from app.api.v1.projects import _detect_format_from_path
from app.api.v1.webhooks import _MANIFEST_PRIORITY, _SUPPORTED_MANIFEST_FORMATS
from app.core.constants import InputFormat
from app.engine.parser import detect_format, parse


_SAMPLE_GO_MOD = """// Example Go module
module github.com/acme/payments-service

go 1.22.1

require github.com/pkg/errors v0.9.1

require (
\tgithub.com/gin-gonic/gin v1.9.1
\tgithub.com/dgrijalva/jwt-go v3.2.0+incompatible
\tgolang.org/x/sys v0.18.0 // indirect
\tgithub.com/stretchr/testify v1.9.0 // indirect
)

replace github.com/old/mod => github.com/new/mod v1.0.0
exclude github.com/bad/mod v0.1.0
"""


def test_go_mod_detection_and_path_mapping():
    assert detect_format(_SAMPLE_GO_MOD, "auto") == InputFormat.GO_MOD
    assert detect_format("not a go mod file at all\nhello world", "auto") == InputFormat.UNKNOWN
    assert detect_format("module github.com/acme/only-module\n", "auto") == InputFormat.UNKNOWN
    assert _detect_format_from_path("services/api/go.mod") == "go_mod"
    assert "go_mod" in _SUPPORTED_MANIFEST_FORMATS
    assert "go_mod" in _MANIFEST_PRIORITY


def test_go_mod_parses_direct_and_indirect_without_fabricated_edges():
    comps = parse(_SAMPLE_GO_MOD, InputFormat.GO_MOD)
    by_name = {c.name: c for c in comps}

    root = by_name["github.com/acme/payments-service"]
    assert root.scope == "root"
    assert root.ecosystem == "golang"
    assert root.version == ""
    assert root.purl == "pkg:golang/github.com/acme/payments-service"

    errors_pkg = by_name["github.com/pkg/errors"]
    assert errors_pkg.version == "v0.9.1"
    assert errors_pkg.is_direct is True
    assert errors_pkg.is_pinned is True
    assert errors_pkg.purl == "pkg:golang/github.com/pkg/errors@v0.9.1"

    gin = by_name["github.com/gin-gonic/gin"]
    assert gin.version == "v1.9.1"
    assert gin.is_direct is True

    jwt = by_name["github.com/dgrijalva/jwt-go"]
    assert jwt.version == "v3.2.0+incompatible"
    assert jwt.is_direct is True

    sys_pkg = by_name["golang.org/x/sys"]
    assert sys_pkg.version == "v0.18.0"
    assert sys_pkg.is_direct is False

    testify = by_name["github.com/stretchr/testify"]
    assert testify.is_direct is False

    # Root links ONLY direct dependencies (no fabricated edges to indirect deps)
    assert set(root.dependencies) == {errors_pkg.purl, gin.purl, jwt.purl}
    assert sys_pkg.purl not in root.dependencies
    assert testify.purl not in root.dependencies

    # replace/exclude directives must not be emitted as installed components
    assert "github.com/old/mod" not in by_name
    assert "github.com/bad/mod" not in by_name


def test_go_mod_duplicate_entry_prefers_direct():
    raw = """module example.com/app
go 1.21
require github.com/foo/bar v1.2.3 // indirect
require (
\tgithub.com/foo/bar v1.2.3
)
"""
    comps = parse(raw, InputFormat.GO_MOD)
    matches = [c for c in comps if c.name == "github.com/foo/bar"]
    assert len(matches) == 1
    assert matches[0].is_direct is True
