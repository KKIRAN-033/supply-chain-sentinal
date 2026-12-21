"""Unit and integration tests for Cargo.toml format detection, parsing, and webhook/project mapping."""
from app.api.v1.projects import _detect_format_from_path
from app.api.v1.webhooks import _MANIFEST_PRIORITY, _SUPPORTED_MANIFEST_FORMATS
from app.core.constants import InputFormat
from app.engine.parser import detect_format, parse


_SAMPLE_CARGO_TOML = """[package]
name = "sentinel-agent"
version = "0.2.0"
edition = "2021"

[dependencies]
serde = "1.0.197"
tokio = { version = "=1.36.0", features = ["full"] }
my_json = { package = "serde_json", version = "^1.0.114" }
local_util = { path = "../util" }

[dev-dependencies]
criterion = "0.5.1"

[build-dependencies]
cc = "1.0.90"
"""


def test_cargo_toml_detection_and_path_mapping():
    assert detect_format(_SAMPLE_CARGO_TOML, "auto") == InputFormat.CARGO_TOML
    assert detect_format("[package]\nname = 'broken", "auto") == InputFormat.UNKNOWN
    assert detect_format("hello world\nnot toml", "auto") == InputFormat.UNKNOWN
    assert _detect_format_from_path("crates/agent/Cargo.toml") == "cargo_toml"
    assert "cargo_toml" in _SUPPORTED_MANIFEST_FORMATS
    assert "cargo_toml" in _MANIFEST_PRIORITY


def test_cargo_toml_parses_scopes_pinning_and_renames():
    comps = parse(_SAMPLE_CARGO_TOML, InputFormat.CARGO_TOML)
    by_name = {c.name: c for c in comps}

    root = by_name["sentinel-agent"]
    assert root.scope == "root"
    assert root.ecosystem == "cargo"
    assert root.version == "0.2.0"
    assert root.purl == "pkg:cargo/sentinel-agent@0.2.0"

    # Bare semver in Cargo.toml acts as caret requirement (^1.0.197), not strictly pinned
    serde = by_name["serde"]
    assert serde.version == "1.0.197"
    assert serde.scope == "runtime"
    assert serde.is_direct is True
    assert serde.is_pinned is False
    assert serde.purl == "pkg:cargo/serde@1.0.197"

    # =1.36.0 IS strictly pinned
    tokio = by_name["tokio"]
    assert tokio.version == "1.36.0"
    assert tokio.is_pinned is True
    assert tokio.purl == "pkg:cargo/tokio@1.36.0"

    # Renamed dependency uses actual crate name (serde_json)
    assert "serde_json" in by_name
    assert "my_json" not in by_name
    assert by_name["serde_json"].version == "1.0.114"
    assert by_name["serde_json"].is_pinned is False

    # Path-only dependency has no fabricated version
    local_util = by_name["local_util"]
    assert local_util.version == ""
    assert local_util.is_pinned is False

    # Dev and build dependencies are scoped as development
    assert by_name["criterion"].scope == "development"
    assert by_name["cc"].scope == "development"

    assert len(root.dependencies) == 6
