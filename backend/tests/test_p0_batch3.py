"""Regression tests for P0 Batch 3: P0-01 and P0-09."""
from fastapi.testclient import TestClient

from app.core.constants import InputFormat
from app.engine.parser import parse
from main import app


def test_p0_01_version_requirement_vs_resolved_version():
    # package.json: ^4.18.0 is a requirement (resolved_version=None); 1.6.0 is exact
    npm_raw = '{"name":"app","dependencies":{"express":"^4.18.0","axios":"1.6.0"}}'
    npm_comps = {c.name: c for c in parse(npm_raw, InputFormat.PACKAGE_JSON)}
    assert npm_comps["express"].version_requirement == "^4.18.0"
    assert npm_comps["express"].resolved_version is None
    assert npm_comps["axios"].version_requirement == "1.6.0"
    assert npm_comps["axios"].resolved_version == "1.6.0"

    # requirements.txt: >=2.0 is requirement (resolved_version=None); ==2.31.0 is exact
    py_raw = "requests==2.31.0\nurllib3>=2.0,<3.0\n"
    py_comps = {c.name: c for c in parse(py_raw, InputFormat.REQUIREMENTS_TXT)}
    assert py_comps["requests"].version_requirement == "==2.31.0"
    assert py_comps["requests"].resolved_version == "2.31.0"
    assert py_comps["urllib3"].version_requirement == ">=2.0,<3.0"
    assert py_comps["urllib3"].resolved_version is None

    # go.mod: declared MVS requirement (resolved_version=None)
    go_raw = "module example.com/app\ngo 1.22\nrequire github.com/pkg/errors v0.9.1\n"
    go_comps = {c.name: c for c in parse(go_raw, InputFormat.GO_MOD)}
    assert go_comps["github.com/pkg/errors"].version_requirement == "v0.9.1"
    assert go_comps["github.com/pkg/errors"].resolved_version is None

    # Cargo.toml: bare "1.0.197" is caret requirement (resolved_version=None); "=1.36.0" is exact
    cargo_raw = '[package]\nname="app"\nversion="0.1.0"\n[dependencies]\nserde="1.0.197"\ntokio="=1.36.0"\n'
    cargo_comps = {c.name: c for c in parse(cargo_raw, InputFormat.CARGO_TOML)}
    assert cargo_comps["serde"].version_requirement == "1.0.197"
    assert cargo_comps["serde"].resolved_version is None
    assert cargo_comps["tokio"].version_requirement == "=1.36.0"
    assert cargo_comps["tokio"].resolved_version == "1.36.0"


def test_p0_09_body_size_limit_middleware_rejects_oversized_and_invalid_content_length():
    client = TestClient(app)

    # Oversized webhook Content-Length rejected with 413 before parsing body
    r_wh = client.post(
        "/api/v1/webhooks/github",
        content=b"{}",
        headers={"Content-Length": str(2 * 1024 * 1024), "Content-Type": "application/json"},
    )
    assert r_wh.status_code == 413
    assert r_wh.json()["detail"]["code"] == "UPLOAD_TOO_LARGE"

    # Oversized API upload Content-Length rejected with 413
    r_api = client.post(
        "/api/v1/projects/fake/scans",
        content=b"{}",
        headers={"Content-Length": str(100 * 1024 * 1024), "Content-Type": "application/json"},
    )
    assert r_api.status_code == 413

    # Malformed Content-Length rejected with 400
    r_bad = client.post(
        "/api/v1/projects/fake/scans",
        content=b"{}",
        headers={"Content-Length": "not-a-number", "Content-Type": "application/json"},
    )
    assert r_bad.status_code == 400
    assert r_bad.json()["detail"]["code"] == "INVALID_CONTENT_LENGTH"
