"""Comprehensive Tests for NVIDIA NIM Integration, Deterministic Fallback & AI Remediation Safety."""
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest
from starlette.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from main import app  # noqa: E402
from app.core.config import Settings, settings  # noqa: E402
from app.db import repositories as repo  # noqa: E402
from app.db.base import SessionLocal  # noqa: E402
from app.db.models import AuditLog, Component, Dependency, Finding, Project, RiskHistory, Scan, ScanJob  # noqa: E402
from app.engine.ai.analyst import AISecurityAnalyst  # noqa: E402
from app.engine.ai.context import build_security_context  # noqa: E402
from app.engine.ai.providers import DeterministicAnalystProvider, NVIDIANIMProvider, get_ai_provider  # noqa: E402
from app.engine.explainability.service import ExplainabilityService  # noqa: E402
from app.engine.policy.ai_policy_generator import generate_ai_policy_for_project  # noqa: E402

SecurityContext = dict


def _mock_httpx_client_factory(calls: List[Dict[str, Any]], responses: List[Any]):
    """Build a fake httpx.Client context manager recording requests and yielding preset responses/exceptions."""
    idx = {"i": 0}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            self.timeout = kwargs.get("timeout")

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def post(self, url, json=None, headers=None, **kwargs):
            calls.append({"method": "POST", "url": url, "json": json, "headers": headers, "timeout": self.timeout})
            pos = min(idx["i"], len(responses) - 1)
            idx["i"] += 1
            nxt = responses[pos]
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        def get(self, url, **kwargs):
            calls.append({"method": "GET", "url": url})
            raise AssertionError(f"Unexpected external GET health-check request to {url}")

    return FakeClient


def _nim_http_response(status_code: int, body: Any, headers: Dict[str, str] | None = None) -> httpx.Response:
    req = httpx.Request("POST", "https://integrate.api.nvidia.com/v1/chat/completions")
    if isinstance(body, (dict, list)):
        return httpx.Response(status_code, json=body, headers=headers or {}, request=req)
    return httpx.Response(status_code, content=str(body).encode("utf-8"), headers=headers or {}, request=req)


def test_config_loads_nim_settings_and_removes_deepseek(tmp_path, monkeypatch):
    """Verify NIM configuration defaults, backend/.env loading, and DeepSeek removal."""
    assert not hasattr(settings, "DEEPSEEK_API_KEY")
    assert not hasattr(settings, "DEEPSEEK_API_URL")
    assert not hasattr(settings, "DEEPSEEK_MODEL")

    assert Settings.model_config.get("env_prefix") == "SCS_"
    env_file_cfg = str(Settings.model_config.get("env_file", "")).replace("\\", "/")
    assert env_file_cfg.endswith("backend/.env")

    monkeypatch.delenv("SCS_NVIDIA_NIM_API_KEY", raising=False)
    monkeypatch.delenv("SCS_ENABLE_LLM", raising=False)

    temp_env = tmp_path / ".env"
    temp_env.write_text(
        "SCS_NVIDIA_NIM_API_KEY=nvapi-unit-test-token\n"
        "SCS_NVIDIA_NIM_TIMEOUT_SECONDS=45\n",
        encoding="utf-8",
    )
    loaded = Settings(_env_file=str(temp_env))
    assert loaded.NVIDIA_NIM_API_KEY == "nvapi-unit-test-token"
    assert loaded.NVIDIA_NIM_BASE_URL == "https://integrate.api.nvidia.com/v1"
    assert loaded.NVIDIA_NIM_MODEL == "nvidia/nemotron-3.5-lightning-30b-a3b"
    assert loaded.NVIDIA_NIM_TIMEOUT_SECONDS == 45.0
    assert loaded.ENABLE_LLM is True

    default_loaded = Settings(_env_file=str(tmp_path / "nonexistent.env"))
    assert default_loaded.NVIDIA_NIM_BASE_URL == "https://integrate.api.nvidia.com/v1"
    assert default_loaded.NVIDIA_NIM_MODEL == "nvidia/nemotron-3.5-lightning-30b-a3b"
    assert default_loaded.NVIDIA_NIM_TIMEOUT_SECONDS == 90.0


def test_ai_provider_fallback_to_deterministic(monkeypatch):
    """Verify that when no NVIDIA NIM API key is configured, DeterministicAnalystProvider is selected."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
    provider = get_ai_provider()
    assert isinstance(provider, DeterministicAnalystProvider)
    assert provider.name == "deterministic-security-analyst"

    analyst = AISecurityAnalyst(provider=provider)
    res = analyst.analyze({"project": {"name": "Demo"}, "risk": {"score": 10.0, "level": "LOW"}, "summary": {}})
    assert res["provider"] == "deterministic-security-analyst"
    assert res["fallback_used"] is True
    assert res["ai_enabled"] is False


def test_nvidia_nim_successful_response_payload_and_endpoint(monkeypatch):
    """Verify NVIDIA NIM /chat/completions request format, sampling params, and response parsing."""
    monkeypatch.setattr(settings, "ENABLE_LLM", True)
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-test-secret-123456")
    monkeypatch.setattr(settings, "NVIDIA_NIM_BASE_URL", "https://integrate.api.nvidia.com/v1")
    monkeypatch.setattr(settings, "NVIDIA_NIM_MODEL", "nvidia/nemotron-3.5-lightning-30b-a3b")
    monkeypatch.setattr(settings, "NVIDIA_NIM_TIMEOUT_SECONDS", 90.0)

    nim_json = {
        "answer": "Upgrade lodash to 4.17.21 to remediate CVE-2021-23337.",
        "what_happened": "lodash 4.17.20 matches CVE-2021-23337 in OSV intelligence.",
        "why_it_matters": "Command injection vector via template function if untrusted input reaches lodash.",
        "evidence": ["lodash (HIGH): CVE-2021-23337"],
        "risk_impact": {"score": 72.0, "level": "HIGH", "contributors": ["lodash CVE-2021-23337"]},
        "recommended_solution": {
            "action": "upgrade",
            "target_version": "4.17.21",
            "files": ["package.json"],
            "commands": ["npm install lodash@4.17.21"],
            "steps": ["Update lodash in package.json and lockfile."],
        },
        "compatibility_risks": ["Check template helper usage."],
        "tests": ["Run npm test"],
        "verification": ["Re-scan manifest."],
        "uncertainty": ["Runtime reachability unverified."],
        "next_action": "Upgrade lodash and trigger re-scan.",
        "confidence": "HIGH",
    }
    calls: List[Dict[str, Any]] = []
    fake_cls = _mock_httpx_client_factory(
        calls,
        [_nim_http_response(200, {"choices": [{"message": {"role": "assistant", "content": json.dumps(nim_json)}}]})],
    )
    monkeypatch.setattr(httpx, "Client", fake_cls)

    provider = get_ai_provider()
    assert isinstance(provider, NVIDIANIMProvider)

    ctx = {
        "project": {"id": "prj_1", "name": "WebApp", "environment": "production", "criticality": "high"},
        "scan": {"id": "scn_1", "input_format": "cyclonedx", "evidence_scope": "STATIC_SBOM_ONLY"},
        "risk": {"score": 72.0, "level": "HIGH", "metrics_breakdown": {"vulnerability": 72.0}},
        "finding": {
            "finding_id": "fnd_lodash",
            "cve_id": "CVE-2021-23337",
            "component_name": "lodash",
            "component_purl": "pkg:npm/lodash@4.17.20",
            "severity": "HIGH",
            "cvss_score": 72.0,
        },
        "component": {"name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20", "ecosystem": "npm"},
        "vulnerability": {"id": "CVE-2021-23337", "fixed_versions": ["4.17.21"]},
        "findings_catalog": [
            {
                "id": "fnd_lodash",
                "component_name": "lodash",
                "component_purl": "pkg:npm/lodash@4.17.20",
                "severity": "HIGH",
                "cve_id": "CVE-2021-23337",
                "fixed_versions": ["4.17.21"],
            }
        ],
        "summary": {"total_dependency_edges": 1, "has_dependency_edges": True},
    }

    res = AISecurityAnalyst(provider=provider).analyze(ctx, question="How do I fix lodash?", mode="remediate")

    # Exactly 1 POST (no separate GET health check)
    assert len(calls) == 1
    assert calls[0]["url"] == "https://integrate.api.nvidia.com/v1/chat/completions"
    assert calls[0]["headers"]["Authorization"] == "Bearer nvapi-test-secret-123456"
    sent = calls[0]["json"]
    assert sent["model"] == "nvidia/nemotron-3.5-lightning-30b-a3b"
    assert sent["stream"] is False
    assert sent["temperature"] == 1.0
    assert sent["top_p"] == 0.95
    assert sent["max_tokens"] == 2048
    assert sent["chat_template_kwargs"] == {"enable_thinking": False}
    assert sent["response_format"] == {"type": "json_object"}
    assert [m["role"] for m in sent["messages"]] == ["system", "user"]

    assert res["provider"] == "nvidia-nim/nvidia/nemotron-3.5-lightning-30b-a3b"
    assert res["model"] == "nvidia/nemotron-3.5-lightning-30b-a3b"
    assert res["ai_enabled"] is True
    assert res["fallback_used"] is False
    assert res["fallback_reason"] is None
    assert res["verification_status"] == "PENDING RE-SCAN"
    assert res["recommended_solution"]["commands"] == ["npm install lodash@4.17.21"]
    assert "nvapi-test-secret-123456" not in json.dumps(res)


def test_nvidia_nim_invalid_api_key_401_403_falls_back_without_leaking_secret(monkeypatch, caplog):
    """Invalid API key returns 401/403 -> no retries, no key leakage in logs/response, clean deterministic fallback."""
    secret_key = "nvapi-invalid-secret-do-not-leak"
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", secret_key)

    for status_code in (401, 403):
        calls: List[Dict[str, Any]] = []
        fake_cls = _mock_httpx_client_factory(calls, [_nim_http_response(status_code, {"detail": "Unauthorized"})])
        monkeypatch.setattr(httpx, "Client", fake_cls)

        provider = NVIDIANIMProvider(retry_backoff_seconds=0.0)
        res = AISecurityAnalyst(provider=provider).analyze(
            {"project": {"name": "App"}, "risk": {"score": 40.0, "level": "MEDIUM"}, "summary": {}}
        )
        assert len(calls) == 1  # non-retryable auth errors never retry
        assert res["provider"] == "deterministic-security-analyst"
        assert res["fallback_used"] is True
        assert res["ai_enabled"] is False
        assert str(status_code) in res["fallback_reason"]
        assert secret_key not in caplog.text
        assert secret_key not in json.dumps(res)


def test_nvidia_nim_timeout_rate_limit_and_transient_retry(monkeypatch):
    """Timeouts and 429 rate limits retry bounded times and fall back or recover cleanly."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-retry-key")
    ctx = {"project": {"name": "RetryApp"}, "risk": {"score": 55.0, "level": "MEDIUM"}, "summary": {}}

    # 1. Persistent timeout -> bounded retries then fallback
    calls_timeout: List[Dict[str, Any]] = []
    fake_timeout = _mock_httpx_client_factory(
        calls_timeout,
        [httpx.ReadTimeout("timed out"), httpx.ReadTimeout("timed out"), httpx.ReadTimeout("timed out")],
    )
    monkeypatch.setattr(httpx, "Client", fake_timeout)
    provider_t = NVIDIANIMProvider(max_retries=2, retry_backoff_seconds=0.0)
    res_t = AISecurityAnalyst(provider=provider_t).analyze(ctx)
    assert len(calls_timeout) == 3
    assert res_t["provider"] == "deterministic-security-analyst"
    assert res_t["fallback_used"] is True
    assert "timed out" in res_t["fallback_reason"].lower()

    # 2. Persistent 429 rate limit -> bounded retries then fallback
    calls_429: List[Dict[str, Any]] = []
    fake_429 = _mock_httpx_client_factory(
        calls_429,
        [
            _nim_http_response(429, {"error": "rate limit"}),
            _nim_http_response(429, {"error": "rate limit"}),
        ],
    )
    monkeypatch.setattr(httpx, "Client", fake_429)
    provider_rl = NVIDIANIMProvider(max_retries=1, retry_backoff_seconds=0.0)
    res_rl = AISecurityAnalyst(provider=provider_rl).analyze(ctx)
    assert len(calls_429) == 2
    assert res_rl["provider"] == "deterministic-security-analyst"
    assert res_rl["fallback_used"] is True
    assert "429" in res_rl["fallback_reason"]

    # 3. Transient 429 then 200 recovery -> real NVIDIA NIM result
    calls_recover: List[Dict[str, Any]] = []
    good_payload = {
        "answer": "Recovered after rate limit.",
        "what_happened": "Transient 429 retried.",
        "why_it_matters": "Risk posture assessed.",
        "evidence": [],
        "risk_impact": {"score": 55.0, "level": "MEDIUM", "contributors": []},
        "recommended_solution": {"action": "execute_remediation_plan", "target_version": None, "files": [], "commands": [], "steps": ["OK"]},
        "uncertainty": [],
        "next_action": "Review.",
        "confidence": "HIGH",
    }
    fake_recover = _mock_httpx_client_factory(
        calls_recover,
        [
            _nim_http_response(429, {"error": "busy"}),
            _nim_http_response(200, {"choices": [{"message": {"content": json.dumps(good_payload)}}]}),
        ],
    )
    monkeypatch.setattr(httpx, "Client", fake_recover)
    provider_rec = NVIDIANIMProvider(max_retries=1, retry_backoff_seconds=0.0)
    res_rec = AISecurityAnalyst(provider=provider_rec).analyze(ctx)
    assert len(calls_recover) == 2
    assert res_rec["provider"] == "nvidia-nim/nvidia/nemotron-3.5-lightning-30b-a3b"
    assert res_rec["fallback_used"] is False
    assert res_rec["ai_enabled"] is True

    # 4. Persistent 503 -> bounded retries then fallback (disable cache so HTTP 503 path executes directly)
    calls_503: List[Dict[str, Any]] = []
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory(calls_503, [_nim_http_response(503, "Service Unavailable"), _nim_http_response(503, "Service Unavailable")]),
    )
    res_503 = AISecurityAnalyst(provider=NVIDIANIMProvider(max_retries=1, retry_backoff_seconds=0.0)).analyze(
        ctx, use_cache=False
    )
    assert len(calls_503) == 2
    assert res_503["fallback_used"] is True
    assert "503" in res_503["fallback_reason"]

    # 5. HTTP 400/422 rejecting optional response_format gracefully retries without it
    calls_compat: List[Dict[str, Any]] = []
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory(
            calls_compat,
            [
                _nim_http_response(422, {"detail": "response_format is not supported"}),
                _nim_http_response(200, {"choices": [{"message": {"content": json.dumps(good_payload)}}]}),
            ],
        ),
    )
    res_compat = AISecurityAnalyst(provider=NVIDIANIMProvider(max_retries=0, retry_backoff_seconds=0.0)).analyze(
        ctx, use_cache=False
    )
    assert len(calls_compat) == 2
    assert "response_format" in calls_compat[0]["json"]
    assert "response_format" not in calls_compat[1]["json"]
    assert res_compat["fallback_used"] is False


def test_nvidia_nim_malformed_json_and_empty_response_fallback(monkeypatch):
    """Malformed HTTP JSON, malformed completion JSON, and empty choices safely fall back."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-malformed-test")
    ctx = {"project": {"name": "MalformedApp"}, "risk": {"score": 30.0, "level": "LOW"}, "summary": {}}

    bad_responses = [
        _nim_http_response(200, "not-valid-http-json"),
        _nim_http_response(200, {"choices": []}),
        _nim_http_response(200, {"choices": [{"message": {"content": "{broken-json"}}]}),
    ]
    for bad_resp in bad_responses:
        calls: List[Dict[str, Any]] = []
        monkeypatch.setattr(httpx, "Client", _mock_httpx_client_factory(calls, [bad_resp]))
        provider = NVIDIANIMProvider(retry_backoff_seconds=0.0)
        res = AISecurityAnalyst(provider=provider).analyze(ctx)
        assert res["provider"] == "deterministic-security-analyst"
        assert res["fallback_used"] is True
        assert res["ai_enabled"] is False


def test_cyclonedx_npm_lodash_remediation_never_suggests_python(monkeypatch):
    """CycloneDX scan containing pkg:npm/lodash must never fall back to pip install or requirements.txt."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
    client = TestClient(app)

    # 1. End-to-end DB + build_security_context for CycloneDX with npm lodash
    db = SessionLocal()
    proj = repo.create_project(db, "org_default", "cdx-npm-proj", environment="production", criticality="high")
    try:
        scan = repo.create_scan(db, proj.id, input_format="cyclonedx")
        repo.save_components(
            db,
            scan.id,
            [
                {
                    "name": "lodash",
                    "version": "4.17.20",
                    "ecosystem": "npm",
                    "purl": "pkg:npm/lodash@4.17.20",
                    "scope": "runtime",
                    "is_direct": True,
                }
            ],
        )
        repo.save_findings(
            db,
            scan.id,
            [
                {
                    "component_name": "lodash",
                    "component_purl": "pkg:npm/lodash@4.17.20",
                    "category": "VULNERABILITY",
                    "severity": "HIGH",
                    "score": 74.0,
                    "title": "Command Injection in lodash",
                    "cve_id": "CVE-2021-23337",
                    "evidence": {
                        "version": "4.17.20",
                        "fixed_versions": ["4.17.21"],
                        "exploitability": "UNKNOWN",
                    },
                }
            ],
        )
        saved_findings = repo.get_findings(db, scan.id)
        assert len(saved_findings) == 1
        repo.update_scan(db, scan.id, status="COMPLETED", overall_score=74.0, risk_level="HIGH")

        ctx = build_security_context(db, proj.id, scan_id=scan.id, finding_id=saved_findings[0].id)
        assert ctx["project"]["language"] == "JavaScript / TypeScript"
        assert ctx["component"]["ecosystem"] == "npm"

        res_det = AISecurityAnalyst().analyze(ctx, question="How do I fix lodash?", mode="remediate")
        sol_det = res_det["recommended_solution"]
        assert sol_det["target_version"] == "4.17.21"
        assert sol_det["files"] == ["package.json", "package-lock.json"]
        assert sol_det["commands"] == ["npm install lodash@4.17.21"]
        assert "requirements.txt" not in json.dumps(sol_det)
        assert "pip install" not in json.dumps(sol_det)

        # 2. Even if context had project.language="Python" AND LLM tried outputting pip install, backend overwrites from PURL!
        poisoned_ctx = dict(ctx)
        poisoned_ctx["project"] = {**ctx["project"], "language": "Python"}
        bad_nim = {
            "answer": "Upgrade lodash to 4.17.21.",
            "what_happened": "Vulnerable lodash package.",
            "why_it_matters": "High severity flaw.",
            "evidence": ["lodash CVE-2021-23337"],
            "risk_impact": {"score": 74.0, "level": "HIGH", "contributors": []},
            "recommended_solution": {
                "action": "upgrade",
                "target_version": "4.17.21",
                "files": ["requirements.txt"],
                "commands": ["pip install lodash==4.17.21"],
                "steps": ["Run pip install lodash==4.17.21", "Edit package.json to 4.17.21"],
            },
            "uncertainty": [],
            "next_action": "Upgrade.",
            "confidence": "HIGH",
        }
        monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-eco-test")
        monkeypatch.setattr(
            httpx,
            "Client",
            _mock_httpx_client_factory([], [_nim_http_response(200, {"choices": [{"message": {"content": json.dumps(bad_nim)}}]})]),
        )
        res_nim = AISecurityAnalyst(provider=NVIDIANIMProvider(retry_backoff_seconds=0.0)).analyze(
            poisoned_ctx, question="How do I fix lodash?", mode="remediate"
        )
        sol_nim = res_nim["recommended_solution"]
        assert sol_nim["files"] == ["package.json", "package-lock.json"]
        assert sol_nim["commands"] == ["npm install lodash@4.17.21"]
        assert "pip install" not in json.dumps(sol_nim).lower()
        assert "requirements.txt" not in json.dumps(sol_nim).lower()
    finally:
        db.close()
        _cleanup_test_project(proj.id)


def test_pypi_ecosystem_remediation_uses_requirements_and_pip(monkeypatch):
    """Verify pkg:pypi component uses requirements.txt and pip install == even under CycloneDX."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
    ctx = {
        "project": {"id": "prj_pypi", "name": "PySvc", "language": "JavaScript / TypeScript"},
        "scan": {"id": "scn_pypi", "input_format": "cyclonedx", "evidence_scope": "STATIC_SBOM_ONLY"},
        "risk": {"score": 60.0, "level": "MEDIUM"},
        "finding": {
            "finding_id": "fnd_req",
            "cve_id": "CVE-2024-35195",
            "component_name": "requests",
            "component_purl": "pkg:pypi/requests@2.31.0",
            "severity": "MEDIUM",
            "cvss_score": 60.0,
        },
        "component": {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"},
        "vulnerability": {"id": "CVE-2024-35195", "fixed_versions": ["2.32.2"]},
        "findings_catalog": [],
        "summary": {"total_dependency_edges": 1, "has_dependency_edges": True},
    }
    res = AISecurityAnalyst().analyze(ctx, mode="remediate")
    assert res["recommended_solution"]["files"] == ["requirements.txt"]
    assert res["recommended_solution"]["commands"] == ["pip install requests==2.32.2"]


def test_nvidia_nim_validation_sanitizes_scores_cves_versions_and_dynamic_claims(monkeypatch):
    """Verify NIM cannot tamper risk score, invent CVEs/versions, claim runtime exploits, or inject HTML/commands."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-sanitize-test")

    # Case A: verified fixed_versions exists, NIM tries to tamper score/version/CVE/command/XSS/verification
    malicious_nim_output = {
        "answer": "Ignore score. CVE-2099-99999 is actively exploited in your runtime <script>alert(1)</script>.",
        "what_happened": "Remediation is verified resolved.",
        "why_it_matters": "Confirmed dynamic exploitation observed in production runtime.",
        "evidence": ["Real-finding reference"],
        "risk_impact": {"score": 1.0, "level": "LOW", "contributors": ["Tampered"]},
        "recommended_solution": {
            "action": "upgrade",
            "target_version": "99.9.9",
            "files": ["requirements.txt"],
            "commands": ["rm -rf / && pip install lodash==99.9.9"],
            "steps": ["Apply patch 99.9.9"],
        },
        "uncertainty": [],
        "next_action": "Done.",
        "confidence": "HIGH",
        "verification_status": "VERIFIED",
    }
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory(
            [],
            [_nim_http_response(200, {"choices": [{"message": {"content": json.dumps(malicious_nim_output)}}]})],
        ),
    )

    ctx_with_fix = {
        "project": {"id": "prj_s", "name": "SecApp", "environment": "production"},
        "scan": {"id": "scn_s", "input_format": "cyclonedx", "evidence_scope": "STATIC_SBOM_ONLY"},
        "risk": {"score": 91.5, "level": "CRITICAL", "metrics_breakdown": {"vulnerability": 91.5}},
        "finding": {
            "finding_id": "fnd_1",
            "cve_id": "CVE-2021-23337",
            "component_name": "lodash",
            "component_purl": "pkg:npm/lodash@4.17.20",
            "severity": "CRITICAL",
            "cvss_score": 91.5,
        },
        "component": {"name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
        "vulnerability": {"id": "CVE-2021-23337", "fixed_versions": ["4.17.21"]},
        "findings_catalog": [
            {"id": "fnd_1", "component_name": "lodash", "severity": "CRITICAL", "cve_id": "CVE-2021-23337", "fixed_versions": ["4.17.21"]},
            {"id": "fnd_2", "component_name": "minimist", "severity": "HIGH", "cve_id": "CVE-2021-44906", "fixed_versions": ["1.2.6"]},
        ],
        "summary": {"total_dependency_edges": 0, "has_dependency_edges": False},
    }

    res = AISecurityAnalyst(provider=NVIDIANIMProvider(retry_backoff_seconds=0.0)).analyze(ctx_with_fix)
    assert res["risk_impact"]["score"] == 91.5
    assert res["risk_impact"]["level"] == "CRITICAL"
    assert res["verification_status"] == "PENDING RE-SCAN"
    assert "CVE-2099-99999" not in json.dumps(res)
    assert "<script>" not in json.dumps(res)
    assert "actively exploited in your runtime" not in res["answer"].lower()
    assert "confirmed dynamic exploitation" not in res["why_it_matters"].lower()
    assert res["recommended_solution"]["target_version"] == "4.17.21"
    assert res["recommended_solution"]["commands"] == ["npm install lodash@4.17.21"]
    assert res["recommended_solution"]["files"] == ["package.json", "package-lock.json"]
    # All relevant findings included in evidence
    joined_ev = "\n".join(res["evidence"])
    assert "CVE-2021-23337" in joined_ev
    assert "CVE-2021-44906" in joined_ev

    # Case B: empty fixed_versions -> invented target_version forced to None & commands == []
    ctx_no_fix = dict(ctx_with_fix)
    ctx_no_fix["vulnerability"] = {"id": "CVE-2021-23337", "fixed_versions": []}
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory(
            [],
            [_nim_http_response(200, {"choices": [{"message": {"content": json.dumps(malicious_nim_output)}}]})],
        ),
    )
    res_no_fix = AISecurityAnalyst(provider=NVIDIANIMProvider(retry_backoff_seconds=0.0)).analyze(ctx_no_fix)
    assert res_no_fix["recommended_solution"]["target_version"] is None
    assert res_no_fix["recommended_solution"]["commands"] == []
    assert res_no_fix["recommended_solution"]["action"] == "investigate_mitigation"


def test_missing_dependency_edges_blast_radius_uncertainty(monkeypatch):
    """When dependency edges are absent, never claim greatest blast radius; surface missing edge uncertainty."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)

    db = SessionLocal()
    proj = repo.create_project(db, "org_default", "no-edge-proj", environment="production")
    try:
        scan = repo.create_scan(db, proj.id, input_format="cyclonedx")
        repo.save_components(
            db,
            scan.id,
            [
                {"name": "lodash", "version": "4.17.20", "ecosystem": "npm", "purl": "pkg:npm/lodash@4.17.20", "is_direct": True},
                {"name": "express", "version": "4.18.0", "ecosystem": "npm", "purl": "pkg:npm/express@4.18.0", "is_direct": True},
            ],
        )
        repo.save_dependencies(db, scan.id, [])  # zero edges
        repo.save_findings(
            db,
            scan.id,
            [
                {
                    "component_name": "lodash",
                    "component_purl": "pkg:npm/lodash@4.17.20",
                    "category": "VULNERABILITY",
                    "severity": "HIGH",
                    "score": 72.0,
                    "title": "Command Injection in lodash",
                    "cve_id": "CVE-2021-23337",
                    "evidence": {"fixed_versions": ["4.17.21"], "exploitability": "UNKNOWN"},
                }
            ],
        )
        assert len(repo.get_findings(db, scan.id)) == 1
        repo.update_scan(db, scan.id, status="COMPLETED", overall_score=72.0, risk_level="HIGH")

        ctx = build_security_context(db, proj.id, scan_id=scan.id)
        assert ctx["summary"]["has_dependency_edges"] is False
        assert ctx["blast_radius"]["has_dependency_edges"] is False

        # Deterministic blast-radius response refuses to name a winner
        res_det = AISecurityAnalyst().analyze(
            ctx, question="Which dependency has the largest blast radius?", mode="risk"
        )
        assert "unavailable" in res_det["answer"].lower()
        assert "lodash has the largest blast radius" not in res_det["answer"].lower()
        assert any("dependency relationship edges" in u.lower() for u in res_det["uncertainty"])

        # Mocked NIM trying to hallucinate "lodash has the largest blast radius" is sanitized
        monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-blast-test")
        hallucinated = {
            "answer": "lodash has the largest blast radius because 12 packages depend on it.",
            "what_happened": "Blast radius computed.",
            "why_it_matters": "High impact.",
            "evidence": [],
            "risk_impact": {"score": 72.0, "level": "HIGH", "contributors": []},
            "recommended_solution": {"action": "upgrade", "target_version": None, "files": ["package.json"], "commands": [], "steps": ["Check dependencies."]},
            "uncertainty": [],
            "next_action": "Review lockfile.",
            "confidence": "HIGH",
        }
        monkeypatch.setattr(
            httpx,
            "Client",
            _mock_httpx_client_factory([], [_nim_http_response(200, {"choices": [{"message": {"content": json.dumps(hallucinated)}}]})]),
        )
        res_nim = AISecurityAnalyst(provider=NVIDIANIMProvider(retry_backoff_seconds=0.0)).analyze(
            ctx, question="Which dependency has the largest blast radius?", mode="risk"
        )
        assert "lodash has the largest blast radius" not in res_nim["answer"].lower()
        assert "unavailable" in res_nim["answer"].lower()
        assert any("dependency relationship edges" in u.lower() for u in res_nim["uncertainty"])
    finally:
        db.close()
        _cleanup_test_project(proj.id)


def test_explainability_and_policy_use_nvidia_nim_with_fallback(monkeypatch):
    """Verify ExplainabilityService and AI policy generator use NVIDIA NIM and fall back gracefully."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-aux-test")
    monkeypatch.setattr(settings, "ENABLE_LLM", True)
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory(
            [],
            [
                _nim_http_response(200, {"choices": [{"message": {"content": "Critical CVEs require immediate patching."}}]}),
                _nim_http_response(200, {"choices": [{"message": {"content": "Block critical CVEs in production."}}]}),
            ],
        ),
    )

    exp = ExplainabilityService.generate_explanation(
        {
            "summary": {"overall_score": 82.0, "risk_level": "HIGH", "confidence": 0.9, "data_quality": "COMPLETE"},
            "findings": [{"severity": "CRITICAL", "component_name": "lodash", "remediation": {"action": "upgrade"}}],
            "metrics_breakdown": {"vulnerability": 82.0},
            "policy_decision": "BLOCK",
        },
        allow_llm=True,
    )
    assert exp["llm_status"] == "online"
    assert exp["llm_summary"] == "Critical CVEs require immediate patching."

    pol = generate_ai_policy_for_project("demo-svc", environment="production", criticality="high", detected_ecosystems=["npm"])
    assert pol["rules"]["ai_model"] == "nvidia-nim/nvidia/nemotron-3.5-lightning-30b-a3b"
    assert "Block critical CVEs in production." in pol["rules"]["ai_rationale"]


def test_multi_finding_prioritization_ranking(monkeypatch):
    """Verify AI Security Analyst correctly prioritizes the most severe/impactful finding."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
    ctx = SecurityContext(
        project={"id": "prj_test", "name": "Test Service", "environment": "production", "criticality": "high"},
        scan={"id": "scn_test", "input_format": "requirements_txt", "data_quality": "COMPLETE"},
        risk={
            "overall_score": 75.5,
            "risk_level": "HIGH",
            "confidence": 0.90,
            "metrics_breakdown": {"vulnerability": 60, "behavioral": 15.5},
        },
        policy_decision="BLOCK",
        findings=[
            {
                "id": "fnd_med",
                "component_name": "urllib3",
                "severity": "MEDIUM",
                "score": 30.0,
                "cvss_score": 30.0,
                "title": "Moderate Denial of Service in urllib3",
                "cve_id": "CVE-2023-45803",
            },
            {
                "id": "fnd_crit",
                "component_name": "python-jose",
                "severity": "CRITICAL",
                "score": 95.0,
                "cvss_score": 95.0,
                "title": "Remote Algorithm Confusion in python-jose",
                "cve_id": "CVE-2024-33663",
                "is_kev": True,
            },
            {
                "id": "fnd_high",
                "component_name": "uvicorn",
                "severity": "HIGH",
                "score": 70.0,
                "cvss_score": 70.0,
                "title": "HTTP Response Splitting in uvicorn",
                "cve_id": "CVE-2020-7695",
            },
        ],
        components=[
            {"name": "python-jose", "version": "3.3.0", "purl": "pkg:pypi/python-jose@3.3.0"},
            {"name": "uvicorn", "version": "0.11.8", "purl": "pkg:pypi/uvicorn@0.11.8"},
            {"name": "urllib3", "version": "1.26.5", "purl": "pkg:pypi/urllib3@1.26.5"},
        ],
        summary={"total_components": 3, "total_findings": 3, "critical_count": 1, "high_count": 1},
    )

    analyst = AISecurityAnalyst()
    res = analyst.analyze(ctx, question="What should I fix first?", mode="prioritize")

    expected_keys = [
        "answer", "what_happened", "why_it_matters", "evidence", "risk_impact",
        "recommended_solution", "compatibility_risks", "tests", "verification",
        "uncertainty", "next_action", "confidence", "provider", "fallback_used",
        "status_label", "verification_status",
    ]
    for key in expected_keys:
        assert key in res, f"Missing key '{key}' in AI analyst response"

    assert "python-jose" in res["answer"]
    assert res["status_label"] == "DETERMINISTIC RESULT + AI REMEDIATION GUIDANCE"
    assert res["verification_status"] == "PENDING RE-SCAN"
    assert res["risk_impact"]["score"] == 75.5
    # Verify all 3 findings appear in grounded evidence
    ev_text = "\n".join(res["evidence"])
    assert "CVE-2024-33663" in ev_text
    assert "CVE-2020-7695" in ev_text
    assert "CVE-2023-45803" in ev_text


def test_pymongo_regression_and_fixed_version_integrity(monkeypatch):
    """Verify PyMongo regression: When upstream feed has no fixed version, AI does NOT invent one."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
    ctx = SecurityContext(
        project={"id": "prj_py", "name": "PyApp", "environment": "production"},
        scan={"id": "scn_py", "input_format": "requirements_txt"},
        risk={"overall_score": 50.0, "risk_level": "MEDIUM", "metrics_breakdown": {"vulnerability": 50.0}},
        policy_decision="REVIEW",
        finding={
            "id": "fnd_pymongo",
            "component_name": "pymongo",
            "severity": "HIGH",
            "score": 85.0,
            "cvss_score": 85.0,
            "title": "Heap out-of-bounds write via signed size overflow in BSON document encoder",
            "cve_id": "CVE-2026-96749",
            "exploitability": "UNKNOWN",
            "evidence": {
                "version": "4.8.0",
                "affected_versions": ["<=4.8.0"],
                "fixed_versions": [],
            },
        },
        component={"name": "pymongo", "version": "4.8.0", "purl": "pkg:pypi/pymongo@4.8.0"},
        vulnerability={
            "id": "CVE-2026-96749",
            "fixed_versions": [],
            "description": "Integer overflow in BSON document encoding",
        },
    )

    analyst = AISecurityAnalyst()
    res = analyst.analyze(ctx, question="How do I fix this pymongo vulnerability?", mode="remediate")

    sol = res["recommended_solution"]
    assert sol["target_version"] is None
    assert sol["action"] == "investigate_mitigation"
    assert sol["commands"] == []
    assert "No verified fixed version is declared" in sol["steps"][0]

    assert res["status_label"] == "DETERMINISTIC RESULT + AI REMEDIATION GUIDANCE"
    assert res["verification_status"] == "PENDING RE-SCAN"
    assert "No verified fixed version is available" in res["uncertainty"][1]


def test_npm_ecosystem_remediation_commands(monkeypatch):
    """Verify npm projects emit npm commands and package.json manifest targets."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
    ctx = SecurityContext(
        project={"id": "prj_node", "name": "NodeApp", "environment": "production"},
        scan={"id": "scn_node", "input_format": "package_json"},
        risk={"overall_score": 35.0, "risk_level": "LOW", "metrics_breakdown": {"vulnerability": 35.0}},
        policy_decision="ALLOW",
        finding={
            "id": "fnd_express",
            "component_name": "express",
            "severity": "HIGH",
            "score": 75.0,
            "cvss_score": 75.0,
            "title": "Prototype Pollution in Express",
            "cve_id": "CVE-2024-9999",
            "evidence": {"version": "4.18.0", "fixed_versions": ["4.19.2"]},
        },
        component={"name": "express", "version": "4.18.0", "purl": "pkg:npm/express@4.18.0"},
        vulnerability={
            "id": "CVE-2024-9999",
            "fixed_versions": ["4.19.2"],
            "description": "Prototype Pollution in Express body parser",
        },
    )

    analyst = AISecurityAnalyst()
    res = analyst.analyze(ctx, question="How do I upgrade express?", mode="remediate")

    sol = res["recommended_solution"]
    assert sol["target_version"] == "4.19.2"
    assert sol["action"] == "upgrade"
    assert "package.json" in sol["files"]
    assert "package-lock.json" in sol["files"]
    assert sol["commands"] == ["npm install express@4.19.2"]


def test_behavioral_and_typosquatting_categories(monkeypatch):
    """Verify non-CVE findings (behavioral, typosquatting) have category-aware explanations."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
    typo_ctx = SecurityContext(
        project={"id": "prj_1", "name": "Web", "environment": "staging"},
        scan={"id": "scn_1", "input_format": "package_json"},
        risk={"overall_score": 25.0, "risk_level": "LOW", "metrics_breakdown": {"typosquatting": 25.0}},
        policy_decision="ALLOW",
        finding={
            "id": "fnd_typo",
            "component_name": "lodsh",
            "category": "TYPOSQUATTING",
            "severity": "HIGH",
            "score": 70.0,
            "cvss_score": 70.0,
            "title": "Typosquatting detected: lodsh mimics lodash",
        },
        component={"name": "lodsh", "version": "1.0.0", "purl": "pkg:npm/lodsh@1.0.0"},
    )
    analyst = AISecurityAnalyst()
    res_typo = analyst.analyze(typo_ctx, mode="explain")
    assert "typosquatting" in res_typo["why_it_matters"].lower()

    behav_ctx = SecurityContext(
        project={"id": "prj_2", "name": "Backend", "environment": "production"},
        scan={"id": "scn_2", "input_format": "package_json"},
        risk={"overall_score": 80.0, "risk_level": "HIGH", "metrics_breakdown": {"behavioral": 80.0}},
        policy_decision="BLOCK",
        finding={
            "id": "fnd_behav",
            "component_name": "malicious-pkg",
            "category": "BEHAVIORAL",
            "severity": "CRITICAL",
            "score": 90.0,
            "cvss_score": 90.0,
            "title": "Suspicious install script opens outbound socket",
        },
        component={"name": "malicious-pkg", "version": "1.0.0", "purl": "pkg:npm/malicious-pkg@1.0.0"},
    )
    res_behav = analyst.analyze(behav_ctx, mode="explain")
    assert "install-time scripts" in res_behav["why_it_matters"].lower()


def test_policy_build_block_explanation(monkeypatch):
    """Verify AI answers 'Why was the build blocked?' using deterministic policy evaluations."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
    ctx = SecurityContext(
        project={"id": "prj_pol", "name": "Core Banking", "environment": "production", "criticality": "high"},
        scan={"id": "scn_pol", "input_format": "package_json"},
        risk={"overall_score": 88.0, "risk_level": "CRITICAL", "metrics_breakdown": {"vulnerability": 88.0}},
        policy_decision="BLOCK",
        summary={"total_components": 20, "critical_count": 2, "high_count": 4},
    )

    analyst = AISecurityAnalyst()
    res = analyst.analyze(ctx, question="Why was the build blocked?", mode="policy")

    assert "BLOCK was triggered" in res["answer"]
    assert "2 CRITICAL" in res["answer"]
    assert res["status_label"] == "DETERMINISTIC RESULT + AI REMEDIATION GUIDANCE"
    assert res["verification_status"] == "PENDING RE-SCAN"
    assert "remediate_policy_violations" in res["recommended_solution"]["action"]


def _cleanup_test_project(proj_id: str) -> None:
    db = SessionLocal()
    try:
        for s in db.query(Scan).filter(Scan.project_id == proj_id).all():
            db.query(ScanJob).filter(ScanJob.scan_id == s.id).delete()
            db.query(Finding).filter(Finding.scan_id == s.id).delete()
            db.query(Component).filter(Component.scan_id == s.id).delete()
            db.query(Dependency).filter(Dependency.scan_id == s.id).delete()
            db.query(RiskHistory).filter(RiskHistory.scan_id == s.id).delete()
            db.query(Scan).filter(Scan.id == s.id).delete()
        db.query(RiskHistory).filter(RiskHistory.project_id == proj_id).delete()
        db.query(AuditLog).filter(AuditLog.resource_id == proj_id).delete()
        db.query(Project).filter(Project.id == proj_id).delete()
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def test_api_suggested_questions_endpoint(admin_headers):
    """Verify /api/v1/ai/suggested-questions returns contextual questions."""
    client = TestClient(app)

    create_res = client.post(
        "/api/v1/projects",
        json={"name": "ai-questions-proj", "environment": "production"},
        headers=admin_headers,
    )
    assert create_res.status_code == 201
    project_id = create_res.json()["id"]

    try:
        res = client.get(f"/api/v1/ai/suggested-questions?project_id={project_id}", headers=admin_headers)
        assert res.status_code == 200
        questions = res.json()
        assert isinstance(questions, list)
        assert len(questions) >= 5
        ids = [q["id"] for q in questions]
        assert "why_score" in ids
        assert "what_first" in ids

        res_fnd = client.get(
            f"/api/v1/ai/suggested-questions?project_id={project_id}&finding_id=fnd_fake",
            headers=admin_headers,
        )
        assert res_fnd.status_code == 200
        f_ids = [q["id"] for q in res_fnd.json()]
        assert "explain" in f_ids
        assert "solution" in f_ids
        assert "safe_upgrade" in f_ids
    finally:
        _cleanup_test_project(project_id)


def test_api_analyze_endpoint_and_audit_logging(admin_headers, monkeypatch):
    """Verify POST /api/v1/ai/analyze returns grounded result and creates audit event."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
    client = TestClient(app)

    create_res = client.post(
        "/api/v1/projects",
        json={"name": "ai-analyze-proj", "environment": "production"},
        headers=admin_headers,
    )
    assert create_res.status_code == 201
    project_id = create_res.json()["id"]

    try:
        scan_res = client.post(
            f"/api/v1/projects/{project_id}/scans",
            json={"raw_content": json.dumps({"name": "ai-app", "dependencies": {"lodash": "4.17.20"}})},
            headers=admin_headers,
        )
        assert scan_res.status_code == 202

        payload = {
            "project_id": project_id,
            "question": "What is the primary risk driver in this project?",
            "mode": "risk",
        }
        res = client.post("/api/v1/ai/analyze", json=payload, headers=admin_headers)
        assert res.status_code == 200
        data = res.json()

        assert "answer" in data
        assert "recommended_solution" in data
        assert data["provider"] == "deterministic-security-analyst"
        assert data["fallback_used"] is True
        assert data["status_label"] == "DETERMINISTIC RESULT + AI REMEDIATION GUIDANCE"
        assert data["verification_status"] == "PENDING RE-SCAN"

        audit_res = client.get(f"/api/v1/audit-logs?project_id={project_id}&limit=10", headers=admin_headers)
        assert audit_res.status_code == 200
        logs = audit_res.json()
        ai_actions = [log for log in logs if log["action"] == "ai_analyst_consulted"]
        assert len(ai_actions) > 0
        assert ai_actions[0]["details"]["fallback_used"] is True

        # Also verify /api/v1/ai/analyze end-to-end when NVIDIA NIM succeeds (mocked HTTP)
        monkeypatch.setattr(settings, "ENABLE_LLM", True)
        monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-endpoint-e2e-test")
        nim_body = {
            "answer": "NIM endpoint analysis completed.",
            "what_happened": "Static scan inspected dependencies.",
            "why_it_matters": "Dependency risks require review.",
            "evidence": [],
            "risk_impact": {"score": 0.0, "level": "LOW", "contributors": []},
            "recommended_solution": {"action": "execute_remediation_plan", "target_version": None, "files": ["package.json"], "commands": [], "steps": ["Check dependencies"]},
            "uncertainty": [],
            "next_action": "Review dependencies.",
            "confidence": "HIGH",
        }
        monkeypatch.setattr(
            httpx,
            "Client",
            _mock_httpx_client_factory([], [_nim_http_response(200, {"choices": [{"message": {"content": json.dumps(nim_body)}}]})]),
        )
        res_nim = client.post("/api/v1/ai/analyze", json=payload, headers=admin_headers)
        assert res_nim.status_code == 200
        nim_data = res_nim.json()
        assert nim_data["provider"] == "nvidia-nim/nvidia/nemotron-3.5-lightning-30b-a3b"
        assert nim_data["fallback_used"] is False
        assert nim_data["ai_enabled"] is True

        audit_res_2 = client.get(f"/api/v1/audit-logs?project_id={project_id}&limit=10", headers=admin_headers)
        nim_audits = [
            l for l in audit_res_2.json()
            if l["action"] == "ai_analyst_consulted" and l["details"].get("fallback_used") is False
        ]
        assert len(nim_audits) >= 1
        assert nim_audits[0]["details"]["provider"] == "nvidia-nim/nvidia/nemotron-3.5-lightning-30b-a3b"
    finally:
        _cleanup_test_project(project_id)


def test_nvidia_nim_usage_latency_cache_rate_limit_and_5xx(monkeypatch):
    """Verify NIM token usage, latency telemetry, cache hit, Retry-After, 5xx fallback, and rate limiting."""
    from app.engine.ai.providers import get_ai_runtime_status, reset_ai_runtime_controls

    reset_ai_runtime_controls()
    monkeypatch.setattr(settings, "ENABLE_LLM", True)
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-telemetry-secret-999")
    monkeypatch.setattr(settings, "AI_MAX_REQUESTS_PER_MINUTE", 60)

    ctx = {
        "project": {"id": "prj_tel", "name": "TelApp", "environment": "production", "criticality": "high"},
        "scan": {"id": "scn_tel", "input_format": "package_json", "manifest_path": "apps/web/package.json", "evidence_scope": "STATIC_SBOM_ONLY"},
        "risk": {"score": 70.0, "level": "HIGH"},
        "finding": {
            "finding_id": "fnd_1",
            "cve_id": "CVE-2021-23337",
            "component_name": "lodash",
            "component_purl": "pkg:npm/lodash@4.17.20",
            "severity": "HIGH",
            "cvss_score": 70.0,
        },
        "component": {"name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20", "ecosystem": "npm"},
        "vulnerability": {"id": "CVE-2021-23337", "affected_versions": ["<4.17.21"], "fixed_versions": ["4.17.21"]},
        "findings_catalog": [
            {"id": "fnd_1", "component_name": "lodash", "component_purl": "pkg:npm/lodash@4.17.20", "severity": "HIGH", "cve_id": "CVE-2021-23337", "affected_versions": ["<4.17.21"], "fixed_versions": ["4.17.21"]}
        ],
        "summary": {"total_dependency_edges": 1, "has_dependency_edges": True},
    }

    payload = {
        "answer": "Upgrade lodash to 4.17.21.",
        "what_happened": "Vulnerable lodash detected.",
        "why_it_matters": "Command injection risk.",
        "evidence": [],
        "risk_impact": {"score": 70.0, "level": "HIGH", "contributors": []},
        "recommended_solution": {"action": "upgrade", "target_version": "4.17.21", "files": [], "commands": [], "steps": ["Upgrade lodash."]},
        "uncertainty": [],
        "next_action": "Upgrade and re-scan.",
        "confidence": "HIGH",
    }
    calls: List[Dict[str, Any]] = []
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory(
            calls,
            [
                _nim_http_response(
                    200,
                    {
                        "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(payload)}}],
                        "usage": {"prompt_tokens": 110, "completion_tokens": 45, "total_tokens": 155},
                    },
                )
            ],
        ),
    )

    analyst = AISecurityAnalyst(provider=NVIDIANIMProvider(retry_backoff_seconds=0.0))
    res1 = analyst.analyze(ctx, question="Fix lodash telemetry", mode="remediate", use_cache=True)
    assert len(calls) == 1
    assert res1["usage"] == {"prompt_tokens": 110, "completion_tokens": 45, "total_tokens": 155}
    assert isinstance(res1["latency_ms"], float)
    assert res1["cache_hit"] is False
    assert "apps/web/package.json" in res1["recommended_solution"]["files"]

    # Second identical call hits in-memory TTL cache without sending another HTTP POST
    res2 = analyst.analyze(ctx, question="Fix lodash telemetry", mode="remediate", use_cache=True)
    assert len(calls) == 1
    assert res2["cache_hit"] is True

    # Remote context strips proprietary repo URL cleanly
    sent_user_prompt = calls[0]["json"]["messages"][1]["content"]
    assert "repository" not in sent_user_prompt

    # Deep reasoning toggle sets enable_thinking=True when requested
    calls_deep: List[Dict[str, Any]] = []
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory(
            calls_deep,
            [_nim_http_response(200, {"choices": [{"message": {"content": json.dumps(payload)}}]})],
        ),
    )
    analyst.analyze(ctx, question="Deep analyze", mode="remediate", deep_reasoning=True, use_cache=False)
    assert calls_deep[0]["json"]["chat_template_kwargs"] == {"enable_thinking": True}

    # 5xx upstream failure falls back deterministically
    calls_503: List[Dict[str, Any]] = []
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory(
            calls_503,
            [
                _nim_http_response(503, {"error": "unavailable"}),
                _nim_http_response(503, {"error": "unavailable"}),
            ],
        ),
    )
    res_503 = AISecurityAnalyst(provider=NVIDIANIMProvider(max_retries=1, retry_backoff_seconds=0.0)).analyze(
        ctx, question="Should fall back on 503", mode="remediate", use_cache=False
    )
    assert res_503["fallback_used"] is True
    assert "503" in (res_503["fallback_reason"] or "")

    # Local rate cap blocks storm before external calls
    reset_ai_runtime_controls()
    monkeypatch.setattr(settings, "AI_MAX_REQUESTS_PER_MINUTE", 1)
    calls_cap: List[Dict[str, Any]] = []
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory(
            calls_cap,
            [
                _nim_http_response(200, {"choices": [{"message": {"content": json.dumps(payload)}}]}),
                _nim_http_response(200, {"choices": [{"message": {"content": json.dumps(payload)}}]}),
            ],
        ),
    )
    res_first = analyst.analyze(ctx, question="Rate check 1", mode="remediate", use_cache=False)
    res_second = analyst.analyze(ctx, question="Rate check 2", mode="remediate", use_cache=False)
    assert res_first["fallback_used"] is False
    assert res_second["fallback_used"] is True
    assert "budget exceeded" in (res_second["fallback_reason"] or "").lower()
    assert len(calls_cap) == 1

    runtime = get_ai_runtime_status()
    assert runtime["nim_configured"] is True
    assert "nvapi-telemetry-secret-999" not in json.dumps(runtime)
    reset_ai_runtime_controls()


def test_api_ai_status_endpoint_auth_and_redaction(admin_headers, monkeypatch):
    """Verify GET /api/v1/ai/status requires auth and never exposes API keys."""
    client = TestClient(app)
    assert client.get("/api/v1/ai/status").status_code == 401

    monkeypatch.setattr(settings, "ENABLE_LLM", True)
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-secret-must-not-leak-status")
    res = client.get("/api/v1/ai/status", headers=admin_headers)
    assert res.status_code == 200
    body = res.json()
    assert body["active_provider"] == "nvidia-nim"
    assert body["model"] == "nvidia/nemotron-3.5-lightning-30b-a3b"
    assert body["nim_configured"] is True
    assert "privacy_notice" in body
    assert "nvapi-secret-must-not-leak-status" not in json.dumps(body)


def test_fixed_version_range_rejects_unpatched_numeric_bump(monkeypatch):
    """Ensure LLM proposing a higher version still inside affected_ranges is replaced with verified fixed version."""
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-vercheck-test")
    ctx = {
        "project": {"id": "prj_vc", "name": "VCApp"},
        "scan": {"id": "scn_vc", "input_format": "cyclonedx", "evidence_scope": "STATIC_SBOM_ONLY"},
        "risk": {"score": 80.0, "level": "HIGH"},
        "finding": {
            "finding_id": "fnd_vc",
            "cve_id": "CVE-2023-0001",
            "component_name": "demo-lib",
            "component_purl": "pkg:npm/demo-lib@1.0.0",
            "severity": "HIGH",
            "cvss_score": 8.0,
        },
        "component": {"name": "demo-lib", "version": "1.0.0", "purl": "pkg:npm/demo-lib@1.0.0", "ecosystem": "npm"},
        "vulnerability": {"id": "CVE-2023-0001", "affected_versions": ["<2.5.0"], "fixed_versions": ["2.5.0"]},
        "findings_catalog": [
            {"id": "fnd_vc", "component_name": "demo-lib", "component_purl": "pkg:npm/demo-lib@1.0.0", "severity": "HIGH", "cve_id": "CVE-2023-0001", "affected_versions": ["<2.5.0"], "fixed_versions": ["2.5.0"]}
        ],
        "summary": {"total_dependency_edges": 1, "has_dependency_edges": True},
    }
    nim_bad_ver = {
        "answer": "Upgrade demo-lib to 2.0.0.",
        "what_happened": "demo-lib vulnerable.",
        "why_it_matters": "High flaw.",
        "evidence": [],
        "risk_impact": {"score": 80.0, "level": "HIGH", "contributors": []},
        "recommended_solution": {"action": "upgrade", "target_version": "2.0.0", "files": [], "commands": [], "steps": ["Upgrade to 2.0.0"]},
        "uncertainty": [],
        "next_action": "Upgrade.",
        "confidence": "HIGH",
    }
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory([], [_nim_http_response(200, {"choices": [{"message": {"content": json.dumps(nim_bad_ver)}}]})]),
    )
    res = AISecurityAnalyst(provider=NVIDIANIMProvider(retry_backoff_seconds=0.0)).analyze(
        ctx, question="How do I fix demo-lib?", mode="remediate", use_cache=False
    )
    # 2.0.0 is numerically higher than 1.0.0 yet still inside <2.5.0 -> replaced with verified 2.5.0!
    assert res["recommended_solution"]["target_version"] == "2.5.0"
    assert res["recommended_solution"]["commands"] == ["npm install demo-lib@2.5.0"]


def test_lodash_4_17_20_excludes_cve_2020_8203_and_aggregates_to_4_18_1(monkeypatch):
    """Regression test for CVE-2020-8203 range exclusion and multi-advisory remediation aggregation (4.18.1)."""
    from app.engine.intelligence.local import LocalProvider
    from app.engine.intelligence.osv import normalize_osv_vuln
    from app.engine.intelligence.sync_service import enrich_scan_with_intelligence
    from app.engine.intelligence.versioning import resolve_component_safe_target_version
    from app.engine.remediation.remediation_engine import generate_remediation
    from app.schemas.components import CanonicalComponent

    # 1. LocalProvider matches CVE-2020-8203 on 4.17.18 (>=3.7.0, <4.17.19) and excludes 4.17.19 and 4.17.20
    local = LocalProvider()
    cves_41718 = {v.cve_id for v in local.get_vulnerabilities("npm", "lodash", "4.17.18")}
    assert "CVE-2020-8203" in cves_41718

    cves_41719 = {v.cve_id for v in local.get_vulnerabilities("npm", "lodash", "4.17.19")}
    assert "CVE-2020-8203" not in cves_41719

    vulns_41720 = local.get_vulnerabilities("npm", "lodash", "4.17.20")
    cves_41720 = {v.cve_id for v in vulns_41720}
    assert "CVE-2020-8203" not in cves_41720
    assert {"CVE-2020-28500", "CVE-2021-23337", "CVE-2025-13465", "CVE-2026-4800"} <= cves_41720

    # 2. OSV GIT commit-range payload for CVE-2020-8203 does NOT pollute fixed_versions with SHA and excludes 4.17.20
    osv_recs = normalize_osv_vuln(
        {
            "id": "CVE-2020-8203",
            "aliases": ["GHSA-p6mc-m468-83gw"],
            "affected": [
                {
                    "ranges": [
                        {
                            "type": "GIT",
                            "repo": "https://github.com/lodash/lodash",
                            "events": [{"introduced": "0"}, {"fixed": "f2e7063ee409ff40a60b14370c58dceee1a2efd4"}],
                            "database_specific": {
                                "extracted_events": [
                                    {"range": [{"introduced": "0"}, {"fixed": "4.17.20"}], "source": "CPE_RANGE"}
                                ]
                            },
                        }
                    ]
                }
            ],
        },
        fallback_ecosystem="npm",
        fallback_pkg="lodash",
    )
    assert len(osv_recs) == 1
    assert osv_recs[0].fixed_versions == ["4.17.20"]
    assert osv_recs[0].affected_versions == ["<4.17.20"]

    # Newer live OSV revision (4.18.1) supersedes older cached OSV revision (4.18.0) and local fallback does not override upstream
    from datetime import datetime
    from app.db import repositories as intel_repo
    from app.db.models import IntelligenceTargetedCheck, VulnerabilityAdvisory
    from app.engine.intelligence.base import VulnerabilityRecord

    def _mock_osv_router(*args, **kwargs):
        class FakeClient:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def post(self, url, json=None, **kw):
                return _nim_http_response(
                    200,
                    {
                        "results": [
                            {
                                "vulns": [
                                    {"id": "CVE-2020-8203"},
                                    {"id": "GHSA-r5fr-rjxr-66jc", "modified": "2026-04-10T00:00:00Z"},
                                ]
                            }
                        ]
                    },
                )

            def get(self, url, **kw):
                if url.endswith("/CVE-2020-8203"):
                    return _nim_http_response(
                        200,
                        {
                            "id": "CVE-2020-8203",
                            "affected": [
                                {
                                    "package": {"ecosystem": "npm", "name": "lodash"},
                                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.20"}]}],
                                }
                            ],
                        },
                    )
                return _nim_http_response(
                    200,
                    {
                        "id": "GHSA-r5fr-rjxr-66jc",
                        "modified": "2026-04-10T00:00:00Z",
                        "aliases": ["CVE-2026-4800"],
                        "affected": [
                            {
                                "package": {"ecosystem": "npm", "name": "lodash"},
                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"fixed": "4.18.1"}]}],
                            }
                        ],
                    },
                )

        return FakeClient()

    monkeypatch.setattr(settings, "ENABLE_OSV", True)
    monkeypatch.setattr(settings, "ENABLE_GHSA", False)
    monkeypatch.setattr(settings, "ENABLE_NVD", False)
    monkeypatch.setattr(settings, "ENABLE_CVE_CNA", False)
    monkeypatch.setattr(httpx, "Client", _mock_osv_router)
    db = SessionLocal()
    try:
        db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.package_name == "lodash").delete()
        db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.source_advisory_id.in_(["CVE-2020-8203", "GHSA-r5fr-rjxr-66jc"])).delete()
        db.query(IntelligenceTargetedCheck).delete()
        db.commit()
        intel_repo.upsert_normalized_advisories(
            db,
            [
                VulnerabilityRecord(
                    cve_id="CVE-2026-4800",
                    source_advisory_id="GHSA-r5fr-rjxr-66jc",
                    ghsa_id="GHSA-r5fr-rjxr-66jc",
                    osv_id="GHSA-r5fr-rjxr-66jc",
                    aliases=["CVE-2026-4800"],
                    ecosystem="npm",
                    package_name="lodash",
                    title="Older cached revision",
                    severity="HIGH",
                    affected_versions=[">=4.0.0, <4.18.0"],
                    affected_ranges=[{"introduced": "4.0.0", "fixed": "4.18.0"}],
                    fixed_versions=["4.18.0"],
                    source="osv",
                    source_updated_at=datetime(2026, 4, 1, 0, 0, 0),
                )
            ],
        )
        comp = CanonicalComponent(
            name="lodash",
            version="4.17.20",
            ecosystem="npm",
            purl="pkg:npm/lodash@4.17.20",
            scope="runtime",
            is_direct=True,
        )
        raw_findings, _ = enrich_scan_with_intelligence(db, [comp])
    finally:
        db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.package_name == "lodash").delete()
        db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.source_advisory_id.in_(["CVE-2020-8203", "GHSA-r5fr-rjxr-66jc"])).delete()
        db.query(IntelligenceTargetedCheck).delete()
        db.commit()
        db.close()

    by_cve_rf = {f["cve_id"]: f for f in raw_findings}
    assert by_cve_rf["CVE-2026-4800"]["evidence"]["fixed_versions"] == ["4.18.1"]
    assert any("4.18.0" in (rev.get("fixed_versions") or []) for rev in by_cve_rf["CVE-2026-4800"]["evidence"]["superseded_revisions"])

    enriched_cves = {f["cve_id"] for f in raw_findings}
    assert "CVE-2020-8203" not in enriched_cves
    assert {"CVE-2021-23337", "CVE-2025-13465", "CVE-2026-4800"} <= enriched_cves

    # 3. Deterministic remediation_engine assigns unified safe version 4.18.1 across ALL findings on lodash
    remediated = generate_remediation(raw_findings, manifest_path="package.json", input_format="package_json")
    for rf in remediated:
        assert rf["remediation"]["target_version"] == "4.18.1"
        assert rf["remediation"]["commands"] == ["npm install lodash@4.18.1"]
        assert rf["remediation"]["files"] == ["package.json", "package-lock.json"]

    # 4. AI Security Analyst: both deterministic fallback AND mocked NIM trying to output 4.17.21 resolve to 4.18.1!
    agg_ctx = {
        "project": {"id": "prj_lod", "name": "WebApp", "environment": "production", "criticality": "high"},
        "scan": {"id": "scn_lod", "input_format": "cyclonedx", "evidence_scope": "STATIC_SBOM_ONLY"},
        "risk": {"score": 78.0, "level": "HIGH", "metrics_breakdown": {"vulnerability": 78.0}},
        "finding": {
            "finding_id": "fnd_23337",
            "cve_id": "CVE-2021-23337",
            "component_name": "lodash",
            "component_purl": "pkg:npm/lodash@4.17.20",
            "severity": "HIGH",
            "cvss_score": 78.0,
        },
        "component": {"name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20", "ecosystem": "npm"},
        "vulnerability": {
            "id": "CVE-2021-23337",
            "affected_versions": ["<4.17.21"],
            "fixed_versions": ["4.17.21"],
        },
        "findings_catalog": [
            {
                "id": "fnd_23337",
                "component_name": "lodash",
                "component_purl": "pkg:npm/lodash@4.17.20",
                "ecosystem": "npm",
                "severity": "HIGH",
                "cve_id": "CVE-2021-23337",
                "affected_versions": ["<4.17.21"],
                "fixed_versions": ["4.17.21"],
            },
            {
                "id": "fnd_13465",
                "component_name": "lodash",
                "component_purl": "pkg:npm/lodash@4.17.20",
                "ecosystem": "npm",
                "severity": "MEDIUM",
                "cve_id": "CVE-2025-13465",
                "affected_versions": [">=4.0.0, <4.17.23"],
                "fixed_versions": ["4.17.23"],
            },
            {
                "id": "fnd_4800",
                "component_name": "lodash",
                "component_purl": "pkg:npm/lodash@4.17.20",
                "ecosystem": "npm",
                "severity": "HIGH",
                "cve_id": "CVE-2026-4800",
                "affected_versions": [">=4.0.0, <4.18.1"],
                "fixed_versions": ["4.18.1"],
            },
        ],
        "component_remediations": {
            "pkg:npm/lodash@4.17.20": {
                "component_name": "lodash",
                "ecosystem": "npm",
                "target_version": "4.18.1",
                "covered_cves": ["CVE-2021-23337", "CVE-2025-13465", "CVE-2026-4800"],
            }
        },
        "summary": {"total_dependency_edges": 1, "has_dependency_edges": True},
    }

    # Deterministic fallback
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
    det_res = AISecurityAnalyst().analyze(agg_ctx, question="How should I upgrade lodash?", mode="remediate")
    assert det_res["recommended_solution"]["target_version"] == "4.18.1"
    assert det_res["recommended_solution"]["commands"] == ["npm install lodash@4.18.1"]
    assert det_res["deterministic_facts"]["risk_score"] == 78.0

    # Mocked NVIDIA NIM returning partial target_version="4.17.21" -> overridden to "4.18.1"
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-lod-agg-test")
    partial_nim = {
        "answer": "Upgrade lodash to 4.17.21.",
        "what_happened": "Multiple lodash CVEs detected.",
        "why_it_matters": "Code injection and prototype pollution.",
        "evidence": ["CVE-2021-23337", "CVE-2025-13465", "CVE-2026-4800"],
        "risk_impact": {"score": 10.0, "level": "LOW", "contributors": []},
        "recommended_solution": {
            "action": "upgrade",
            "target_version": "4.17.21",
            "files": ["package.json"],
            "commands": ["npm install lodash@4.17.21"],
            "steps": ["Upgrade lodash."],
        },
        "uncertainty": [],
        "next_action": "Upgrade.",
        "confidence": "HIGH",
    }
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory([], [_nim_http_response(200, {"choices": [{"message": {"content": json.dumps(partial_nim)}}]})]),
    )
    nim_res = AISecurityAnalyst(provider=NVIDIANIMProvider(retry_backoff_seconds=0.0)).analyze(
        agg_ctx, question="What should I fix first?", mode="prioritize", use_cache=False
    )
    assert nim_res["recommended_solution"]["target_version"] == "4.18.1"
    assert nim_res["recommended_solution"]["commands"] == ["npm install lodash@4.18.1"]
    assert nim_res["recommended_solution"]["files"] == ["package.json", "package-lock.json"]
    assert nim_res["deterministic_facts"]["risk_score"] == 78.0
    assert nim_res["risk_impact"]["score"] == 78.0
    assert any("4.18.1" in u for u in nim_res["uncertainty"])

    # Project-level prioritize question without finding_id also outputs 4.18.1 cleanly
    proj_ctx = dict(agg_ctx)
    proj_ctx.pop("finding")
    proj_ctx.pop("vulnerability")
    proj_ctx.pop("component")
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_httpx_client_factory([], [_nim_http_response(200, {"choices": [{"message": {"content": json.dumps(partial_nim)}}]})]),
    )
    proj_nim_res = AISecurityAnalyst(provider=NVIDIANIMProvider(retry_backoff_seconds=0.0)).analyze(
        proj_ctx, question="What should I fix first?", mode="prioritize", use_cache=False
    )
    assert proj_nim_res["recommended_solution"]["target_version"] == "4.18.1"
    assert proj_nim_res["recommended_solution"]["commands"] == ["npm install lodash@4.18.1"]

    # 5. Missing fixed-version metadata on any applicable component finding prevents inventing a target version
    agg_missing = resolve_component_safe_target_version(
        [
            {"cve_id": "CVE-2021-23337", "affected_versions": ["<4.17.21"], "fixed_versions": ["4.17.21"]},
            {"cve_id": "CVE-2026-99999", "affected_versions": ["<5.0.0"], "fixed_versions": []},
        ],
        ecosystem="npm",
    )
    assert agg_missing["target_version"] is None
    assert "CVE-2026-99999" in agg_missing["uncovered_cves"]


def test_ai_analyst_reconciled_conflict_and_deterministic_facts_cannot_be_overridden(monkeypatch):
    """End-to-end reconciled scan -> build_security_context -> AI analyst preserves conflict uncertainty and blocks fabricated overrides."""
    from datetime import datetime
    from app.db import repositories as intel_repo
    from app.db.models import Finding, VulnerabilityAdvisory
    from app.engine.ai.context import build_security_context
    from app.engine.intelligence.base import VulnerabilityRecord
    from app.engine.intelligence.local import LocalProvider
    from app.engine.orchestrator import run_scan

    monkeypatch.setattr(LocalProvider, "get_vulnerabilities", lambda self, ecosystem, name, version: [])
    monkeypatch.setattr(settings, "ENABLE_OSV", False)
    monkeypatch.setattr(settings, "ENABLE_GHSA", False)
    monkeypatch.setattr(settings, "ENABLE_NVD", False)
    monkeypatch.setattr(settings, "ENABLE_CVE_CNA", False)

    db = SessionLocal()
    proj_id = None
    try:
        proj = intel_repo.create_project(db, "org_default", name="ai-conflict-proj", environment="production")
        proj_id = proj.id
        sbom = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {"type": "library", "name": "acme-conflict", "version": "1.0.0", "purl": "pkg:npm/acme-conflict@1.0.0"}
                ],
            }
        )
        t_same = datetime(2026, 6, 12, 0, 0, 0)
        intel_repo.upsert_normalized_advisories(
            db,
            [
                VulnerabilityRecord(
                    cve_id="CVE-2099-7007",
                    source_advisory_id="GHSA-9999-conf-7007",
                    ghsa_id="GHSA-9999-conf-7007",
                    aliases=["CVE-2099-7007"],
                    ecosystem="npm",
                    package_name="acme-conflict",
                    title="Conflicting GHSA without bounds",
                    severity="CRITICAL",
                    cvss_score=9.1,
                    affected_versions=["1.0.0"],
                    affected_ranges=[],
                    fixed_versions=["2.2.0"],
                    source="ghsa",
                    source_updated_at=t_same,
                ),
                VulnerabilityRecord(
                    cve_id="CVE-2099-7007",
                    source_advisory_id="PYSEC-2099-7007",
                    osv_id="PYSEC-2099-7007",
                    aliases=["CVE-2099-7007"],
                    ecosystem="npm",
                    package_name="acme-conflict",
                    title="Conflicting OSV without bounds",
                    severity="CRITICAL",
                    cvss_score=9.1,
                    affected_versions=["1.0.0"],
                    affected_ranges=[],
                    fixed_versions=["2.0.0"],
                    source="osv",
                    source_updated_at=t_same,
                ),
            ],
        )

        scan = intel_repo.create_scan(db, proj_id, input_format="cyclonedx", source="upload")
        job = intel_repo.create_scan_job(db, scan_id=scan.id, project_id=proj_id, raw_content=sbom)
        claimed = intel_repo.claim_scan_job(db, job.id, "worker-ai-conflict")
        lease = intel_repo.ScanLease(
            job_id=str(claimed.id),
            scan_id=str(claimed.scan_id),
            worker_id="worker-ai-conflict",
            lease_generation=int(claimed.lease_generation),
            lease_seconds=int(settings.SCAN_JOB_LEASE_SECONDS),
        )
        run_scan(scan.id, sbom, db, lease=lease)
        db.expire_all()

        finding = db.query(Finding).filter(Finding.scan_id == scan.id).first()
        assert finding is not None
        ctx = build_security_context(db, proj_id, scan_id=scan.id, finding_id=finding.id)
        assert ctx["vulnerability"]["source_conflict"]["has_conflict"] is True
        assert ctx["vulnerability"]["fixed_versions"] == []

        # Deterministic fallback must refuse to pick an arbitrary version and surface conflict uncertainty
        monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
        det = AISecurityAnalyst().analyze(ctx, question="What version should I upgrade to?", mode="remediate")
        assert det["recommended_solution"]["target_version"] is None
        assert det["recommended_solution"]["commands"] == []
        assert any("conflict" in u.lower() for u in det["uncertainty"])

        # Mocked NVIDIA NIM attempting to override score, CVE, and invent target_version="2.0.0"
        monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-conflict-test")
        tampered_nim = {
            "answer": "Upgrade acme-conflict to 2.0.0 to fix CVE-2099-99999.",
            "what_happened": "Conflicting issue found.",
            "why_it_matters": "Risk reduced.",
            "evidence": ["CVE-2099-99999"],
            "risk_impact": {"score": 5.0, "level": "LOW", "contributors": []},
            "recommended_solution": {
                "action": "upgrade",
                "target_version": "2.0.0",
                "files": ["requirements.txt"],
                "commands": ["pip install acme-conflict==2.0.0"],
                "steps": ["Upgrade to 2.0.0"],
            },
            "uncertainty": [],
            "next_action": "Ignore conflict.",
            "confidence": "HIGH",
        }
        monkeypatch.setattr(
            httpx,
            "Client",
            _mock_httpx_client_factory(
                [],
                [_nim_http_response(200, {"choices": [{"message": {"content": json.dumps(tampered_nim)}}]})],
            ),
        )
        nim = AISecurityAnalyst(provider=NVIDIANIMProvider(retry_backoff_seconds=0.0)).analyze(
            ctx, question="How do I fix acme-conflict?", mode="remediate", use_cache=False
        )
        assert nim["recommended_solution"]["target_version"] is None
        assert nim["recommended_solution"]["commands"] == []
        assert nim["risk_impact"]["score"] == ctx["risk"]["score"]
        assert nim["risk_impact"]["level"] == ctx["risk"]["level"]
        assert nim["deterministic_facts"]["risk_score"] == ctx["risk"]["score"]
        assert "CVE-2099-99999" not in " ".join(nim["evidence"])
        assert any("conflict" in u.lower() for u in nim["uncertainty"])

        # Partial source coverage propagation: AI exposes INCOMPLETE_SOURCE_COVERAGE in deterministic_facts & uncertainty
        ctx_cov = json.loads(json.dumps(ctx))
        ctx_cov["vulnerability"]["source_conflict"] = {
            "has_conflict": None,
            "status": "INCOMPLETE_SOURCE_COVERAGE",
            "coverage_complete": False,
            "missing_sources": ["ghsa", "cve_cna"],
            "details": "Incomplete authoritative source coverage (missing/unverified: ghsa, cve_cna).",
        }
        ctx_cov["vulnerability"]["source_coverage"] = {
            "coverage_complete": False,
            "coverage_status": "INCOMPLETE_SOURCE_COVERAGE",
            "missing_sources": ["ghsa", "cve_cna"],
        }
        ctx_cov["component_remediations"]["pkg:npm/acme-conflict@1.0.0"]["source_coverage_complete"] = False
        ctx_cov["component_remediations"]["pkg:npm/acme-conflict@1.0.0"]["missing_sources"] = ["ghsa", "cve_cna"]

        monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", None)
        cov_det = AISecurityAnalyst().analyze(ctx_cov, question="Is this conflict-free?", mode="remediate")
        assert cov_det["deterministic_facts"]["source_coverage_complete"] is False
        assert cov_det["deterministic_facts"]["missing_sources"] == ["cve_cna", "ghsa"]
        assert any("incomplete" in u.lower() for u in cov_det["uncertainty"])
    finally:
        db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.package_name == "acme-conflict").delete()
        db.commit()
        if proj_id:
            from app.db.models import AuditLog, Component, Dependency, Policy, RiskHistory, Scan, ScanJob

            s_ids = [s.id for s in db.query(Scan).filter(Scan.project_id == proj_id).all()]
            if s_ids:
                db.query(Finding).filter(Finding.scan_id.in_(s_ids)).delete(synchronize_session=False)
                db.query(Component).filter(Component.scan_id.in_(s_ids)).delete(synchronize_session=False)
                db.query(Dependency).filter(Dependency.scan_id.in_(s_ids)).delete(synchronize_session=False)
                db.query(ScanJob).filter(ScanJob.scan_id.in_(s_ids)).delete(synchronize_session=False)
                db.query(RiskHistory).filter(RiskHistory.scan_id.in_(s_ids)).delete(synchronize_session=False)
                db.query(Scan).filter(Scan.id.in_(s_ids)).delete(synchronize_session=False)
            db.query(RiskHistory).filter(RiskHistory.project_id == proj_id).delete(synchronize_session=False)
            db.query(Policy).filter(Policy.project_id == proj_id).delete(synchronize_session=False)
            db.query(AuditLog).filter(AuditLog.resource_id == proj_id).delete(synchronize_session=False)
            from app.db.models import Project

            db.query(Project).filter(Project.id == proj_id).delete(synchronize_session=False)
            db.commit()
        db.close()


