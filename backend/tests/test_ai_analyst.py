"""Comprehensive Tests for AI Security Analyst & Remediation Assistant."""
import json
import os
import sys

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from main import app
from app.db.base import SessionLocal
from app.db.models import AuditLog, Component, Dependency, Finding, Project, RiskHistory, Scan, ScanJob
from app.engine.ai.analyst import AISecurityAnalyst
from app.engine.ai.providers import DeterministicAnalystProvider, get_ai_provider

SecurityContext = dict


def test_ai_provider_fallback_to_deterministic(monkeypatch):
    """Verify that when local LLM is offline, system safely falls back to DeterministicAnalystProvider."""
    from app.engine.ai.providers import OllamaProvider

    monkeypatch.setattr(OllamaProvider, "is_available", lambda self: False)
    provider = get_ai_provider()
    assert isinstance(provider, DeterministicAnalystProvider)
    assert provider.name == "deterministic-security-analyst"


def test_multi_finding_prioritization_ranking():
    """Verify AI Security Analyst correctly prioritizes the most severe/impactful finding."""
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
        "uncertainty", "next_action", "confidence", "provider", "status_label",
        "verification_status",
    ]
    for key in expected_keys:
        assert key in res, f"Missing key '{key}' in AI analyst response"

    assert "python-jose" in res["answer"]
    assert res["status_label"] == "DETERMINISTIC RESULT + AI REMEDIATION GUIDANCE"
    assert res["verification_status"] == "PENDING RE-SCAN"
    assert res["risk_impact"]["score"] == 75.5


def test_pymongo_regression_and_fixed_version_integrity():
    """Verify PyMongo regression: When upstream feed has no fixed version, AI does NOT invent one."""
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


def test_npm_ecosystem_remediation_commands():
    """Verify npm projects emit npm commands and package.json manifest targets."""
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


def test_behavioral_and_typosquatting_categories():
    """Verify non-CVE findings (behavioral, typosquatting) have category-aware explanations."""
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


def test_policy_build_block_explanation():
    """Verify AI answers 'Why was the build blocked?' using deterministic policy evaluations."""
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


def test_api_analyze_endpoint_and_audit_logging(admin_headers):
    """Verify POST /api/v1/ai/analyze returns grounded result and creates audit event."""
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
        assert data["status_label"] == "DETERMINISTIC RESULT + AI REMEDIATION GUIDANCE"
        assert data["verification_status"] == "PENDING RE-SCAN"

        audit_res = client.get(f"/api/v1/audit-logs?project_id={project_id}&limit=10", headers=admin_headers)
        assert audit_res.status_code == 200
        logs = audit_res.json()
        ai_actions = [log for log in logs if log["action"] == "ai_analyst_consulted"]
        assert len(ai_actions) > 0
    finally:
        _cleanup_test_project(project_id)
