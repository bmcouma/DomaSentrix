"""Tests for comparison report JSON serialization and HTML rendering."""

import json
from pathlib import Path

import pytest

from domasentrix.checks.dns import DNSAuditResult, DNSFinding
from domasentrix.checks.http import HTTPAuditResult, HTTPFinding
from domasentrix.checks.tls import TLSAuditResult
from domasentrix.comparison import compare_assessments
from domasentrix.reporting import (
    build_comparison_report,
    render_comparison_html_report,
    serialize_comparison_report,
)
from domasentrix.reporting.json import serialize_assessment_report
from domasentrix.scoring import score_assessment
from domasentrix.storage import AssessmentStore


def _saved_record(
    store: AssessmentStore,
    domain: str,
    *,
    dns_findings: list[DNSFinding] | None = None,
    http_findings: list[HTTPFinding] | None = None,
    dns_errors: dict[str, str] | None = None,
):
    assessment = score_assessment(
        DNSAuditResult(
            domain=domain,
            findings=[] if dns_findings is None else dns_findings,
            errors={} if dns_errors is None else dns_errors,
        ),
        TLSAuditResult(domain=domain, port=443),
        HTTPAuditResult(
            domain=domain,
            http_port=80,
            https_port=443,
            findings=[] if http_findings is None else http_findings,
        ),
    )
    return store.save_report(serialize_assessment_report(domain, assessment))


def test_build_and_serialize_comparison_report(tmp_path: Path) -> None:
    store = AssessmentStore(tmp_path / "history.db")
    base = _saved_record(
        store,
        "example.com",
        dns_findings=[DNSFinding("SPF_MISSING", "medium", "No SPF.")],
    )
    comp = _saved_record(
        store,
        "example.com",
        http_findings=[
            HTTPFinding(
                "HTTP_CSP_MISSING",
                "high",
                "CSP is absent.",
                "Header missing",
                "Add CSP",
            )
        ],
    )

    comparison = compare_assessments(base, comp)
    report_dict = build_comparison_report(comparison)

    assert report_dict["schema_version"] == "1.0"
    assert report_dict["report_type"] == "assessment_comparison"
    assert report_dict["target"] == {"domain": "example.com"}
    summary = report_dict["summary"]
    assert isinstance(summary, dict)
    assert summary["counts"] == {"new": 1, "persistent": 0, "resolved": 1}

    serialized = serialize_comparison_report(comparison)
    parsed = json.loads(serialized)
    assert parsed["report_type"] == "assessment_comparison"
    assert len(parsed["changes"]) == 2


def test_render_comparison_html_report(tmp_path: Path) -> None:
    store = AssessmentStore(tmp_path / "history.db")
    base = _saved_record(
        store,
        "example.com",
        dns_findings=[DNSFinding("SPF_MISSING", "medium", "No SPF policy found.")],
    )
    comp = _saved_record(store, "example.com")

    comparison = compare_assessments(base, comp)
    report_dict = build_comparison_report(comparison)
    html = render_comparison_html_report(report_dict)

    assert "<!DOCTYPE html>" in html
    assert "Security Drift Report - example.com" in html
    assert "Executive Drift Summary" in html
    assert "SPF_MISSING" in html
    assert "status-resolved" in html
    assert "RESOLVED" in html
    assert "+6" in html or "Improved" in html


def test_comparison_html_report_escapes_dynamic_content() -> None:
    malicious_data = {
        "schema_version": "1.0",
        "report_type": "assessment_comparison",
        "generated_at": "2026-11-22T00:00:00Z",
        "target": {"domain": "xss<script>alert(1)</script>.com"},
        "baseline": {
            "assessment_id": 1,
            "created_at": "2026-11-22T00:00:00Z",
            "score": 80,
            "risk": "low",
        },
        "comparison": {
            "assessment_id": 2,
            "created_at": "2026-11-22T01:00:00Z",
            "score": 90,
            "risk": "low",
        },
        "summary": {
            "score_delta": 10,
            "score_change": "improved",
            "risk_change": "unchanged",
            "is_complete": True,
            "counts": {"new": 1, "persistent": 0, "resolved": 0},
        },
        "limitations": ["Limitation with <bold>html</bold>"],
        "changes": [
            {
                "source": "http",
                "code": "XSS_CODE<script>",
                "status": "new",
                "severity": "high",
                "message": "Dangerous <img> payload",
                "evidence": "<script>alert(2)</script>",
                "remediation": "Escape <all> tags",
            }
        ],
    }

    html = render_comparison_html_report(malicious_data)

    assert "<script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html
    assert "&lt;bold&gt;html&lt;/bold&gt;" in html


def test_comparison_html_rejects_unsupported_report_type() -> None:
    bad_data = {
        "schema_version": "1.0",
        "report_type": "invalid_type",
        "generated_at": "2026-11-22T00:00:00Z",
        "target": {"domain": "example.com"},
        "baseline": {},
        "comparison": {},
        "summary": {},
        "limitations": [],
        "changes": [],
    }

    with pytest.raises(ValueError, match="Unsupported report type"):
        render_comparison_html_report(bad_data)
