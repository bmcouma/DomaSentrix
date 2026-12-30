"""Tests for safe comparison of saved assessments and security drift."""

from pathlib import Path

import pytest

from domasentrix.checks.dns import DNSAuditResult, DNSFinding
from domasentrix.checks.http import HTTPAuditResult, HTTPFinding
from domasentrix.checks.tls import TLSAuditResult, TLSFinding
from domasentrix.comparison import compare_assessments
from domasentrix.reporting.json import serialize_assessment_report
from domasentrix.scoring import score_assessment
from domasentrix.storage import AssessmentStore


def _saved_assessment(
    store: AssessmentStore,
    domain: str,
    *,
    dns_findings: list[DNSFinding] | None = None,
    tls_findings: list[TLSFinding] | None = None,
    http_findings: list[HTTPFinding] | None = None,
    dns_errors: dict[str, str] | None = None,
    tls_errors: dict[str, str] | None = None,
    http_errors: dict[str, str] | None = None,
):
    assessment = score_assessment(
        DNSAuditResult(
            domain=domain,
            findings=[] if dns_findings is None else dns_findings,
            errors={} if dns_errors is None else dns_errors,
        ),
        TLSAuditResult(
            domain=domain,
            port=443,
            findings=[] if tls_findings is None else tls_findings,
            errors={} if tls_errors is None else tls_errors,
        ),
        HTTPAuditResult(
            domain=domain,
            http_port=80,
            https_port=443,
            findings=[] if http_findings is None else http_findings,
            errors={} if http_errors is None else http_errors,
        ),
    )
    return store.save_report(serialize_assessment_report(domain, assessment))


def test_comparison_reports_new_persistent_resolved_findings_and_score_delta(
    tmp_path: Path,
) -> None:
    store = AssessmentStore(tmp_path / "history.db")
    baseline = _saved_assessment(
        store,
        "example.com",
        dns_findings=[DNSFinding("SPF_MISSING", "medium", "No SPF policy.")],
        tls_findings=[TLSFinding("TLS_WEAK", "high", "Weak TLS configuration.")],
        http_findings=[
            HTTPFinding(
                "HTTP_CSP_MISSING",
                "medium",
                "CSP is absent.",
                "No CSP header.",
                "Set a policy.",
            )
        ],
    )
    comparison = _saved_assessment(
        store,
        "example.com",
        dns_findings=[
            DNSFinding("SPF_MISSING", "medium", "No SPF policy."),
            DNSFinding("DMARC_MISSING", "low", "No DMARC policy."),
        ],
        http_findings=[
            HTTPFinding(
                "HTTP_CSP_MISSING",
                "medium",
                "CSP is absent.",
                "No CSP header.",
                "Set a policy.",
            )
        ],
    )

    result = compare_assessments(baseline, comparison)

    assert result.domain == "example.com"
    assert result.baseline_score == 76
    assert result.comparison_score == 86
    assert result.score_delta == 10
    assert result.score_change == "improved"
    assert result.risk_change == "unchanged"
    assert result.is_complete

    dns = result.sources[0]
    assert dns.source == "dns"
    assert [
        (change.status, change.baseline.code if change.baseline else None)
        for change in dns.changes
    ] == [("new", None), ("persistent", "SPF_MISSING")]
    assert dns.changes[0].comparison is not None
    assert dns.changes[0].comparison.code == "DMARC_MISSING"

    tls = result.sources[1]
    assert [
        (change.status, change.baseline.code if change.baseline else None)
        for change in tls.changes
    ] == [("resolved", "TLS_WEAK")]

    assert result.sources[2].changes[0].status == "persistent"
    assert len(result.new_findings) == 1
    assert len(result.persistent_findings) == 2
    assert len(result.resolved_findings) == 1
    assert result.limitations == ()


def test_comparison_score_regression_and_risk_deterioration(
    tmp_path: Path,
) -> None:
    store = AssessmentStore(tmp_path / "history.db")
    baseline = _saved_assessment(store, "example.com")
    comparison = _saved_assessment(
        store,
        "example.com",
        dns_findings=[DNSFinding("SPF_MISSING", "high", "No SPF policy.")],
        tls_findings=[
            TLSFinding("TLS_CERTIFICATE_EXPIRED", "critical", "Cert expired.")
        ],
    )

    result = compare_assessments(baseline, comparison)

    assert result.baseline_score == 100
    assert result.baseline_risk == "low"
    assert result.comparison_score == 68
    assert result.comparison_risk == "high"
    assert result.score_delta == -32
    assert result.score_change == "regressed"
    assert result.risk_change == "deteriorated"


def test_comparison_identical_assessments_shows_no_change(
    tmp_path: Path,
) -> None:
    store = AssessmentStore(tmp_path / "history.db")
    assessment = _saved_assessment(
        store,
        "example.com",
        dns_findings=[DNSFinding("SPF_MISSING", "medium", "No SPF policy.")],
    )

    result = compare_assessments(assessment, assessment)

    assert result.score_delta == 0
    assert result.score_change == "unchanged"
    assert result.risk_change == "unchanged"
    assert len(result.new_findings) == 0
    assert len(result.persistent_findings) == 1
    assert len(result.resolved_findings) == 0


def test_stable_finding_identity_preserves_persistent_status_across_updates(
    tmp_path: Path,
) -> None:
    store = AssessmentStore(tmp_path / "history.db")
    baseline = _saved_assessment(
        store,
        "example.com",
        http_findings=[
            HTTPFinding(
                "HTTP_CSP_WEAK_POLICY",
                "medium",
                "The CSP contains unsafe-inline.",
                "script-src 'unsafe-inline'",
                "Remove unsafe-inline.",
            )
        ],
    )
    comparison = _saved_assessment(
        store,
        "example.com",
        http_findings=[
            HTTPFinding(
                "HTTP_CSP_WEAK_POLICY",
                "medium",
                "Different wording: CSP policy is broad and weak.",
                "script-src 'unsafe-inline' https:",
                "Update CSP directive.",
            )
        ],
    )

    result = compare_assessments(baseline, comparison)

    http_source = result.sources[2]
    assert len(http_source.changes) == 1
    change = http_source.changes[0]
    assert change.status == "persistent"
    assert change.baseline is not None and change.comparison is not None
    assert change.baseline.code == "HTTP_CSP_WEAK_POLICY"
    assert change.comparison.code == "HTTP_CSP_WEAK_POLICY"
    assert change.baseline.evidence == "script-src 'unsafe-inline'"
    assert change.comparison.evidence == "script-src 'unsafe-inline' https:"


def test_incomplete_source_is_inconclusive_and_never_marks_findings_resolved(
    tmp_path: Path,
) -> None:
    store = AssessmentStore(tmp_path / "history.db")
    baseline = _saved_assessment(
        store,
        "example.com",
        dns_findings=[DNSFinding("SPF_MISSING", "medium", "No SPF policy.")],
    )
    partial = _saved_assessment(
        store,
        "example.com",
        dns_errors={"A": "Resolver timed out."},
    )

    result = compare_assessments(baseline, partial)

    assert result.score_delta is None
    assert result.score_change == "inconclusive"
    assert result.risk_change == "inconclusive"
    assert not result.is_complete
    assert len(result.limitations) > 0

    dns = result.sources[0]
    assert not dns.comparable
    assert dns.changes == ()
    assert [finding.code for finding in dns.baseline_observations] == ["SPF_MISSING"]
    assert dns.comparison_observations == ()
    assert len(result.resolved_findings) == 0


def test_comparison_rejects_different_target_domains(tmp_path: Path) -> None:
    store = AssessmentStore(tmp_path / "history.db")
    baseline = _saved_assessment(store, "example.com")
    other = _saved_assessment(store, "other.example")

    with pytest.raises(ValueError, match="same normalized domain"):
        compare_assessments(baseline, other)
