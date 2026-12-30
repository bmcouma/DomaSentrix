"""Integration tests for CLI history, storage, and comparison commands."""

import json
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from domasentrix.checks.dns import DNSAuditResult, DNSFinding
from domasentrix.checks.http import HTTPAuditResult, HTTPFinding
from domasentrix.checks.tls import TLSAuditResult
from domasentrix.cli import app
from domasentrix.storage import AssessmentStore

runner = CliRunner()


def test_assess_save_flag_stores_assessment_in_database(tmp_path: Path) -> None:
    db_path = tmp_path / "custom.db"
    dns_res = DNSAuditResult(
        domain="example.com",
        findings=[DNSFinding("SPF_MISSING", "medium", "No SPF.")],
    )
    tls_res = TLSAuditResult(domain="example.com", port=443)
    http_res = HTTPAuditResult(domain="example.com", http_port=80, https_port=443)

    with patch("domasentrix.cli.audit_dns", return_value=dns_res), \
         patch("domasentrix.cli.audit_tls", return_value=tls_res), \
         patch("domasentrix.cli.audit_http", return_value=http_res):
        result = runner.invoke(
            app,
            ["assess", "example.com", "--save", "--database", str(db_path)],
        )

    assert result.exit_code == 0
    assert "Saved assessment ID: 1" in result.stdout

    store = AssessmentStore(db_path)
    records = store.list_assessments()
    assert len(records) == 1
    assert records[0].domain == "example.com"
    assert records[0].overall_score == 94


def test_assess_database_flag_without_save_exits_with_error(tmp_path: Path) -> None:
    db_path = tmp_path / "custom.db"
    result = runner.invoke(
        app,
        ["assess", "example.com", "--database", str(db_path)],
    )

    assert result.exit_code == 1
    assert "--database can only be used with --save" in result.stderr


def test_history_lists_and_filters_assessments(tmp_path: Path) -> None:
    db_path = tmp_path / "custom.db"
    AssessmentStore(db_path)

    dns_res = DNSAuditResult(domain="example.com")
    tls_res = TLSAuditResult(domain="example.com", port=443)
    http_res = HTTPAuditResult(domain="example.com", http_port=80, https_port=443)

    with patch("domasentrix.cli.audit_dns", return_value=dns_res), \
         patch("domasentrix.cli.audit_tls", return_value=tls_res), \
         patch("domasentrix.cli.audit_http", return_value=http_res):
        runner.invoke(
            app,
            ["assess", "example.com", "--save", "--database", str(db_path)],
        )

    dns_other = DNSAuditResult(domain="other.org")
    tls_other = TLSAuditResult(domain="other.org", port=443)
    http_other = HTTPAuditResult(domain="other.org", http_port=80, https_port=443)

    with patch("domasentrix.cli.audit_dns", return_value=dns_other), \
         patch("domasentrix.cli.audit_tls", return_value=tls_other), \
         patch("domasentrix.cli.audit_http", return_value=http_other):
        runner.invoke(
            app,
            ["assess", "other.org", "--save", "--database", str(db_path)],
        )

    # List all
    res_all = runner.invoke(app, ["history", "--database", str(db_path)])
    assert res_all.exit_code == 0
    assert "example.com" in res_all.stdout
    assert "other.org" in res_all.stdout

    # List filtered by domain argument
    res_filtered = runner.invoke(
        app,
        ["history", "example.com", "--database", str(db_path)],
    )
    assert res_filtered.exit_code == 0
    assert "example.com" in res_filtered.stdout
    assert "other.org" not in res_filtered.stdout

    # JSON format
    res_json = runner.invoke(
        app,
        ["history", "--format", "json", "--database", str(db_path)],
    )
    assert res_json.exit_code == 0
    parsed = json.loads(res_json.stdout)
    assert len(parsed) == 2


def test_show_command_displays_and_exports_saved_report(tmp_path: Path) -> None:
    db_path = tmp_path / "custom.db"
    dns_res = DNSAuditResult(
        domain="example.com",
        findings=[DNSFinding("SPF_MISSING", "medium", "No SPF.")],
    )
    tls_res = TLSAuditResult(domain="example.com", port=443)
    http_res = HTTPAuditResult(domain="example.com", http_port=80, https_port=443)

    with patch("domasentrix.cli.audit_dns", return_value=dns_res), \
         patch("domasentrix.cli.audit_tls", return_value=tls_res), \
         patch("domasentrix.cli.audit_http", return_value=http_res):
        runner.invoke(
            app,
            ["assess", "example.com", "--save", "--database", str(db_path)],
        )

    # Text display
    show_text = runner.invoke(app, ["show", "1", "--database", str(db_path)])
    assert show_text.exit_code == 0
    assert "Security assessment for: example.com" in show_text.stdout
    assert "Overall score: 94" in show_text.stdout
    assert "SPF_MISSING" in show_text.stdout

    # JSON export
    show_json = runner.invoke(
        app,
        ["show", "1", "--format", "json", "--database", str(db_path)],
    )
    assert show_json.exit_code == 0
    parsed = json.loads(show_json.stdout)
    assert parsed["target"]["domain"] == "example.com"

    # HTML export to file
    html_file = tmp_path / "report.html"
    show_html = runner.invoke(
        app,
        [
            "show",
            "1",
            "--format",
            "html",
            "--output",
            str(html_file),
            "--database",
            str(db_path),
        ],
    )
    assert show_html.exit_code == 0
    assert html_file.exists()
    assert "Security Assessment Report" in html_file.read_text(encoding="utf-8")

    # Non-existent ID
    show_missing = runner.invoke(app, ["show", "999", "--database", str(db_path)])
    assert show_missing.exit_code == 1
    assert "No saved assessment with ID 999" in show_missing.stderr


def test_compare_command_detects_drift_and_exports(tmp_path: Path) -> None:
    db_path = tmp_path / "custom.db"

    # Assessment 1: baseline with SPF_MISSING
    dns1 = DNSAuditResult(
        domain="example.com",
        findings=[DNSFinding("SPF_MISSING", "medium", "No SPF.")],
    )
    tls1 = TLSAuditResult(domain="example.com", port=443)
    http1 = HTTPAuditResult(domain="example.com", http_port=80, https_port=443)
    with patch("domasentrix.cli.audit_dns", return_value=dns1), \
         patch("domasentrix.cli.audit_tls", return_value=tls1), \
         patch("domasentrix.cli.audit_http", return_value=http1):
        runner.invoke(
            app,
            ["assess", "example.com", "--save", "--database", str(db_path)],
        )

    # Assessment 2: comparison where SPF is resolved, but HTTP_CSP_MISSING is new
    dns2 = DNSAuditResult(domain="example.com")
    tls2 = TLSAuditResult(domain="example.com", port=443)
    http2 = HTTPAuditResult(
        domain="example.com",
        http_port=80,
        https_port=443,
        findings=[
            HTTPFinding(
                "HTTP_CSP_MISSING",
                "high",
                "No CSP.",
                "evidence",
                "remediation",
            )
        ],
    )
    with patch("domasentrix.cli.audit_dns", return_value=dns2), \
         patch("domasentrix.cli.audit_tls", return_value=tls2), \
         patch("domasentrix.cli.audit_http", return_value=http2):
        runner.invoke(
            app,
            ["assess", "example.com", "--save", "--database", str(db_path)],
        )

    # Text compare
    cmp_res = runner.invoke(app, ["compare", "1", "2", "--database", str(db_path)])
    assert cmp_res.exit_code == 0
    assert "Assessment comparison for: example.com" in cmp_res.stdout
    assert "RESOLVED" in cmp_res.stdout
    assert "NEW" in cmp_res.stdout

    # JSON compare
    cmp_json = runner.invoke(
        app,
        ["compare", "1", "2", "--format", "json", "--database", str(db_path)],
    )
    assert cmp_json.exit_code == 0
    parsed = json.loads(cmp_json.stdout)
    assert parsed["report_type"] == "assessment_comparison"
    assert parsed["summary"]["counts"] == {"new": 1, "persistent": 0, "resolved": 1}

    # HTML compare
    cmp_html_file = tmp_path / "diff.html"
    cmp_html = runner.invoke(
        app,
        [
            "compare",
            "1",
            "2",
            "--format",
            "html",
            "--output",
            str(cmp_html_file),
            "--database",
            str(db_path),
        ],
    )
    assert cmp_html.exit_code == 0
    assert cmp_html_file.exists()
    assert "Security Drift Report" in cmp_html_file.read_text(encoding="utf-8")


def test_delete_and_clear_history_commands(tmp_path: Path) -> None:
    db_path = tmp_path / "custom.db"
    dns_res = DNSAuditResult(domain="example.com")
    tls_res = TLSAuditResult(domain="example.com", port=443)
    http_res = HTTPAuditResult(domain="example.com", http_port=80, https_port=443)

    with patch("domasentrix.cli.audit_dns", return_value=dns_res), \
         patch("domasentrix.cli.audit_tls", return_value=tls_res), \
         patch("domasentrix.cli.audit_http", return_value=http_res):
        runner.invoke(
            app,
            ["assess", "example.com", "--save", "--database", str(db_path)],
        )
        runner.invoke(
            app,
            ["assess", "example.com", "--save", "--database", str(db_path)],
        )

    del_res = runner.invoke(app, ["history-delete", "1", "--database", str(db_path)])
    assert del_res.exit_code == 0
    assert "Deleted assessment ID: 1" in del_res.stdout

    clear_res = runner.invoke(
        app,
        ["history-clear", "--yes", "--database", str(db_path)],
    )
    assert clear_res.exit_code == 0
    assert "Deleted 1 assessment(s)." in clear_res.stdout
