"""Tests for local SQLite assessment history."""

import os
import sqlite3
import stat
from pathlib import Path

import pytest

from domasentrix.checks.dns import DNSAuditResult, DNSFinding
from domasentrix.checks.http import HTTPAuditResult
from domasentrix.checks.tls import TLSAuditResult
from domasentrix.reporting.json import serialize_assessment_report
from domasentrix.scoring import score_assessment
from domasentrix.storage import (
    AssessmentStorageError,
    AssessmentStore,
    default_database_path,
)
from domasentrix.storage.sqlite import _default_database_path


def _report_json(
    domain: str = "example.com",
    *,
    has_errors: bool = False,
) -> str:
    dns_result = DNSAuditResult(
        domain=domain,
        findings=[DNSFinding("SPF_MISSING", "medium", "No SPF policy was found.")],
        errors={"A": "Resolver timed out."} if has_errors else {},
    )
    assessment = score_assessment(
        dns_result,
        TLSAuditResult(domain=domain, port=443),
        HTTPAuditResult(domain=domain, http_port=80, https_port=443),
    )
    return serialize_assessment_report(domain, assessment)


def test_default_database_location_uses_platform_application_data(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _default_database_path(
        {"LOCALAPPDATA": r"C:\Users\tester\AppData\Local"},
        "nt",
        "win32",
    ) == Path(r"C:\Users\tester\AppData\Local\DomaSentrix\domasentrix.db")
    assert _default_database_path({}, "nt", "win32") == (
        Path.home() / "AppData" / "Local" / "DomaSentrix" / "domasentrix.db"
    )
    assert _default_database_path(
        {"XDG_DATA_HOME": "/tmp/app-data"},
        "posix",
        "linux",
    ) == Path("/tmp/app-data/domasentrix/domasentrix.db")
    assert _default_database_path({}, "posix", "darwin") == (
        Path.home()
        / "Library"
        / "Application Support"
        / "DomaSentrix"
        / "domasentrix.db"
    )

    monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\tester\AppData\Local")
    assert default_database_path() == Path(
        r"C:\Users\tester\AppData\Local\DomaSentrix\domasentrix.db"
    )


def test_database_creation_sets_version_and_restrictive_posix_permissions(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "private" / "domasentrix.db"

    AssessmentStore(database_path)

    with sqlite3.connect(database_path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (1,)
        table_names = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert "assessments" in table_names
    if os.name != "nt":
        assert stat.S_IMODE(database_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(database_path.parent.stat().st_mode) == 0o700


def test_save_list_filter_and_retrieve_complete_and_partial_assessments(
    tmp_path: Path,
) -> None:
    store = AssessmentStore(tmp_path / "history.db")
    complete_json = _report_json()
    complete = store.save_report(complete_json)
    partial_json = _report_json("example.com", has_errors=True)
    partial = store.save_report(partial_json)
    other_domain = store.save_report(_report_json("other.example"))

    assert complete.assessment_id < partial.assessment_id < other_domain.assessment_id
    assert complete.is_complete
    assert complete.overall_score == 94
    assert complete.risk_level == "low"
    assert not partial.is_complete
    assert partial.overall_score is None
    assert partial.risk_level is None
    assert partial.report_json == partial_json

    history = store.list_assessments()
    assert [record.assessment_id for record in history] == [
        other_domain.assessment_id,
        partial.assessment_id,
        complete.assessment_id,
    ]
    assert [
        record.assessment_id
        for record in store.list_assessments(domain="EXAMPLE.COM.", limit=1)
    ] == [partial.assessment_id]
    assert store.get_assessment(complete.assessment_id).report_json == complete_json
    assert store.list_assessments(domain="missing.example") == []


def test_get_latest_assessment_and_assessment_exists(
    tmp_path: Path,
) -> None:
    store = AssessmentStore(tmp_path / "history.db")
    assert store.get_latest_assessment("example.com") is None
    assert not store.assessment_exists(999)

    first = store.save_report(_report_json("example.com"))
    second = store.save_report(_report_json("example.com"))
    other = store.save_report(_report_json("other.org"))

    assert store.assessment_exists(first.assessment_id)
    assert store.assessment_exists(second.assessment_id)
    assert store.assessment_exists(other.assessment_id)

    latest = store.get_latest_assessment("example.com")
    assert latest is not None
    assert latest.assessment_id == second.assessment_id
    assert latest.domain == "example.com"

    latest_other = store.get_latest_assessment("OTHER.ORG.")
    assert latest_other is not None
    assert latest_other.assessment_id == other.assessment_id


def test_delete_and_clear_history_affect_only_requested_records(
    tmp_path: Path,
) -> None:
    store = AssessmentStore(tmp_path / "history.db")
    first = store.save_report(_report_json())
    second = store.save_report(_report_json("other.example"))

    store.delete_assessment(first.assessment_id)
    assert [record.assessment_id for record in store.list_assessments()] == [
        second.assessment_id
    ]
    assert store.clear_history() == 1
    assert store.list_assessments() == []


def test_storage_rejects_missing_records_invalid_limits_and_bad_reports(
    tmp_path: Path,
) -> None:
    store = AssessmentStore(tmp_path / "history.db")

    with pytest.raises(AssessmentStorageError, match="No saved assessment"):
        store.get_assessment(42)
    with pytest.raises(AssessmentStorageError, match="No saved assessment"):
        store.delete_assessment(42)
    with pytest.raises(ValueError, match="History limit"):
        store.list_assessments(limit=0)
    with pytest.raises(ValueError, match="History limit"):
        store.list_assessments(limit=1001)
    with pytest.raises(ValueError, match="Assessment ID"):
        store.get_assessment(0)
    with pytest.raises(ValueError, match="Assessment ID"):
        store.assessment_exists(-1)
    with pytest.raises(AssessmentStorageError, match="valid JSON"):
        store.save_report("{")
    assert store.list_assessments() == []


def test_database_rejects_newer_schema_version(tmp_path: Path) -> None:
    database_path = tmp_path / "future.db"
    with sqlite3.connect(database_path) as connection:
        connection.execute("PRAGMA user_version = 999")

    with pytest.raises(AssessmentStorageError, match="newer than supported"):
        AssessmentStore(database_path)


def test_database_rejects_directory_path(tmp_path: Path) -> None:
    dir_path = tmp_path / "is_a_dir"
    dir_path.mkdir()

    with pytest.raises(AssessmentStorageError, match="not a file"):
        AssessmentStore(dir_path)


def test_database_rejects_symbolic_link_paths(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("Creating symlinks may require elevated Windows permissions.")
    target = tmp_path / "target.db"
    target.touch()
    link = tmp_path / "linked.db"
    link.symlink_to(target)

    with pytest.raises(AssessmentStorageError, match="symbolic link"):
        AssessmentStore(link)
