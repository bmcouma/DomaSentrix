"""SQLite persistence for versioned assessment reports."""

import os
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from domasentrix.core.target import normalize_domain
from domasentrix.reporting.json import SCHEMA_VERSION, parse_assessment_report
from domasentrix.scoring.models import RiskLevel
from domasentrix.storage.models import (
    DATABASE_SCHEMA_VERSION,
    MAX_HISTORY_LIMIT,
    RISK_LEVELS,
    AssessmentRecord,
    AssessmentSummary,
)


class AssessmentStorageError(RuntimeError):
    """Raised when an assessment history operation cannot be completed."""


def _default_database_path(
    environment: dict[str, str],
    operating_system: str,
    platform: str,
) -> Path:
    if operating_system == "nt":
        local_app_data = environment.get("LOCALAPPDATA")
        base = (
            Path(local_app_data)
            if local_app_data
            else Path.home() / "AppData" / "Local"
        )
        return base / "DomaSentrix" / "domasentrix.db"

    if platform == "darwin":
        return (
            Path.home()
            / "Library"
            / "Application Support"
            / "DomaSentrix"
            / "domasentrix.db"
        )

    xdg_data_home = environment.get("XDG_DATA_HOME")
    base = Path(xdg_data_home) if xdg_data_home else Path.home() / ".local" / "share"
    return base / "domasentrix" / "domasentrix.db"


def default_database_path() -> Path:
    """Return the platform application-data location for assessment history."""
    return _default_database_path(dict(os.environ), os.name, sys.platform)


def _report_mapping(value: object, field: str) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise AssessmentStorageError(f"Saved report field {field!r} must be an object.")
    return {key: item for key, item in value.items()}


def _report_text(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise AssessmentStorageError(f"Saved report field {field!r} must be text.")
    return value


def _report_score(value: object) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 100:
        raise AssessmentStorageError(
            "Saved report assessment.score must be an integer from 0 to 100 or null."
        )
    return value


def _metadata_from_report(
    report_json: str,
) -> tuple[str, str, bool, int | None, RiskLevel | None]:
    report = parse_assessment_report(report_json)
    target = _report_mapping(report.get("target"), "target")
    assessment = _report_mapping(report.get("assessment"), "assessment")

    domain = normalize_domain(_report_text(target.get("domain"), "target.domain"))
    if target.get("domain") != domain:
        raise AssessmentStorageError("Saved report target domain is not normalized.")

    completeness = _report_text(
        assessment.get("completeness"),
        "assessment.completeness",
    )
    if completeness not in {"complete", "partial"}:
        raise AssessmentStorageError(
            "Saved report assessment.completeness is unsupported."
        )

    score = _report_score(assessment.get("score"))
    risk_value = assessment.get("risk")
    if risk_value is None:
        risk = None
    elif isinstance(risk_value, str) and risk_value in RISK_LEVELS:
        risk = RISK_LEVELS[risk_value]
    else:
        raise AssessmentStorageError("Saved report assessment.risk is unsupported.")

    is_complete = completeness == "complete"
    if is_complete != (score is not None and risk is not None):
        raise AssessmentStorageError(
            "Saved report score and risk must be available exactly when complete."
        )
    return domain, SCHEMA_VERSION, is_complete, score, risk


class AssessmentStore:
    """Store versioned assessment reports in a local SQLite database."""

    def __init__(self, database_path: Path | None = None) -> None:
        self.path = (database_path or default_database_path()).expanduser()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self._prepare_database_file()
            self._initialize()
        except AssessmentStorageError:
            raise
        except (OSError, sqlite3.Error) as exc:
            raise AssessmentStorageError(
                f"Could not initialize assessment database {self.path}: {exc}"
            ) from exc

    def _prepare_database_file(self) -> None:
        if self.path.is_symlink():
            raise AssessmentStorageError(
                f"Assessment database must not be a symbolic link: {self.path}"
            )
        if self.path.exists():
            if not self.path.is_file():
                raise AssessmentStorageError(
                    f"Assessment database path is not a file: {self.path}"
                )
            if os.name != "nt":
                self.path.chmod(0o600)
            return

        if os.name != "nt":
            descriptor = os.open(
                self.path,
                os.O_CREAT | os.O_EXCL | os.O_RDWR,
                0o600,
            )
            os.close(descriptor)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = NORMAL")
        except sqlite3.Error:
            pass
        return connection

    @contextmanager
    def _connection(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            if write:
                connection.execute("BEGIN IMMEDIATE")
            yield connection
            if write:
                connection.commit()
        except sqlite3.Error as exc:
            if write:
                connection.rollback()
            raise AssessmentStorageError(
                f"Assessment database operation failed: {exc}"
            ) from exc
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connection(write=True) as connection:
            version_row = connection.execute("PRAGMA user_version").fetchone()
            version = int(version_row[0]) if version_row is not None else 0
            if version > DATABASE_SCHEMA_VERSION:
                raise AssessmentStorageError(
                    "Assessment database schema version "
                    f"{version} is newer than supported version "
                    f"{DATABASE_SCHEMA_VERSION}."
                )
            if version == 0:
                connection.execute(
                    """
                    CREATE TABLE assessments (
                        assessment_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        domain TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        report_schema_version TEXT NOT NULL,
                        is_complete INTEGER NOT NULL CHECK (is_complete IN (0, 1)),
                        overall_score INTEGER,
                        risk_level TEXT,
                        report_json TEXT NOT NULL,
                        CHECK (
                            (is_complete = 1
                                AND overall_score BETWEEN 0 AND 100
                                AND risk_level IN (
                                    'low', 'moderate', 'high', 'critical'
                                ))
                            OR
                            (is_complete = 0
                                AND overall_score IS NULL
                                AND risk_level IS NULL)
                        )
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE INDEX assessments_domain_created
                    ON assessments(domain, created_at DESC, assessment_id DESC)
                    """
                )
                connection.execute(f"PRAGMA user_version = {DATABASE_SCHEMA_VERSION}")
            elif version != DATABASE_SCHEMA_VERSION:
                raise AssessmentStorageError(
                    f"Unsupported assessment database schema version: {version}."
                )

    def save_report(self, report_json: str) -> AssessmentRecord:
        """Validate and save one serialized report, returning its new record."""
        try:
            domain, report_version, is_complete, score, risk = _metadata_from_report(
                report_json
            )
        except ValueError as exc:
            raise AssessmentStorageError(
                f"Could not validate assessment report: {exc}"
            ) from exc
        created_at = (
            datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
        )
        with self._connection(write=True) as connection:
            cursor = connection.execute(
                """
                INSERT INTO assessments (
                    domain, created_at, report_schema_version, is_complete,
                    overall_score, risk_level, report_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    domain,
                    created_at,
                    report_version,
                    int(is_complete),
                    score,
                    risk,
                    report_json,
                ),
            )
            assessment_id = cursor.lastrowid
            if assessment_id is None:
                raise AssessmentStorageError(
                    "Assessment database did not return a record identifier."
                )

        return AssessmentRecord(
            assessment_id=assessment_id,
            domain=domain,
            created_at=created_at,
            is_complete=is_complete,
            overall_score=score,
            risk_level=risk,
            report_schema_version=report_version,
            report_json=report_json,
        )

    def list_assessments(
        self,
        *,
        domain: str | None = None,
        limit: int = 100,
    ) -> list[AssessmentSummary]:
        """List saved assessment metadata in newest-first order."""
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= MAX_HISTORY_LIMIT
        ):
            raise ValueError(
                f"History limit must be between 1 and {MAX_HISTORY_LIMIT}."
            )
        if domain is not None:
            domain = normalize_domain(domain)

        columns = (
            "assessment_id, domain, created_at, report_schema_version, "
            "is_complete, overall_score, risk_level"
        )
        with self._connection() as connection:
            if domain is None:
                rows = connection.execute(
                    f"SELECT {columns} FROM assessments "
                    "ORDER BY created_at DESC, assessment_id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    f"SELECT {columns} FROM assessments WHERE domain = ? "
                    "ORDER BY created_at DESC, assessment_id DESC LIMIT ?",
                    (domain, limit),
                ).fetchall()
        return [self._summary_from_row(row) for row in rows]

    def get_assessment(self, assessment_id: int) -> AssessmentRecord:
        """Retrieve one saved report by its identifier."""
        self._validate_id(assessment_id)
        columns = (
            "assessment_id, domain, created_at, report_schema_version, "
            "is_complete, overall_score, risk_level, report_json"
        )
        with self._connection() as connection:
            row = connection.execute(
                f"SELECT {columns} FROM assessments WHERE assessment_id = ?",
                (assessment_id,),
            ).fetchone()
        if row is None:
            raise AssessmentStorageError(
                f"No saved assessment with ID {assessment_id}."
            )
        summary = self._summary_from_row(row)
        report_json = row["report_json"]
        if not isinstance(report_json, str):
            raise AssessmentStorageError(
                f"Saved assessment {assessment_id} has invalid report data."
            )
        return AssessmentRecord(
            assessment_id=summary.assessment_id,
            domain=summary.domain,
            created_at=summary.created_at,
            is_complete=summary.is_complete,
            overall_score=summary.overall_score,
            risk_level=summary.risk_level,
            report_schema_version=summary.report_schema_version,
            report_json=report_json,
        )

    def get_latest_assessment(self, domain: str) -> AssessmentRecord | None:
        """Retrieve the newest saved assessment for a domain, or None."""
        normalized = normalize_domain(domain)
        columns = (
            "assessment_id, domain, created_at, report_schema_version, "
            "is_complete, overall_score, risk_level, report_json"
        )
        with self._connection() as connection:
            row = connection.execute(
                f"SELECT {columns} FROM assessments WHERE domain = ? "
                "ORDER BY created_at DESC, assessment_id DESC LIMIT 1",
                (normalized,),
            ).fetchone()
        if row is None:
            return None
        summary = self._summary_from_row(row)
        report_json = row["report_json"]
        if not isinstance(report_json, str):
            raise AssessmentStorageError(
                f"Saved assessment {summary.assessment_id} has invalid report data."
            )
        return AssessmentRecord(
            assessment_id=summary.assessment_id,
            domain=summary.domain,
            created_at=summary.created_at,
            is_complete=summary.is_complete,
            overall_score=summary.overall_score,
            risk_level=summary.risk_level,
            report_schema_version=summary.report_schema_version,
            report_json=report_json,
        )

    def assessment_exists(self, assessment_id: int) -> bool:
        """Return whether a saved assessment exists with this identifier."""
        self._validate_id(assessment_id)
        with self._connection() as connection:
            row = connection.execute(
                "SELECT 1 FROM assessments WHERE assessment_id = ?",
                (assessment_id,),
            ).fetchone()
        return row is not None

    def delete_assessment(self, assessment_id: int) -> None:
        """Delete exactly one saved assessment."""
        self._validate_id(assessment_id)
        with self._connection(write=True) as connection:
            cursor = connection.execute(
                "DELETE FROM assessments WHERE assessment_id = ?",
                (assessment_id,),
            )
            if cursor.rowcount == 0:
                raise AssessmentStorageError(
                    f"No saved assessment with ID {assessment_id}."
                )

    def clear_history(self) -> int:
        """Delete every saved assessment and return the number removed."""
        with self._connection(write=True) as connection:
            cursor = connection.execute("DELETE FROM assessments")
            return cursor.rowcount

    @staticmethod
    def _validate_id(assessment_id: int) -> None:
        if isinstance(assessment_id, bool) or assessment_id < 1:
            raise ValueError("Assessment ID must be a positive integer.")

    @staticmethod
    def _summary_from_row(row: sqlite3.Row) -> AssessmentSummary:
        assessment_id = row["assessment_id"]
        domain = row["domain"]
        created_at = row["created_at"]
        schema_version = row["report_schema_version"]
        is_complete = row["is_complete"]
        score = row["overall_score"]
        risk = row["risk_level"]
        if (
            not isinstance(assessment_id, int)
            or not isinstance(domain, str)
            or not isinstance(created_at, str)
            or not isinstance(schema_version, str)
            or is_complete not in {0, 1}
            or (score is not None and not isinstance(score, int))
            or (
                risk is not None
                and (not isinstance(risk, str) or risk not in RISK_LEVELS)
            )
        ):
            raise AssessmentStorageError(
                "Assessment database contains invalid metadata."
            )
        return AssessmentSummary(
            assessment_id=assessment_id,
            domain=domain,
            created_at=created_at,
            is_complete=bool(is_complete),
            overall_score=score,
            risk_level=(
                RISK_LEVELS[risk] if isinstance(risk, str) else None
            ),
            report_schema_version=schema_version,
        )
