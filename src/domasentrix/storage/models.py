"""Data models for assessment storage."""

from dataclasses import dataclass

from domasentrix.scoring.models import RiskLevel

DATABASE_SCHEMA_VERSION = 1
MAX_HISTORY_LIMIT = 1000

RISK_LEVELS: dict[str, RiskLevel] = {
    "low": "low",
    "moderate": "moderate",
    "high": "high",
    "critical": "critical",
}


@dataclass(frozen=True)
class AssessmentSummary:
    """Indexed metadata for a saved assessment."""

    assessment_id: int
    domain: str
    created_at: str
    is_complete: bool
    overall_score: int | None
    risk_level: RiskLevel | None
    report_schema_version: str


@dataclass(frozen=True)
class AssessmentRecord(AssessmentSummary):
    """A saved assessment and its original serialized report."""

    report_json: str
