"""Data models for security drift and assessment comparisons."""

from dataclasses import dataclass
from typing import Literal

from domasentrix.scoring.models import RiskLevel, Severity, SourceCategory

ComparisonStatus = Literal["new", "persistent", "resolved"]
RiskChange = Literal["improved", "deteriorated", "unchanged", "inconclusive"]
ScoreChange = Literal["improved", "regressed", "unchanged", "inconclusive"]


@dataclass(frozen=True)
class FindingSnapshot:
    """A finding as captured in one saved assessment."""

    source: SourceCategory
    code: str
    severity: Severity
    message: str
    deduction: int
    evidence: str | None = None
    remediation: str | None = None


@dataclass(frozen=True)
class FindingChange:
    """A finding change, retaining both sides when it persists."""

    status: ComparisonStatus
    baseline: FindingSnapshot | None = None
    comparison: FindingSnapshot | None = None


@dataclass(frozen=True)
class SourceComparison:
    """Finding changes for one source, or observations when inconclusive."""

    source: SourceCategory
    comparable: bool
    changes: tuple[FindingChange, ...]
    baseline_observations: tuple[FindingSnapshot, ...]
    comparison_observations: tuple[FindingSnapshot, ...]


@dataclass(frozen=True)
class AssessmentComparison:
    """Comprehensive comparison summary for two saved reports."""

    baseline_id: int
    comparison_id: int
    domain: str
    baseline_created_at: str
    comparison_created_at: str
    baseline_score: int | None
    comparison_score: int | None
    score_delta: int | None
    score_change: ScoreChange
    baseline_risk: RiskLevel | None
    comparison_risk: RiskLevel | None
    risk_change: RiskChange
    is_complete: bool
    sources: tuple[SourceComparison, ...]
    new_findings: tuple[FindingSnapshot, ...]
    persistent_findings: tuple[FindingSnapshot, ...]
    resolved_findings: tuple[FindingSnapshot, ...]
    limitations: tuple[str, ...]
