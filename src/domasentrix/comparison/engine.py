"""Deterministic comparison engine for saved assessments."""

from collections.abc import Mapping
from typing import cast

from domasentrix.comparison.models import (
    AssessmentComparison,
    FindingChange,
    FindingSnapshot,
    RiskChange,
    ScoreChange,
    SourceComparison,
)
from domasentrix.reporting.json import parse_assessment_report
from domasentrix.scoring.engine import SOURCE_ORDER
from domasentrix.scoring.models import RiskLevel, Severity, SourceCategory
from domasentrix.storage.models import AssessmentRecord

type FindingKey = tuple[SourceCategory, str]

_RISK_RANK: dict[RiskLevel, int] = {
    "low": 1,
    "moderate": 2,
    "high": 3,
    "critical": 4,
}


def _mapping(value: object, field: str) -> Mapping[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"Saved report field {field!r} must be an object.")
    return {key: item for key, item in value.items()}


def _text(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Saved report field {field!r} must be text.")
    return value


def _optional_text(value: object, field: str) -> str | None:
    if value is None:
        return None
    return _text(value, field)


def _finding(value: object) -> FindingSnapshot:
    finding = _mapping(value, "finding")
    source_value = _text(finding.get("source"), "finding.source")
    if source_value not in SOURCE_ORDER:
        raise ValueError(f"Unsupported saved finding source: {source_value}.")
    severity_value = _text(finding.get("severity"), "finding.severity")
    if severity_value not in {"critical", "high", "medium", "low", "info"}:
        raise ValueError(f"Unsupported saved finding severity: {severity_value}.")
    deduction = finding.get("deduction")
    if not isinstance(deduction, int) or isinstance(deduction, bool):
        raise ValueError("Saved finding deduction must be an integer.")
    return FindingSnapshot(
        source=source_value,
        code=_text(finding.get("code"), "finding.code"),
        severity=cast(Severity, severity_value),
        message=_text(finding.get("message"), "finding.message"),
        deduction=deduction,
        evidence=_optional_text(finding.get("evidence"), "finding.evidence"),
        remediation=_optional_text(finding.get("remediation"), "finding.remediation"),
    )


def _report_details(
    record: AssessmentRecord,
) -> tuple[dict[FindingKey, FindingSnapshot], set[SourceCategory]]:
    report = parse_assessment_report(record.report_json)
    target = _mapping(report.get("target"), "target")
    if _text(target.get("domain"), "target.domain") != record.domain:
        raise ValueError(
            f"Saved assessment {record.assessment_id} has a mismatched report domain."
        )
    assessment = _mapping(report.get("assessment"), "assessment")
    if report.get("schema_version") != record.report_schema_version:
        raise ValueError(
            f"Saved assessment {record.assessment_id} has a mismatched schema version."
        )
    expected_completeness = "complete" if record.is_complete else "partial"
    if (
        assessment.get("completeness") != expected_completeness
        or assessment.get("score") != record.overall_score
        or assessment.get("risk") != record.risk_level
    ):
        raise ValueError(
            f"Saved assessment {record.assessment_id} has inconsistent metadata."
        )
    available_value = assessment.get("available_sources")
    if not isinstance(available_value, list) or any(
        not isinstance(source, str) or source not in SOURCE_ORDER
        for source in available_value
    ):
        raise ValueError("Saved report available_sources is invalid.")

    operational_errors = report.get("operational_errors")
    if not isinstance(operational_errors, list):
        raise ValueError("Saved report operational_errors is invalid.")
    error_sources: set[SourceCategory] = set()
    for error_value in operational_errors:
        error = _mapping(error_value, "operational error")
        source = _text(error.get("source"), "operational error source")
        if source not in SOURCE_ORDER:
            raise ValueError(f"Unsupported operational error source: {source}.")
        error_sources.add(source)

    complete_sources = {
        cast(SourceCategory, source)
        for source in available_value
        if source not in error_sources
    }

    finding_values = report.get("findings")
    if not isinstance(finding_values, list):
        raise ValueError("Saved report findings is invalid.")
    findings: dict[FindingKey, FindingSnapshot] = {}
    for finding_value in finding_values:
        snapshot = _finding(finding_value)
        key: FindingKey = (snapshot.source, snapshot.code)
        if key in findings:
            existing = findings[key]
            combined_messages = f"{existing.message}; {snapshot.message}"
            combined_evidence = "; ".join(
                filter(None, [existing.evidence, snapshot.evidence])
            ) or None
            combined_remediation = "; ".join(
                filter(None, [existing.remediation, snapshot.remediation])
            ) or None
            snapshot = FindingSnapshot(
                source=snapshot.source,
                code=snapshot.code,
                severity=snapshot.severity,
                message=combined_messages,
                deduction=max(existing.deduction, snapshot.deduction),
                evidence=combined_evidence,
                remediation=combined_remediation,
            )
        findings[key] = snapshot
    return findings, complete_sources


def compare_assessments(
    baseline: AssessmentRecord,
    comparison: AssessmentRecord,
) -> AssessmentComparison:
    """Compare two saved records without calling any assessment modules."""
    if baseline.domain != comparison.domain:
        raise ValueError(
            "Assessments must target the same normalized domain: "
            f"{baseline.domain} != {comparison.domain}."
        )

    limitations: list[str] = []
    baseline_findings, baseline_complete_sources = _report_details(baseline)
    comparison_findings, comparison_complete_sources = _report_details(comparison)

    is_complete = baseline.is_complete and comparison.is_complete
    if not baseline.is_complete:
        limitations.append(
            f"Baseline assessment #{baseline.assessment_id} is incomplete "
            "or reported operational errors."
        )
    if not comparison.is_complete:
        limitations.append(
            f"Comparison assessment #{comparison.assessment_id} is incomplete "
            "or reported operational errors."
        )

    score_delta: int | None = None
    score_change: ScoreChange = "inconclusive"
    if (
        is_complete
        and baseline.overall_score is not None
        and comparison.overall_score is not None
    ):
        score_delta = comparison.overall_score - baseline.overall_score
        if score_delta > 0:
            score_change = "improved"
        elif score_delta < 0:
            score_change = "regressed"
        else:
            score_change = "unchanged"
    else:
        limitations.append(
            "Score difference is inconclusive because one or both assessments "
            "are partial or have errors."
        )

    risk_change: RiskChange = "inconclusive"
    if baseline.risk_level is not None and comparison.risk_level is not None:
        baseline_rank = _RISK_RANK[baseline.risk_level]
        comparison_rank = _RISK_RANK[comparison.risk_level]
        if comparison_rank < baseline_rank:
            risk_change = "improved"
        elif comparison_rank > baseline_rank:
            risk_change = "deteriorated"
        else:
            risk_change = "unchanged"

    source_comparisons: list[SourceComparison] = []
    all_new: list[FindingSnapshot] = []
    all_persistent: list[FindingSnapshot] = []
    all_resolved: list[FindingSnapshot] = []

    for source in SOURCE_ORDER:
        baseline_observations = tuple(
            finding
            for finding in baseline_findings.values()
            if finding.source == source
        )
        comparison_observations = tuple(
            finding
            for finding in comparison_findings.values()
            if finding.source == source
        )
        is_comparable = (
            source in baseline_complete_sources
            and source in comparison_complete_sources
        )
        changes: list[FindingChange] = []
        if is_comparable:
            baseline_for_source = {
                key: value
                for key, value in baseline_findings.items()
                if value.source == source
            }
            comparison_for_source = {
                key: value
                for key, value in comparison_findings.items()
                if value.source == source
            }
            keys = sorted(baseline_for_source.keys() | comparison_for_source.keys())
            for key in keys:
                in_base = key in baseline_for_source
                in_comp = key in comparison_for_source
                if in_base and in_comp:
                    change = FindingChange(
                        status="persistent",
                        baseline=baseline_for_source[key],
                        comparison=comparison_for_source[key],
                    )
                    all_persistent.append(comparison_for_source[key])
                elif in_comp:
                    change = FindingChange(
                        status="new",
                        baseline=None,
                        comparison=comparison_for_source[key],
                    )
                    all_new.append(comparison_for_source[key])
                else:
                    change = FindingChange(
                        status="resolved",
                        baseline=baseline_for_source[key],
                        comparison=None,
                    )
                    all_resolved.append(baseline_for_source[key])
                changes.append(change)
        else:
            limitations.append(
                f"Module '{source}' was incomplete or had errors in one or both "
                "assessments; finding resolution cannot be determined for this module."
            )

        source_comparisons.append(
            SourceComparison(
                source=source,
                comparable=is_comparable,
                changes=tuple(changes),
                baseline_observations=baseline_observations,
                comparison_observations=comparison_observations,
            )
        )

    return AssessmentComparison(
        baseline_id=baseline.assessment_id,
        comparison_id=comparison.assessment_id,
        domain=baseline.domain,
        baseline_created_at=baseline.created_at,
        comparison_created_at=comparison.created_at,
        baseline_score=baseline.overall_score,
        comparison_score=comparison.overall_score,
        score_delta=score_delta,
        score_change=score_change,
        baseline_risk=baseline.risk_level,
        comparison_risk=comparison.risk_level,
        risk_change=risk_change,
        is_complete=is_complete,
        sources=tuple(source_comparisons),
        new_findings=tuple(all_new),
        persistent_findings=tuple(all_persistent),
        resolved_findings=tuple(all_resolved),
        limitations=tuple(limitations),
    )
