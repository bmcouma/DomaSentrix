"""Versioned JSON serialization for combined security assessments."""

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from domasentrix.core.target import normalize_domain
from domasentrix.scoring.engine import CATEGORY_CAPS, SEVERITY_ORDER, SOURCE_ORDER
from domasentrix.scoring.models import SecurityAssessment, SourceCategory

if TYPE_CHECKING:
    from domasentrix.comparison.models import AssessmentComparison

SCHEMA_VERSION = "1.0"
REPORT_TYPE = "domain_security_assessment"
COMPARISON_SCHEMA_VERSION = "1.0"
COMPARISON_REPORT_TYPE = "assessment_comparison"


def build_assessment_report(
    domain: str,
    assessment: SecurityAssessment,
    unavailable_errors: Mapping[SourceCategory, str] | None = None,
) -> dict[str, object]:
    """Build a JSON-compatible report without exposing raw check responses."""
    normalized_domain = normalize_domain(domain)
    if assessment.target_domain is not None:
        assessment_domain = normalize_domain(assessment.target_domain)
        if normalized_domain != assessment_domain:
            raise ValueError(
                "Report target domain does not match the assessment target: "
                f"{normalized_domain} != {assessment_domain}."
            )

    operational_errors: list[dict[str, str]] = []
    for source in SOURCE_ORDER:
        for category, message in sorted(assessment.operational_errors[source].items()):
            operational_errors.append(
                {"source": source, "category": category, "message": message}
            )
        if unavailable_errors is not None and source in unavailable_errors:
            operational_errors.append(
                {
                    "source": source,
                    "category": "assessment",
                    "message": unavailable_errors[source],
                }
            )

    return {
        "schema_version": SCHEMA_VERSION,
        "report_type": REPORT_TYPE,
        "generated_at": datetime.now(UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "target": {"domain": normalized_domain},
        "assessment": {
            "completeness": "complete" if assessment.is_complete else "partial",
            "score": assessment.overall_score,
            "risk": assessment.risk_level,
            "available_sources": list(assessment.available_sources),
            "missing_sources": list(assessment.missing_sources),
            "total_deduction": assessment.total_deduction,
            "category_deductions": {
                source: assessment.category_deductions[source]
                for source in SOURCE_ORDER
            },
            "category_caps": {source: CATEGORY_CAPS[source] for source in SOURCE_ORDER},
            "severity_counts": {
                severity: assessment.finding_counts_by_severity[severity]
                for severity in SEVERITY_ORDER
            },
        },
        "findings": [
            {
                "source": finding.source,
                "code": finding.code,
                "severity": finding.severity,
                "message": finding.message,
                "deduction": finding.deduction,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
            }
            for finding in assessment.findings
        ],
        "operational_errors": operational_errors,
    }


def serialize_assessment_report(
    domain: str,
    assessment: SecurityAssessment,
    unavailable_errors: Mapping[SourceCategory, str] | None = None,
) -> str:
    """Serialize an assessment using stable, UTF-8-compatible JSON."""
    return serialize_report_data(
        build_assessment_report(domain, assessment, unavailable_errors)
    )


def serialize_report_data(report: Mapping[str, object]) -> str:
    """Serialize an already-built report without changing its timestamp."""
    return json.dumps(
        report,
        ensure_ascii=True,
        allow_nan=False,
        indent=2,
    )


def parse_assessment_report(serialized_report: str) -> dict[str, object]:
    """Parse and validate the top-level versioned report structure."""
    try:
        value: object = json.loads(serialized_report)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Assessment report is not valid JSON: {exc}") from exc

    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError("Assessment report must be a JSON object with string keys.")

    report = {key: item for key, item in value.items()}
    if report.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Assessment report uses an unsupported schema version.")
    if report.get("report_type") != REPORT_TYPE:
        raise ValueError("Assessment report has an unsupported report type.")
    required_fields = {
        "generated_at",
        "target",
        "assessment",
        "findings",
        "operational_errors",
    }
    if not required_fields <= report.keys():
        raise ValueError("Assessment report is missing required fields.")
    return report


def build_comparison_report(
    comparison: "AssessmentComparison",
) -> dict[str, object]:
    """Build a structured dictionary representation of an assessment comparison."""
    changes_data: list[dict[str, object]] = []
    for source_comp in comparison.sources:
        for change in source_comp.changes:
            finding = change.comparison or change.baseline
            if finding is None:
                continue
            changes_data.append(
                {
                    "source": source_comp.source,
                    "code": finding.code,
                    "status": change.status,
                    "severity": finding.severity,
                    "message": finding.message,
                    "deduction": finding.deduction,
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                    "baseline": (
                        {
                            "code": change.baseline.code,
                            "severity": change.baseline.severity,
                            "message": change.baseline.message,
                            "evidence": change.baseline.evidence,
                            "remediation": change.baseline.remediation,
                        }
                        if change.baseline
                        else None
                    ),
                    "comparison": (
                        {
                            "code": change.comparison.code,
                            "severity": change.comparison.severity,
                            "message": change.comparison.message,
                            "evidence": change.comparison.evidence,
                            "remediation": change.comparison.remediation,
                        }
                        if change.comparison
                        else None
                    ),
                }
            )

    return {
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "report_type": COMPARISON_REPORT_TYPE,
        "generated_at": (
            datetime.now(UTC)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        ),
        "target": {"domain": comparison.domain},
        "baseline": {
            "assessment_id": comparison.baseline_id,
            "created_at": comparison.baseline_created_at,
            "score": comparison.baseline_score,
            "risk": comparison.baseline_risk,
        },
        "comparison": {
            "assessment_id": comparison.comparison_id,
            "created_at": comparison.comparison_created_at,
            "score": comparison.comparison_score,
            "risk": comparison.comparison_risk,
        },
        "summary": {
            "score_delta": comparison.score_delta,
            "score_change": comparison.score_change,
            "risk_change": comparison.risk_change,
            "is_complete": comparison.is_complete,
            "counts": {
                "new": len(comparison.new_findings),
                "persistent": len(comparison.persistent_findings),
                "resolved": len(comparison.resolved_findings),
            },
        },
        "limitations": list(comparison.limitations),
        "changes": changes_data,
    }


def serialize_comparison_report(comparison: "AssessmentComparison") -> str:
    """Serialize an assessment comparison using stable, UTF-8-compatible JSON."""
    return json.dumps(
        build_comparison_report(comparison),
        ensure_ascii=True,
        allow_nan=False,
        indent=2,
    )
