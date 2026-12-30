"""Structured assessment report generation."""

from domasentrix.reporting.html import (
    render_comparison_html_report,
    render_html_report,
)
from domasentrix.reporting.json import (
    build_assessment_report,
    build_comparison_report,
    parse_assessment_report,
    serialize_assessment_report,
    serialize_comparison_report,
    serialize_report_data,
)

__all__ = [
    "build_assessment_report",
    "build_comparison_report",
    "parse_assessment_report",
    "render_comparison_html_report",
    "render_html_report",
    "serialize_assessment_report",
    "serialize_comparison_report",
    "serialize_report_data",
]
