"""Turn raw analyzer results into enriched, stable findings."""

from __future__ import annotations

from security_headers_analyzer.engine.rules import get_rule
from security_headers_analyzer.models import (
    CheckResult,
    Confidence,
    Finding,
    Severity,
    Status,
)


def remediation_priority(severity: Severity, confidence: Confidence) -> str:
    """Priority is separate from severity and confidence: P1 (act now) to P4 (housekeeping)."""
    if severity is Severity.INFO:
        return "P4"
    if severity.rank >= Severity.HIGH.rank:
        return "P1" if confidence is not Confidence.LOW else "P2"
    if severity is Severity.MEDIUM:
        return "P2" if confidence is not Confidence.LOW else "P3"
    return "P3" if confidence is not Confidence.LOW else "P4"


def build_finding(result: CheckResult, asset: str) -> Finding:
    rule = get_rule(result.rule_id)
    severity = result.severity or rule.severity
    confidence = result.confidence or rule.confidence
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        category=rule.category,
        status=result.status,
        severity=severity,
        confidence=confidence,
        priority=remediation_priority(severity, confidence)
        if result.status is Status.FAIL
        else "-",
        asset=asset,
        evidence=result.evidence,
        note=result.note,
        rationale=rule.rationale,
        impact=rule.impact,
        recommendation=rule.recommendation,
        fixes=rule.fixes if result.status is Status.FAIL else {},
        references=rule.references,
    )
