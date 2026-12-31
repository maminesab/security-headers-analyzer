"""Summaries. Deliberately no 'probability of compromise': counts and worst severity only."""

from __future__ import annotations

from security_headers_analyzer.models import Finding, Severity, Status


def summarise(findings: list[Finding]) -> dict[str, int]:
    summary: dict[str, int] = {s.value: 0 for s in Status}
    for sev in Severity:
        summary[f"fail_{sev.value}"] = 0
    for f in findings:
        summary[f.status.value] += 1
        if f.status is Status.FAIL:
            summary[f"fail_{f.severity.value}"] += 1
    return summary


def worst_severity(findings: list[Finding]) -> Severity | None:
    failing = [f.severity for f in findings if f.status is Status.FAIL]
    return max(failing, key=lambda s: s.rank) if failing else None


def exceeds_threshold(findings: list[Finding], threshold: Severity) -> bool:
    return any(f.status is Status.FAIL and f.severity.rank >= threshold.rank for f in findings)
