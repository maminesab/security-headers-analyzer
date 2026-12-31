"""Shared helpers for analyzers."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from security_headers_analyzer.models import (
    CheckResult,
    Confidence,
    ResponseSnapshot,
    Severity,
    Status,
)


@dataclass(frozen=True)
class Profile:
    """Context-aware expectations. Not every header is mandatory for every application."""

    name: str
    description: str
    hsts_min_max_age: int = 15_552_000  # 180 days
    not_applicable: frozenset[str] = field(default_factory=frozenset)
    cookie_checks: bool = True
    severity_overrides: Mapping[str, Severity] = field(default_factory=dict)


def ok(rule_id: str, **evidence: object) -> CheckResult:
    return CheckResult(rule_id=rule_id, status=Status.PASS, evidence=dict(evidence))


def fail(
    rule_id: str,
    *,
    severity: Severity | None = None,
    confidence: Confidence | None = None,
    note: str | None = None,
    **evidence: object,
) -> CheckResult:
    return CheckResult(
        rule_id=rule_id,
        status=Status.FAIL,
        evidence=dict(evidence),
        severity=severity,
        confidence=confidence,
        note=note,
    )


def na(rule_id: str, reason: str) -> CheckResult:
    return CheckResult(rule_id=rule_id, status=Status.NOT_APPLICABLE, note=reason)


def not_assessed(rule_id: str, reason: str) -> CheckResult:
    return CheckResult(rule_id=rule_id, status=Status.NOT_ASSESSED, note=reason)


def split_tokens(value: str) -> list[str]:
    return [t.strip() for t in value.split(",") if t.strip()]


__all__ = [
    "Profile",
    "ResponseSnapshot",
    "fail",
    "na",
    "not_assessed",
    "ok",
    "split_tokens",
]
