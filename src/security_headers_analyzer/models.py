"""Stable data models shared by collectors, analyzers, the engine and reporters."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from security_headers_analyzer import __version__


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self.value)


_SEVERITY_ORDER = [s.value for s in Severity]


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Status(StrEnum):
    """Outcome of one rule. Distinguishes 'fine' from 'does not apply' from 'could not tell'."""

    PASS = "pass"  # noqa: S105  (a status name, not a password)
    FAIL = "fail"
    NOT_APPLICABLE = "not_applicable"
    NOT_ASSESSED = "not_assessed"


class ResponseSnapshot(BaseModel):
    """Normalized HTTP response metadata. Analyzers only ever see this, never the network."""

    url: str
    status_code: int
    headers: list[tuple[str, str]] = Field(default_factory=list)
    redirect_chain: list[str] = Field(default_factory=list)

    def get_all(self, name: str) -> list[str]:
        lowered = name.lower()
        return [v for k, v in self.headers if k.lower() == lowered]

    def get(self, name: str) -> str | None:
        values = self.get_all(name)
        return values[0] if values else None

    @property
    def is_https(self) -> bool:
        return self.url.lower().startswith("https://")

    @property
    def content_type(self) -> str:
        return (self.get("content-type") or "").split(";")[0].strip().lower()

    @property
    def is_document(self) -> bool:
        """True when the response is an HTML document, where CSP/framing controls matter."""
        return self.content_type in {"text/html", "application/xhtml+xml"}


class CheckResult(BaseModel):
    """Raw output of an analyzer for one rule, before the engine enriches it."""

    rule_id: str
    status: Status
    evidence: dict[str, Any] = Field(default_factory=dict)
    severity: Severity | None = None  # override of the rule default
    confidence: Confidence | None = None  # override of the rule default
    note: str | None = None


class Finding(BaseModel):
    rule_id: str
    title: str
    category: str
    status: Status
    severity: Severity
    confidence: Confidence
    priority: str
    asset: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    note: str | None = None
    rationale: str = ""
    impact: str = ""
    recommendation: str = ""
    fixes: dict[str, str] = Field(default_factory=dict)
    references: list[str] = Field(default_factory=list)


class RouteInfo(BaseModel):
    """One route that was fetched during a scan (for the report)."""

    route: str
    url: str
    status_code: int | None = None
    content_type: str = ""
    error: str | None = None


class ScanResult(BaseModel):
    schema_version: str = "1"
    tool: str = "security-headers-analyzer"
    tool_version: str = __version__
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    target: str
    final_url: str
    status_code: int
    profile: str
    redirect_chain: list[str] = Field(default_factory=list)
    content_type: str = ""
    summary: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    requests_made: int = 0
    routes: list[RouteInfo] = Field(default_factory=list)
    scope_entry: dict[str, str] | None = None
    profile_source: str = "builtin"
    registry: dict[str, str] | None = None

    def failures(self) -> list[Finding]:
        return [f for f in self.findings if f.status is Status.FAIL]
