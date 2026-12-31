"""Cross-route consistency: a control present on some routes but missing on others."""

from __future__ import annotations

from security_headers_analyzer.analyzers.common import fail, not_assessed, ok
from security_headers_analyzer.analyzers.csp import csp_policies
from security_headers_analyzer.models import (
    CheckResult,
    Confidence,
    ResponseSnapshot,
    Severity,
)

RULE = "ROUTE_HEADER_INCONSISTENT"

# control name -> (severity when inconsistent, applies to HTML documents only)
CONTROLS: dict[str, tuple[Severity, bool]] = {
    "Strict-Transport-Security": (Severity.MEDIUM, False),
    "X-Content-Type-Options": (Severity.MEDIUM, False),
    "Content-Security-Policy": (Severity.MEDIUM, True),
    "Framing protection": (Severity.LOW, True),
    "Referrer-Policy": (Severity.LOW, True),
}


def _has_control(name: str, snap: ResponseSnapshot) -> bool | None:
    """True/False, or None when the control cannot apply to this response."""
    if name == "Strict-Transport-Security":
        return bool(snap.get("strict-transport-security")) if snap.is_https else None
    if name == "X-Content-Type-Options":
        value = snap.get("x-content-type-options") or ""
        return value.split(",")[0].strip().lower() == "nosniff"
    if name == "Content-Security-Policy":
        return bool(csp_policies(snap))
    if name == "Framing protection":
        policies = csp_policies(snap)
        xfo = (snap.get("x-frame-options") or "").strip().upper()
        return (bool(policies) and all("frame-ancestors" in p.directives for p in policies)) or (
            xfo in {"DENY", "SAMEORIGIN"}
        )
    if name == "Referrer-Policy":
        return bool(snap.get("referrer-policy"))
    raise KeyError(name)


def analyze_route_consistency(samples: list[tuple[str, ResponseSnapshot]]) -> list[CheckResult]:
    """Compare routes of the same content-type class (HTML documents vs everything else)."""
    if len(samples) < 2:
        return [not_assessed(RULE, "fewer than two routes were collected")]

    classes: dict[str, list[tuple[str, ResponseSnapshot]]] = {"html": [], "other": []}
    for route, snap in samples:
        classes["html" if snap.is_document else "other"].append((route, snap))

    results: list[CheckResult] = []
    compared = False
    for klass, members in classes.items():
        if len(members) < 2:
            continue
        for control, (severity, document_only) in CONTROLS.items():
            if document_only and klass != "html":
                continue
            states = {route: _has_control(control, snap) for route, snap in members}
            applicable = {r: v for r, v in states.items() if v is not None}
            if len(applicable) < 2:
                continue
            compared = True
            present = sorted(r for r, v in applicable.items() if v)
            missing = sorted(r for r, v in applicable.items() if not v)
            if present and missing:
                results.append(
                    fail(
                        RULE,
                        severity=severity,
                        confidence=Confidence.MEDIUM,
                        control=control,
                        content_class=klass,
                        present_on=present,
                        missing_on=missing,
                    )
                )
    if results:
        return results
    if compared:
        return [ok(RULE, routes_compared=len(samples))]
    return [not_assessed(RULE, "collected routes have different content types; nothing comparable")]
