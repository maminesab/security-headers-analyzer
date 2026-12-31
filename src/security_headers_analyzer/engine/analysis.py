"""Orchestrates analyzers over a ResponseSnapshot. Pure: no network access happens here."""

from __future__ import annotations

from security_headers_analyzer.analyzers.common import Profile, na
from security_headers_analyzer.analyzers.consistency import analyze_route_consistency
from security_headers_analyzer.analyzers.cookies import COOKIE_RULES, analyze_cookies
from security_headers_analyzer.analyzers.csp import analyze_csp, analyze_nonce_reuse
from security_headers_analyzer.analyzers.headers import analyze_headers
from security_headers_analyzer.analyzers.redirects import analyze_http_redirect
from security_headers_analyzer.engine.findings import build_finding
from security_headers_analyzer.engine.profiles import get_profile
from security_headers_analyzer.engine.rules import get_rule
from security_headers_analyzer.engine.scoring import summarise
from security_headers_analyzer.models import CheckResult, ResponseSnapshot, ScanResult, Status


def run_analysis(
    snapshot: ResponseSnapshot,
    *,
    target: str | None = None,
    profile: Profile | str = "web",
    second_snapshot: ResponseSnapshot | None = None,
    ignore: frozenset[str] = frozenset(),
    http_snapshot: ResponseSnapshot | None = None,
    http_error: str | None = None,
    routes: list[tuple[str, ResponseSnapshot]] | None = None,
) -> ScanResult:
    prof = get_profile(profile) if isinstance(profile, str) else profile

    results: list[CheckResult] = []
    results += analyze_headers(snapshot, prof)
    results += analyze_csp(snapshot)
    results.append(analyze_nonce_reuse(snapshot, second_snapshot))
    results += analyze_http_redirect(http_snapshot, http_error)
    results += analyze_route_consistency(routes or [])
    if prof.cookie_checks:
        results += analyze_cookies(snapshot)
    else:
        results += [na(r, f"profile '{prof.name}' does not assess cookies") for r in COOKIE_RULES]

    findings = []
    for result in results:
        if result.rule_id in ignore:
            continue
        if result.rule_id in prof.not_applicable:
            result = na(result.rule_id, f"not applicable for profile '{prof.name}'")
        override = prof.severity_overrides.get(result.rule_id)
        if override is not None and result.status is Status.FAIL:
            original = result.severity or get_rule(result.rule_id).severity
            note = (
                f"severity overridden by profile '{prof.name}': "
                f"{original.value} -> {override.value}"
            )
            result = result.model_copy(
                update={
                    "severity": override,
                    "note": f"{result.note}; {note}" if result.note else note,
                }
            )
        findings.append(build_finding(result, asset=snapshot.url))

    order = {Status.FAIL: 0, Status.NOT_ASSESSED: 1, Status.PASS: 2, Status.NOT_APPLICABLE: 3}
    findings.sort(key=lambda f: (order[f.status], -f.severity.rank, f.rule_id))
    return ScanResult(
        target=target or snapshot.url,
        final_url=snapshot.url,
        status_code=snapshot.status_code,
        profile=prof.name,
        redirect_chain=snapshot.redirect_chain,
        content_type=snapshot.content_type,
        summary=summarise(findings),
        findings=findings,
    )
