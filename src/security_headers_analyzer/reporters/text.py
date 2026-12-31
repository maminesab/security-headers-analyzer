from __future__ import annotations

from security_headers_analyzer.models import ScanResult, Status


def render_text(result: ScanResult) -> str:
    s = result.summary
    lines = [
        f"Security Headers Analyzer {result.tool_version}",
        *(
            [f"Report:  {result.registry['report_id']}"]
            if result.registry and result.registry.get("report_id")
            else []
        ),
        f"Target:  {result.target}",
        f"Final:   {result.final_url}  (HTTP {result.status_code}, {result.content_type or 'n/a'})",
        f"Profile: {result.profile}" + (" (from file)" if result.profile_source == "file" else ""),
        f"Requests: {result.requests_made}",
        "",
        f"Failed: {s.get('fail', 0)}  (critical {s.get('fail_critical', 0)}, high "
        f"{s.get('fail_high', 0)}, medium {s.get('fail_medium', 0)}, low {s.get('fail_low', 0)}, "
        f"info {s.get('fail_info', 0)})   Passed: {s.get('pass', 0)}   "
        f"Not applicable: {s.get('not_applicable', 0)}   Not assessed: {s.get('not_assessed', 0)}",
        "",
    ]
    if len(result.routes) > 1:
        lines.append("Routes:")
        for route in result.routes:
            detail = route.error or f"HTTP {route.status_code}, {route.content_type or 'n/a'}"
            lines.append(f"  {route.route}  ({detail})")
        lines.append("")
    failures = [f for f in result.findings if f.status is Status.FAIL]
    if not failures:
        lines.append("No failed checks.")
    for f in failures:
        lines.append(
            f"[{f.severity.value.upper():8}] {f.rule_id}  ({f.priority}, "
            f"confidence {f.confidence.value})"
        )
        lines.append(f"           {f.title}")
        if f.evidence:
            lines.append(f"           evidence: {f.evidence}")
        lines.append(f"           fix: {f.recommendation}")
    return "\n".join(lines) + "\n"
