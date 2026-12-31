from __future__ import annotations

from security_headers_analyzer.models import ScanResult, Status


def _cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_markdown(result: ScanResult) -> str:
    s = result.summary
    out = [
        "# Security Headers Report",
        "",
        *(
            [f"- **Report ID:** `{result.registry['report_id']}`"]
            if result.registry and result.registry.get("report_id")
            else []
        ),
        f"- **Target:** `{result.target}`",
        f"- **Final URL:** `{result.final_url}` (HTTP {result.status_code})",
        f"- **Profile:** {result.profile}",
        f"- **Requests made:** {result.requests_made}",
        f"- **Scanned:** {result.scanned_at.isoformat()}",
        "",
        "| Failed | Passed | Not applicable | Not assessed |",
        "|---|---|---|---|",
        f"| {s.get('fail', 0)} | {s.get('pass', 0)} | {s.get('not_applicable', 0)} "
        f"| {s.get('not_assessed', 0)} |",
        "",
    ]
    if len(result.routes) > 1:
        out += ["## Routes", "", "| Route | Result |", "|---|---|"]
        for route in result.routes:
            detail = route.error or f"HTTP {route.status_code} {route.content_type or ''}".strip()
            out.append(f"| `{_cell(route.route)}` | {_cell(detail)} |")
        out.append("")
    failures = [f for f in result.findings if f.status is Status.FAIL]
    out.append("## Findings" if failures else "## Findings\n\nNo failed checks.")
    for f in failures:
        out += [
            "",
            f"### {f.rule_id}: {_cell(f.title)}",
            "",
            f"Severity **{f.severity.value}**, confidence **{f.confidence.value}**, "
            f"priority **{f.priority}**",
            "",
            f"**Why it matters:** {f.rationale}",
            "",
            f"**Impact:** {f.impact}",
            "",
            f"**Fix:** {f.recommendation}",
        ]
        if f.evidence:
            out += ["", "**Evidence:**", ""]
            out += [f"- `{k}`: `{_cell(v)}`" for k, v in f.evidence.items()]
        if f.note:
            out += ["", f"_Note: {f.note}_"]
        for framework, snippet in f.fixes.items():
            out += [
                "",
                f"<details><summary>{framework}</summary>",
                "",
                "```",
                snippet.rstrip(),
                "```",
                "",
                "</details>",
            ]
        if f.references:
            out += ["", "**References:** " + ", ".join(f.references)]
    return "\n".join(out) + "\n"
