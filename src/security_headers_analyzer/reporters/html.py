from __future__ import annotations

from jinja2 import Environment, select_autoescape

from security_headers_analyzer.models import ScanResult, Status

_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Headers Report</title>
<style>
:root{color-scheme:light dark;--bg:#fff;--fg:#14202e;--card:#f3f6fa;--line:#d5dde7}
@media (prefers-color-scheme:dark){:root{--bg:#10161d;--fg:#e6edf4;--card:#1a232d;--line:#2b3744}}
body{font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:900px;margin:2rem auto;padding:0 1rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:1rem;margin:1rem 0}
.sev{font-weight:700;text-transform:uppercase;font-size:.75rem;padding:.1rem .5rem;border-radius:4px;color:#fff}
.critical,.high{background:#b3261e}.medium{background:#b26a00}.low{background:#35679a}.info{background:#59656f}
pre{overflow:auto;background:var(--bg);border:1px solid var(--line);padding:.6rem;border-radius:6px}
code{font-family:ui-monospace,monospace}
table{border-collapse:collapse}td,th{border:1px solid var(--line);padding:.3rem .7rem;text-align:left}
</style></head><body>
<h1>Security Headers Report</h1>
{% if r.registry and r.registry.report_id %}<p><strong>Report ID:</strong> <code>{{ r.registry.report_id }}</code></p>{% endif %}
<p><strong>Target:</strong> <code>{{ r.target }}</code><br>
<strong>Final URL:</strong> <code>{{ r.final_url }}</code> (HTTP {{ r.status_code }})<br>
<strong>Profile:</strong> {{ r.profile }} &middot; <strong>Scanned:</strong> {{ r.scanned_at.isoformat() }}</p>
<table><tr><th>Failed</th><th>Passed</th><th>Not applicable</th><th>Not assessed</th></tr>
<tr><td>{{ s.get('fail',0) }}</td><td>{{ s.get('pass',0) }}</td><td>{{ s.get('not_applicable',0) }}</td><td>{{ s.get('not_assessed',0) }}</td></tr></table>
{% if r.routes|length > 1 %}<h2>Routes</h2>
<table><tr><th>Route</th><th>Result</th></tr>
{% for rt in r.routes %}<tr><td><code>{{ rt.route }}</code></td><td>{{ rt.error or ('HTTP ' ~ rt.status_code ~ ' ' ~ rt.content_type) }}</td></tr>
{% endfor %}</table>{% endif %}
<p>Requests made: {{ r.requests_made }}</p>
<h2>Findings</h2>
{% if not failures %}<p>No failed checks.</p>{% endif %}
{% for f in failures %}
<div class="card">
<h3><span class="sev {{ f.severity.value }}">{{ f.severity.value }}</span> {{ f.rule_id }}: {{ f.title }}</h3>
<p>Confidence {{ f.confidence.value }} &middot; priority {{ f.priority }}</p>
<p><strong>Why it matters:</strong> {{ f.rationale }}</p>
<p><strong>Impact:</strong> {{ f.impact }}</p>
<p><strong>Fix:</strong> {{ f.recommendation }}</p>
{% if f.evidence %}<p><strong>Evidence:</strong></p><pre>{% for k, v in f.evidence.items() %}{{ k }}: {{ v }}
{% endfor %}</pre>{% endif %}
{% if f.note %}<p><em>{{ f.note }}</em></p>{% endif %}
{% for fw, snippet in f.fixes.items() %}<details><summary>{{ fw }}</summary><pre>{{ snippet }}</pre></details>{% endfor %}
{% if f.references %}<p>{% for ref in f.references %}<a href="{{ ref }}" rel="noopener noreferrer">{{ ref }}</a><br>{% endfor %}</p>{% endif %}
</div>
{% endfor %}
</body></html>
"""

_env = Environment(autoescape=select_autoescape(default=True, default_for_string=True))


def render_html(result: ScanResult) -> str:
    template = _env.from_string(_TEMPLATE)
    failures = [f for f in result.findings if f.status is Status.FAIL]
    return template.render(r=result, s=result.summary, failures=failures)
