---
applyTo: 'src/**/analyzers/**/*.py'
---
Analyzers are pure functions over `ResponseSnapshot` / plain data.
- No imports of httpx, requests, socket, ssl, subprocess or urllib.request.
- Return `CheckResult` objects built with `ok`, `fail`, `na`, `not_assessed` from `analyzers/common.py`.
- Every rule id must exist in the YAML rules; add the YAML entry (rationale, impact, recommendation, references) in the same change.
- Use `not_applicable` when a control does not apply to the response, `not_assessed` when it cannot be judged.
