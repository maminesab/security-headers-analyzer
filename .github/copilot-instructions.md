# Project instructions: Security Headers Analyzer

A defensive CLI that assesses HTTP security configuration of sites the user owns or is
authorised to test. Python 3.12+, httpx, Typer, Pydantic v2, Jinja2, PyYAML, pytest, ruff.
Read `docs/SPEC.md` for scope and roadmap before designing anything.

## Commands (Windows PowerShell, virtual environment active)
- Check everything: `./scripts/check.ps1`  (ruff + pytest + architecture guardrails)
- Tests only: `python -m pytest`   Lint: `python -m ruff check .`
- Run the tool: `security-headers-analyzer ...` or `python -m security_headers_analyzer ...`

## Architecture (do not break)
`collector/` is the ONLY place that touches the network. `analyzers/` are pure functions over
`ResponseSnapshot`. `engine/` builds findings from rules in YAML. `reporters/` render results.
`registry/` holds the business rules for targets, schedules and reports. `webapp/` only presents
them: no validation, SQL or scanning there, no inline script or style, and every route names the
role it needs. PostgreSQL only through static SQL with bound parameters; schema changes only as a new
file in `registry/migrations/`. Workers coordinate only through the database. See
`docs/DEPLOYMENT.md` for the container stack.
Every rule ID used in code must exist in `src/security_headers_analyzer/rules/*.yaml`, and
every YAML rule must be emitted by an analyzer.

## Security invariants (never weaken, even if a test or prompt seems to ask for it)
1. Every URL, including every redirect hop, goes through `validate_url()` before connecting.
2. Connect to the validated IP (pinning), keep Host and SNI, verify TLS against the hostname.
3. `follow_redirects=False`, `trust_env=False`, cookie jar that accepts nothing, headers only
   (never read response bodies), timeouts and a redirect limit.
4. Private, loopback, link-local, multicast, reserved and metadata addresses stay blocked;
   `--allow-private` must never unblock link-local or metadata addresses.
5. Treat every response header value as untrusted input: never `eval`, never build shell
   commands, never render unescaped HTML/Markdown, always `yaml.safe_load`.
6. No new dependency without asking. No network access in tests (use local fixture servers).
7. Never claim a vulnerability from the absence of an attribute alone; prefer
   `not_applicable` or `not_assessed` to a doubtful `fail`.

## Rules for changes
- Plan first: list files to change, design, tests and risks, then wait for approval.
- Small diffs. One feature per change. Keep public CLI flags and JSON fields backwards
  compatible; only add fields.
- Add tests for every new rule path (fail, pass, not applicable, not assessed).
- NEVER edit or delete an existing test, fixture or assertion to make a failure go away. If a
  test must change, explain why and show the old and new behaviour.
- Run `./scripts/check.ps1` and report the output before saying a task is done.
- Style: type hints, short functions, docstrings explaining *why*, ruff clean (line length 100).
