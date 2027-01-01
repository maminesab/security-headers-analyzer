# Changelog

This project follows [semantic versioning](https://semver.org). Until 1.0, a minor version may change
commands or settings; the changelog says so.

## Unreleased

### Documentation
- The README explains how AI coding tools were used.

## 0.3.0

First public release. It has a command line scanner with explained findings, and a self-hosted web
application for targets, schedules and history. For authorized use only: scan systems that you own or
have written permission to test. The versions before it were not published.

### Added
- **Registry**: targets with an authorisation record, schedules (once, interval, daily, weekly),
  background scans with a PASS/FAIL result per target threshold, and an audit log, stored in
  PostgreSQL.
- **Web interface**: dashboard, target management, scheduling, filterable scan history, report
  details, exports (JSON, HTML, SARIF, CSV, Markdown) and comparison of any two reports of a target.
- **Accounts**: sign-in, the roles viewer, operator and admin, sessions that expire, slowed-down
  password guessing, and a user page.
- **Containers**: one hardened image, a Compose stack with PostgreSQL, web, workers and backups, and
  an optional HTTPS proxy.
- **Workers**: any number of processes share one queue. Scans of a lost worker are taken over, a
  schedule fires once however many workers run, and a stopping worker finishes or returns its scans.
- **Migrations** (`db migrate`), checked at every start; a separate database role without the right to
  change the schema or the audit log.
- **Backups** with verification, retention and a restore script.
- Settings from `SHA_*` variables or files, JSON logs with request IDs, `/healthz`, `/readyz` and
  `healthcheck`.
- `db import-sqlite` for registries of the unreleased SQLite version.
- JSON report field `registry` (additive).
- Optional extra `server` (psycopg, waitress). The command line scanner needs no new dependency.
- Automated checks on GitHub: tests, formatting, types, dependency, image and secret scans, releases.

### Security
Found and fixed in the audit before the release (`docs/SECURITY_AUDIT.md`):
- A site that answers endlessly slowly can no longer hold a scan: a whole request may take three times
  `--timeout` (30 seconds by default). This also applies to the command line.
- More cloud metadata addresses are always refused.
- Backups are read completely before they count, and a restore ends all sessions.
- Stricter limits for password guessing (parallel attempts, IPv6 networks, the account page), and no
  sign-in with an old password during a reset.
- Changes and their audit entries are stored together or not at all.
- "Scan now" cannot queue one target several times.
- The image is based on Alpine, without pip. CI actions are pinned to commits.

### Changed since the unreleased SQLite version
- The license is Apache 2.0 (the unreleased versions were under MIT).
- `serve` needs PostgreSQL. `--data-dir` and `--operator` are gone: data is in the database and the
  signed-in user is recorded.
- The web interface can be reached from other machines when it is configured to, which needs HTTPS.
  The default is still 127.0.0.1.

## 0.2.0

### Added
- **HTTP to HTTPS redirect check** (`HTTP_NOT_REDIRECTED_TO_HTTPS`, `HTTP_REDIRECT_TEMPORARY`,
  `HTTP_REDIRECT_INSECURE_TARGET`) using one extra, IP-pinned, non-redirected request.
  A closed port 80 is reported as *not assessed*, never as a failure. Toggle with
  `--check-http-redirect/--no-check-http-redirect`.
- **Multi-route consistency** (`ROUTE_HEADER_INCONSISTENT`): `--route PATH` (repeatable, max 10)
  and a random 404 probe (`--probe-404/--no-probe-404`). Routes are paths on the same host only.
  HTML and non-HTML responses are never compared with each other.
- **Request budget and pacing**: `--max-requests` (default 20) and `--delay` (default 0.5 s),
  enforced inside the collector for every hop; `requests_made` is reported.
- **SARIF 2.1.0 and CSV reports** (`-f sarif`, `-f csv`). CSV cells are protected against
  spreadsheet formula injection; SARIF fingerprints never contain raw header values.
- **User-defined profiles** (`--profile-file`): strict YAML schema, severity overrides that are
  recorded in the finding note. Profiles cannot affect collection.
- **Scope file** (`--scope`): who authorised which hosts. Enforced on every request including
  redirects, the HTTP probe and routes; wildcard entries match subdomains only on a dot boundary.
- **Property-based and adversarial tests** (Hypothesis).
- JSON report fields: `schema_version`, `requests_made`, `routes`, `scope_entry`,
  `profile_source` (all additive).

### Security fixes (found by the new property tests)
- A server could crash the scanner with an HSTS `max-age` of thousands of digits (Python's
  integer-conversion limit) or Unicode digits; both are now handled.
- Two regular expressions backed off quadratically on hostile header values (35 s for a 64 KB
  header); they are now bounded and linear.
- 6to4 tunnel addresses (2002::/16) are refused by default; NAT64 and IPv4-mapped addresses are
  still judged by the IPv4 address they carry.

### Changed
- `ScanSession` is the single place that applies scope, budget and pacing. The architecture
  guardrail test now checks for it (the per-hop behaviour is still covered by behavioural tests).
- The rule-consistency test scans every analyzer module automatically.
- Orchestration moved from `cli.py` to `scanner.py`.

## 0.1.0

- Safe collector: SSRF protections, IP pinning, per-hop redirect validation, no cookie replay,
  headers only, TLS verification with optional `--ca-bundle`.
- Header analyzers, CSP engine with nonce-reuse test, cookie analyzer.
- Rules as YAML; findings with separate severity, confidence and priority; four result statuses.
- Profiles (web, api, static, internal); text, JSON, Markdown and HTML reports.
- CLI: `scan`, `analyze` (offline), `rules`, `explain`, `profiles`; CI exit codes.
