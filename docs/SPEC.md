# Security Headers Analyzer: Final Specification (v1.0 target)

*From detection to remediation.* Status: **v0.3 implemented**, v0.4 to v1.0 planned.

## 1. Positioning

An open-source, developer-first linter for the HTTP security configuration of sites you own or
are authorised to assess. It does **not** compete on the number of checks. It competes on:

1. **Trust**: accurate, context-aware, low-noise findings with evidence and a reason.
2. **Safety**: the scanner is itself hardened (SSRF, DNS rebinding, redirects, TLS).
3. **Workflow**: baselines, drift, thresholds and the same behaviour in GitHub and GitLab CI.
4. **Remediation**: reviewed, versioned fixes tied to the rule that raised the finding.

Target users: application developers, AppSec engineers, DevSecOps teams, and organisations
that run many web applications and need repeatable, auditable checks.

## 2. Landscape (verify before borrowing code or design)

Study these projects; check maintenance, features and licences yourself before relying on any
claim in this table.

| Project | What to learn from it |
|---|---|
| humble | Broad header coverage, CSP analysis, report formats, CI use |
| MDN HTTP Observatory | Assessment methodology and recommendations |
| shcheck | Minimal CLI design |
| hsecscan | Focused response-header scanning |
| HeaderGuard | Combining headers with cookies, TLS, redirects and DNS |
| ShieldScan | Modular multi-check reporting |
| Google CSP Evaluator | CSP weakness taxonomy (use as a comparison oracle) |

**Differentiators** (the plan, not a feature race): explicit result statuses (pass, fail, not
applicable, not assessed), content-type and profile awareness, multi-policy CSP semantics,
nonce-reuse testing, multi-route consistency, baselines with expiring waivers, SSRF-hardened
collection, rules as reviewable data, and a published accuracy comparison.

## 3. Functional scope

### Module A: Header engine (v0.1, done)
HSTS (max-age, includeSubDomains, preload eligibility, duplicates, `max-age=0`),
X-Content-Type-Options, framing (CSP `frame-ancestors` and X-Frame-Options together),
Referrer-Policy (last recognised token wins), Permissions-Policy (sensitive features with
wildcard), COOP/COEP/CORP (reported as *not assessed* when absent, since they are optional),
legacy headers (X-XSS-Protection, Expect-CT, Public-Key-Pins flagged as legacy, not as missing
protections), and version/technology disclosure.

### Module B: CSP engine (v0.1 done; extensions v0.2)
Structured parsing; directive fallbacks (`script-src` to `default-src`); several policies
(multiple headers or commas), where a weakness is reported only if **every** enforced policy
allows it; `'unsafe-inline'` neutralised by nonce, hash or `'strict-dynamic'`; wildcard and
scheme sources; `object-src`, `base-uri`; plain-HTTP sources; unknown directives; Report-Only
is never counted as enforcement; **nonce reuse** across two fetches.
Planned (v0.4): `form-action`, `frame-src`, Trusted Types, `report-to`, JSONP-prone hosts list.

### Module C: Cookie analyzer (v0.1, done)
Secure, HttpOnly, SameSite, `__Host-`/`__Secure-` prefixes. Findings are weighted by the likely
purpose of the cookie (session-like names raise severity and confidence; CSRF cookies are not
flagged for HttpOnly). Absence of an attribute is never reported as a vulnerability on its own.

### Module D: CORS analyzer (planned, v0.4)
`Access-Control-Allow-Origin` with credentials, origin reflection (using a harmless test
`Origin`), `null` origin, wildcard with credentials, permissive methods/headers on preflight.
Suspicious patterns are reported separately from confirmed exploitable behaviour.

### Module E: Findings and risk engine (v0.1 done)
Stable rule IDs; severity, confidence and priority (P1 to P4) are three separate fields;
no "probability of compromise" score; evidence, impact, rationale, references per finding.

### Module F: Remediation (v0.1 partial; full in v0.5)
Reviewed snippets for nginx, Apache, Django and Express attached to rules. Never generated
dynamically. Each snippet carries a review status and version in v0.5.

### Module G: Continuous assessment (v0.2 delivered in part; rest v0.4 to v0.6)
- **Multi-route consistency (v0.2, done: `--route`, 404 probe):** home, 404, 500, redirect, API and static responses; flag a
  header present on `/` but missing on error pages or `/api`.
- **HTTP to HTTPS redirect check (v0.2, done).** HSTS-on-first-secure-response remains planned.
- **Baselines and drift:** compare with a previous JSON report; fail on regressions.
- **Expiring waivers:** accepted risks carry an owner, reason and expiry date.
- **Fleet mode:** scope file (domains, owner contact, profile), rate limiting, aggregate report.
- **Outputs:** JSON, Markdown, HTML, SARIF, CSV (done); GitLab Code Quality report
  format (v0.6, verify the current schema).
- **Fix-and-verify:** re-scan after a fix and show which findings closed.

### Module H: Registry and web interface (done, v0.3)
- **Registry (`registry/`):** targets with an authorisation record, schedules, a scan queue with
  workers, reports with a PASS/FAIL verdict against the target's threshold, comparison of two
  reports, audit log. Everything is in PostgreSQL, changed only by numbered migrations.
- **Workers:** the `reports` table is the queue. A worker claims a report with `FOR UPDATE SKIP
  LOCKED` and holds it with a lease that it renews. An expired lease puts the report back, up to a
  maximum number of attempts, and a late result of an earlier attempt is dropped. A unique index
  allows one running scan per target. Schedules advance with compare-and-set, so there is no leader.
- **Web interface (`webapp/`):** presentation only. It calls `RegistryService` and `Store` for every
  rule and never scans, stores or validates by itself.
- **Accounts:** viewer, operator and admin. Everyone sees all targets: separate tenants, single
  sign-on and a second factor are out of scope for now.

## 4. Profiles

`web` (default), `api` (document controls not applicable), `static` (no cookie assessment),
`internal` (shorter HSTS, advisory checks off). v0.2 adds user-defined profiles in YAML:
thresholds, required headers, per-rule severity overrides.

## 5. Architecture

Network collection is separated from analysis. Analyzers consume a normalised
`ResponseSnapshot` and never touch the network, so they are tested with local fixtures.

```
CLI / Python API / CI job
   -> collector (url_validator, http_client, raw_headers)   [network lives only here]
   -> analyzers (headers, csp, cookies [, cors])            [pure functions]
   -> engine (rules YAML, profiles, findings, scoring)
   -> reporters (text, json, markdown, html [, sarif, csv])

Browser (HTTPS proxy, or 127.0.0.1)
   -> webapp   (server, app, templates, charts)             [presentation only]
   -> registry (service, accounts, store)  <-> PostgreSQL
Worker process
   -> registry (scheduler, runner, store)  <-> PostgreSQL
   -> scanner  (the same run_scan() as the CLI)
```

Stack: Python 3.12+, httpx, Typer, Pydantic v2, Jinja2 (autoescape on), PyYAML (`safe_load`),
pytest, ruff. The web interface and the workers add psycopg and waitress (extra `server`).

## 6. Security requirements for the scanner itself

| Requirement | Status |
|---|---|
| Authorisation gate (`--authorized` / `SHA_AUTHORIZED`) | v0.1 |
| Only http/https; no embedded credentials | v0.1 |
| Refuse private, loopback, link-local, multicast, reserved, unspecified addresses | v0.1 |
| Unwrap IPv4-mapped, NAT64 and 6to4 addresses; reject decimal/hex IP forms via resolution | v0.1 |
| Resolve all A/AAAA records; **every** address must be acceptable | v0.1 |
| Connect to the validated IP (pinning) with Host and SNI preserved; certificate checked against the hostname | v0.1, tested |
| Re-validate every redirect; bounded redirect count | v0.1 |
| Cookies never stored or replayed; no auth headers; `trust_env=False` (no proxies) | v0.1 |
| Timeouts for each wait and for a whole request; headers only (body never read) | v0.1; whole request v0.3, tested |
| 6to4 tunnel addresses refused; NAT64 and IPv4-mapped judged by their IPv4 | v0.2, tested |
| TLS verification on by default; `--insecure` warns; `--ca-bundle` for internal CAs | v0.1 |
| Cloud-metadata addresses blocked even with `--allow-private` | v0.1; those outside link-local v0.3, tested |
| Identifiable User-Agent; request budget and per-host delay | v0.2, tested |
| Scope file enforced on every request (target, redirects, probes, routes) | v0.2, tested |
| Web interface on 127.0.0.1 by default; any other address needs HTTPS or an explicit override | v0.3, tested |
| Sign-in with scrypt hashes, throttling, expiring server-side sessions; a role for every route | v0.3, tested |
| Application database role without rights on the schema or to change the audit log | v0.3, tested |
| Containers: non-root, read-only, no capabilities, limits; secrets as files | v0.3, tested |
| Host header allow-list (DNS rebinding); form token and Origin check (CSRF) | v0.3, tested |
| Every change and its audit entry are one transaction | v0.3, tested |
| Backups are read completely before they count; a restore ends all sessions | v0.3, tested |
| CSP without inline code; exported reports are always downloads | v0.3, tested |
| A scheduled scan may only contact the hosts registered for its target | v0.3, tested |
| Report output escaped (Jinja2 autoescape); header values treated as untrusted | v0.1, tested |

Known limitation: pinning tries up to three validated addresses in order; it does not
implement Happy Eyeballs.

## 7. Finding format

```json
{
  "rule_id": "COOKIE_MISSING_HTTPONLY",
  "title": "Cookie is missing the HttpOnly attribute",
  "category": "cookies",
  "status": "fail",
  "severity": "medium",
  "confidence": "medium",
  "priority": "P2",
  "asset": "https://example.test/",
  "evidence": {"cookie_name": "PHPSESSID", "likely_session_cookie": true},
  "rationale": "...", "impact": "...", "recommendation": "...",
  "fixes": {"django": "..."}, "references": ["https://developer.mozilla.org/..."]
}
```

Statuses: `pass`, `fail`, `not_applicable` (the control does not apply here),
`not_assessed` (we could not or should not judge). This distinction is what keeps reports
low-noise.

## 8. CI/CD contract

The scanner core is platform-independent. GitHub and GitLab integrations install and invoke the
same CLI, interpret the same exit codes, and publish the same artifacts.

Exit codes: `0` ok, `1` findings at or above `--fail-on`, `2` usage error, `3` scan failed.

Rules for both platforms: explicit authorised target; target in a scoped variable; reports as
artifacts; secrets never on the command line; dependencies and actions pinned (prefer commit
SHAs; verify current versions); MR/PR pipelines scan **staging**, scheduled pipelines may scan
production. Ready-to-adapt examples are in `examples/`.

## 9. Quality standards

- A unit test for every rule path; fixtures for valid, invalid and context-dependent cases.
- A consistency test guarantees every rule ID in code exists in YAML and vice versa.
- Local fixture HTTP and TLS servers; no test needs the internet.
- Regression tests for each fixed false positive.
- Property-based and adversarial tests (Hypothesis): parsers never raise, hostile values stay fast, the SSRF layer never returns a forbidden address (v0.2, done).
- ruff and type checks in CI; dependency and secret scanning in CI.
- Semantic versioning, CHANGELOG, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT.
- Review third-party licences before reusing any code, rules or assets.

## 10. Accuracy benchmark (v0.6, the credibility feature)

Build a labelled corpus of header sets (good, weak, context-dependent). Compare findings with
MDN Observatory and Google CSP Evaluator and publish where this tool agrees, where it
disagrees, and why (precision and recall per rule family). Disagreements become regression
tests or documented design decisions.

## 11. Roadmap

| Release | Scope | Exit criteria |
|---|---|---|
| **v0.1 (done)** | Safe collector, header/CSP/cookie rules, reports, CLI, profiles, offline analysis | Tests green, lint clean, TLS and SSRF behaviour tested |
| **v0.2 (done)** | HTTP-to-HTTPS check, multi-route consistency, request budget and delay, SARIF and CSV, user profiles, scope file enforced per hop, Hypothesis tests, JSON `schema_version` 1 | 3 bugs found and fixed by property tests; guardrails green |
| **v0.3 (done)** | Registry with web interface, accounts, PostgreSQL, workers, containers, backups, release automation | Security audit, container tests |
| v0.4 | CORS module, baseline and drift, expiring waivers | Documented severity rationale per rule |
| v0.5 | Remediation library with review metadata (nginx, Apache, Django, Express, Spring Boot, ASP.NET Core), report polish | Every fix reviewed and versioned |
| v0.6 | GitHub Action and GitLab CI component, fleet mode, GitLab Code Quality output, accuracy benchmark | Both pipelines publish artifacts and enforce thresholds |
| v1.0 | Stable interfaces, docs site, independent security review, compatibility matrix | Documented limitations |

## 12. Open decisions

- **PyPI:** the package is only on GitHub so far.
- **Licence:** Apache 2.0. Check compatibility before borrowing any code.
- **Rule severities** are proposals; the benchmark and community review should settle them.
- **Remediation snippets** are starting points until reviewed in v0.5.

## 13. Ethics and scope

Only assess systems you own or have written permission to test. The tool sends read-only GET
requests, no attack payloads, and never reads response bodies. Findings describe configuration
weaknesses, not confirmed exploitation; reports must not present a grade as a probability of
compromise.
