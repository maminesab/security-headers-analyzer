# Security Headers Analyzer

[![tests](https://github.com/maminesab/security-headers-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/maminesab/security-headers-analyzer/actions/workflows/tests.yml)
[![security](https://github.com/maminesab/security-headers-analyzer/actions/workflows/security.yml/badge.svg)](https://github.com/maminesab/security-headers-analyzer/actions/workflows/security.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Security Headers Analyzer (SHA) checks the HTTP security configuration of websites: security headers,
Content-Security-Policy, cookies and the redirect to HTTPS. It explains each finding, shows the
evidence and suggests a reviewed fix. Use it as a command line tool, in a CI pipeline, or as a
self-hosted web application with scheduled scans and history.

![Dashboard with the status of four demo targets](docs/images/dashboard.png)

> [!IMPORTANT]
> **Authorized use only.** Scan only systems that you own or have written permission to test. You are
> responsible for following the law and the rules of the systems you scan. The scanner refuses to run
> until you confirm this with `--authorized` or a scope file. See the [disclaimer](#disclaimer).

**Contents:** [Features](#features) · [Quick start](#quick-start) · [Command line](#command-line) ·
[Web application](#web-application) · [Checks](#checks) · [Report formats](#report-formats) ·
[Architecture](#architecture) · [Limitations](#limitations) · [Roadmap](#roadmap) ·
[Use of AI](#use-of-ai) · [Contributing](#contributing)

## Features

- **Explained findings.** Each check ends as `pass`, `fail`, `not_applicable` or `not_assessed`. A
  failure comes with evidence, reason, impact and fix.
- **Aware of context.** A JSON API is not judged like an HTML page, a session cookie is not judged like
  a preference cookie, and obsolete headers are reported as obsolete, not as missing.
- **Real CSP analysis.** Directive fallbacks, several policies at once, nonces, hashes,
  `strict-dynamic`, and a test for nonces that are used twice.
- **Consistency across pages.** Finds headers that are set on `/` but missing on error pages or an API.
- **Careful scanner.** A few read-only GET requests, headers only. Protection against SSRF and DNS
  rebinding, a limit for requests and time, and no request outside the authorized scope.
- **Made for CI.** Exit codes, severity thresholds, and reports as JSON, SARIF, CSV, HTML and Markdown.
- **Web application.** Targets, schedules, PASS/FAIL history, report comparison, roles and an audit log,
  with PostgreSQL and background workers in containers.

## Quick start

You need Python 3.12 or newer. The package is not on PyPI yet, so install it from GitHub:

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install "git+https://github.com/maminesab/security-headers-analyzer@v0.3.0"

security-headers-analyzer scan https://your-site.example --authorized
```

To see how it works without any network access, analyze a file with saved response headers, such as
[the one with weak settings](tests/fixtures/bad_headers.txt) in this repository:

```bash
security-headers-analyzer analyze bad_headers.txt --url https://example.com
```

A shortened result of a scan of a local demo site:

```text
Target:  https://shop.example.com/
Failed: 8  (critical 0, high 2, medium 2, low 3, info 1)   Passed: 25   Not applicable: 5   Not assessed: 3

[HIGH    ] CSP_UNSAFE_INLINE  (P1, confidence high)
           CSP allows inline scripts ('unsafe-inline')
           evidence: {'script_src': ["'self'", "'unsafe-inline'", 'https:']}
           fix: Remove 'unsafe-inline' from script-src and use per-response nonces or hashes (with 'strict-dynamic' where appropriate).
[MEDIUM  ] COOKIE_MISSING_HTTPONLY  (P2, confidence medium)
           Cookie is missing the HttpOnly attribute
           evidence: {'cookie_name': 'sessionid', 'likely_session_cookie': True}
           fix: Set HttpOnly unless client-side script genuinely needs the value.
```

## Command line

```bash
# more pages, JSON report, fail the build on high findings
security-headers-analyzer scan https://your-site.example --authorized \
  --route /login --route /api/health -f json -o report.json --fail-on high

# authorization recorded in a scope file
security-headers-analyzer scan https://app.example.com --scope scope.yaml -f sarif -o report.sarif

# an API behind a VPN, with an internal certificate authority
security-headers-analyzer scan https://api.intern.example --authorized --profile api \
  --allow-private --ca-bundle company-ca.pem

security-headers-analyzer rules                 # list all checks
security-headers-analyzer explain CSP_MISSING   # reason, impact, fix and references
security-headers-analyzer profiles              # web, api, static, internal
```

| Option | Purpose |
|---|---|
| `--authorized` or `SHA_AUTHORIZED=1` | Confirm that you may test the target |
| `--scope FILE` | Scope file. Replaces `--authorized` and is enforced for every request |
| `--profile NAME`, `--profile-file FILE` | Built-in or own profile (not both) |
| `-f FORMAT`, `-o FILE` | `text`, `json`, `markdown`, `html`, `sarif` or `csv`, and the output file |
| `--fail-on LEVEL` | Exit code 1 at this severity or above: `none`, `info`, `low`, `medium`, `high` (default), `critical` |
| `--ignore RULE_ID` | Skip a check (repeatable) |
| `--route PATH` | Another path on the same host (repeatable, at most 10) |
| `--no-probe-404`, `--no-check-http-redirect` | Leave out the extra requests |
| `--max-requests N`, `--delay SECONDS` | Limit (default 20) and pause (default 0.5) |
| `--timeout SECONDS` | For each wait (default 10). A whole request may take three times as long |
| `--allow-private` | Allow private and loopback addresses. Cloud metadata services stay blocked |
| `--ca-bundle FILE`, `--insecure` | Own certificate authority / no certificate check (unsafe) |

**Exit codes:** `0` fine, `1` findings at or above `--fail-on`, `2` wrong usage or configuration,
`3` the scan could not be completed.

**What a scan sends:** normally about three requests: the page, `http://` once to check the redirect, and
a random missing path to see an error page. Each redirect counts as well. SHA identifies itself in the
`User-Agent`, never reads response bodies and never sends cookies back.

**Scope files** record who authorized which hosts, and **profile files** adapt thresholds and severities.
Examples: [scope](examples/scope.example.yaml), [profile](examples/profile-internal.yaml). `*.example.com`
matches subdomains only, not `example.com`.

**CI pipelines:** ready-made examples for [GitHub Actions](examples/github-scan.yml) and
[GitLab CI](examples/gitlab-scan.yml).

## Web application

With Docker Engine 25 and Compose 2.24 or newer:

```bash
git clone https://github.com/maminesab/security-headers-analyzer.git
cd security-headers-analyzer
./deploy/init-secrets.sh                    # Windows: .\deploy\init-secrets.ps1
docker compose up -d --build --wait
docker compose exec web security-headers-analyzer users add YOUR-NAME --role admin
```

Then open <http://127.0.0.1:8080/> and sign in. It is reachable from this computer only until you add
HTTPS. The **[deployment guide](docs/DEPLOYMENT.md)** covers HTTPS, users, backup and restore, upgrades,
monitoring, a security checklist, and running without Docker.

| Trend of a target | Comparison of two reports |
|---|---|
| ![Failed checks per scan and scan history of a target](docs/images/target.png) | ![New, resolved and remaining problems between two reports](docs/images/compare.png) |

A report is **FAIL** when a failed check reaches the severity that you set for the target, otherwise
**PASS**. Viewers read, operators manage targets and scans, admins manage users and read the audit log.

*The screenshots show demo data: scans of local test sites under `example.com` names, with
back-dated times.*

## Checks

| Area | What is checked |
|---|---|
| Transport | HSTS (missing, malformed, short, subdomains, preload), redirect from HTTP to HTTPS |
| Content-Security-Policy | Missing policy, inline scripts and styles, `eval`, broad and plain HTTP sources, `object-src`, `base-uri`, reused nonces, unknown directives |
| Cookies | `Secure`, `HttpOnly`, `SameSite`, `__Host-` and `__Secure-` prefixes |
| Framing | X-Frame-Options together with CSP `frame-ancestors` |
| Content types and privacy | X-Content-Type-Options, Referrer-Policy |
| Browser features | Permissions-Policy |
| Cross-origin isolation | Values of COOP, COEP and CORP |
| Disclosure and obsolete headers | Server details, X-XSS-Protection, Expect-CT, Public-Key-Pins |
| Consistency | Headers that only some pages send |

**[All checks with ID and severity](docs/CHECKS.md)**

## Report formats

| Format | Use |
|---|---|
| `text` | Reading in the terminal |
| `json` | Processing. Has a `schema_version`; fields are only ever added |
| `sarif` | SARIF 2.1.0 for code scanning tools. Failed checks only, with stable fingerprints |
| `csv` | Spreadsheets. Protected against formula injection |
| `html` | A report for sharing. All values from the site are escaped |
| `markdown` | Tickets and merge requests |

SARIF locations are web addresses. GitHub code scanning expects files of the repository, so try the
display in a test repository first.

## Architecture

```mermaid
flowchart LR
  cli[Command line / CI] --> scanner
  subgraph core [Scanner]
    scanner --> collector["collector<br/>only part with network access"]
    collector --> analyzers["analyzers<br/>pure functions"]
    analyzers --> engine["engine<br/>rules, profiles, severity"]
    engine --> reporters
  end
  browser[Browser] --> web[Web process] --> db[(PostgreSQL)]
  worker[Worker processes] --> db
  worker --> scanner
  collector --> site[Authorized site]
```

The web application uses the same scanner as the command line. The database is also the job queue, so
any number of workers can share it, and the scans of a crashed worker are taken over. More in the
[specification](docs/SPEC.md).

**Security of SHA itself:** [how to report a vulnerability](SECURITY.md), and the
[internal audit of 0.3.0](docs/SECURITY_AUDIT.md) with its findings, fixes and remaining risks. No
independent audit has been made.

## Limitations

- Headers, CSP and cookies are judged on the main response. Other routes are only used for the
  consistency check. Pages behind a login are not seen.
- Findings describe weak configuration, not proven attacks. A PASS does not mean that a site is secure.
- The web application has its own accounts only: no single sign-on, no second factor, and everyone who
  signs in sees all targets.
- CORS is not checked yet.

## Roadmap

Plans, not promises. Ideas are welcome in
[Discussions](https://github.com/maminesab/security-headers-analyzer/discussions).

- **0.4** CORS checks, baselines that only report changes, accepted risks with an expiry date
- **0.5** A larger library of reviewed fixes (nginx, Apache, Django, Express, Spring Boot, ASP.NET Core)
- **0.6** Ready-made GitHub Action and GitLab component, many targets in one run, a published comparison
  of the results with other tools
- **1.0** Stable interfaces, documentation site, independent review

## Use of AI

Designed and developed with assistance from AI coding tools. Architecture, technical decisions, code
review and validation performed by the author. The commits name the AI tool as co-author.

## Contributing

Bug reports, wrong findings, documentation and code are all welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Issues labelled
[`good first issue`](https://github.com/maminesab/security-headers-analyzer/labels/good%20first%20issue)
suit newcomers. Changes are listed in the [changelog](CHANGELOG.md).

## Disclaimer

This software is for defensive work on systems that you own or are explicitly authorized to assess.
Scanning other systems can be illegal. The authors do not accept responsibility for misuse or damage. The
software comes without warranty, as the license describes. Review suggested fixes before you use them:
a strict policy can break a site.

## License

[Apache License 2.0](LICENSE). Copyright 2026 maminesab and the Security Headers Analyzer contributors;
see [NOTICE](NOTICE). Licenses of the packages it uses: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
