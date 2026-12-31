# Contributing

Thank you for your interest. Bug reports, wrong findings, documentation and code all help, and small
contributions are welcome. Everybody follows the [code of conduct](CODE_OF_CONDUCT.md).

- **Question or idea?** Use [Discussions](https://github.com/maminesab/security-headers-analyzer/discussions).
- **Bug or wrong finding?** Open an [issue](https://github.com/maminesab/security-headers-analyzer/issues/new/choose). Saved response headers that show the
  problem are the best help. Remove cookies, tokens and private host names first.
- **Security problem?** Report it [privately](SECURITY.md).
- **Larger change or a new dependency?** Please discuss it in an issue before you write code.

## Making a change

1. Fork the repository and create a branch from `main`.
2. Set up and check your environment. You need Python 3.12 or newer, and Docker for the database tests:

   ```bash
   git clone https://github.com/YOUR-NAME/security-headers-analyzer.git
   cd security-headers-analyzer
   python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\Activate.ps1
   pip install -e ".[dev,server]"
   ./scripts/check.sh                                   # Windows: .\scripts\check.ps1
   ```

   The script runs linting, the format check, type checking and all tests. `ruff format .` formats code.
3. Add tests. Tests use local servers only, never the internet. Do not remove or weaken an existing test
   to make it pass; if one has to change, explain why.
4. Update the documentation and add a line under "Unreleased" in `CHANGELOG.md` if users notice the change.
5. Open a pull request. Keep it to one topic.

By contributing you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE) (its section 5). You keep your copyright.

Only test against systems that you own or are authorized to assess, also during development.

## Tests

The registry and web tests need PostgreSQL. The check scripts start a throwaway one in Docker, or use
the server in `SHA_TEST_DATABASE_URL` (its user must be allowed to create databases and roles; each
test run creates its own database and drops it). Without either, plain `pytest` skips these tests;
in CI they fail instead.

`SHA_DOCKER_TESTS=1 pytest tests/test_docker.py` builds the image and tests the whole stack: scans, a
killed worker, a database outage, backup and restore, HTTPS. It takes several minutes.

## Changing the database

- Add `registry/migrations/NNNN_name.sql`. Never edit one that has been released: its checksum is
  recorded and the application refuses to start.
- A migration runs in one transaction while the old version may still be working.
- SQL is always static text with bound parameters. Queries live in `store.py` and `accounts.py`.

## Changing dependencies

Edit `pyproject.toml`, then run the command at the top of `requirements.lock`.

## Adding or changing a rule

1. Add or edit the rule in `src/security_headers_analyzer/rules/*.yaml` (ID, severity,
   confidence, rationale, impact, recommendation, references, optional `fixes`).
2. Emit it from the matching analyzer in `analyzers/` as `pass`, `fail`, `not_applicable` or
   `not_assessed`. Prefer `not_applicable` or `not_assessed` to a doubtful failure.
3. Add tests for the failing, passing and context-dependent cases. `test_engine.py` fails if a
   rule exists in code but not in YAML, or the reverse.
4. Cite an authoritative reference (MDN, OWASP, an RFC or specification).
5. List it in `docs/CHECKS.md`; `test_docs.py` compares that page with the rules.

## Changing the web interface

- Rules belong in `registry/service.py`; `webapp/app.py` translates between HTTP and the service.
- Every form needs the `csrf_token` field (use the `post` macro for single buttons).
- The Content-Security-Policy blocks inline scripts and styles: use `static/app.js` and `app.css`.
- Pages must work without JavaScript. Never use `|safe` in a template.
- Every route in `app.py` names the role it needs; `tests/test_accounts.py` checks all of them.
- `tests/test_webapp.py` drives the pages without a browser.

## Principles

- Analyzers are pure functions over `ResponseSnapshot`; only `collector/` touches the network.
- Treat every response value as untrusted input.
- Do not claim a vulnerability from the absence of an attribute alone.
- Never generate security configuration dynamically; remediation snippets are reviewed text.

## Releases (maintainers)

1. Set the version in `pyproject.toml` and `src/security_headers_analyzer/__init__.py`, and give the
   section in `CHANGELOG.md` that number.
2. When the checks on `main` are green, push a tag: `git tag -a v0.3.0 -m "v0.3.0" && git push origin v0.3.0`.
3. The `release` workflow repeats the tests, builds the packages with checksums and a build
   attestation, and creates the GitHub release from the changelog.

Recommended repository settings are in [docs/COMMUNITY.md](docs/COMMUNITY.md).
