"""Command line interface.

Exit codes: 0 ok | 1 findings at or above --fail-on | 2 usage or configuration error |
3 scan could not be completed (blocked target, network failure).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import typer

from security_headers_analyzer import __version__, server_cli
from security_headers_analyzer.analyzers.common import Profile
from security_headers_analyzer.collector.errors import ScanError
from security_headers_analyzer.collector.http_client import FetchOptions
from security_headers_analyzer.collector.raw_headers import parse_raw_headers
from security_headers_analyzer.collector.scope import ScopeFileError, load_scope
from security_headers_analyzer.engine.analysis import run_analysis
from security_headers_analyzer.engine.profile_file import ProfileFileError, load_profile_file
from security_headers_analyzer.engine.profiles import PROFILES
from security_headers_analyzer.engine.rules import get_rule, load_rules
from security_headers_analyzer.engine.scoring import exceeds_threshold
from security_headers_analyzer.models import ScanResult, Severity
from security_headers_analyzer.reporters import RENDERERS
from security_headers_analyzer.scanner import MAX_ROUTES, RouteError, normalise_route, run_scan

app = typer.Typer(
    help="From detection to remediation: assess HTTP security configuration of sites you "
    "own or are explicitly authorised to test.",
    no_args_is_help=True,
    add_completion=False,
)

EXIT_THRESHOLD, EXIT_USAGE, EXIT_SCAN = 1, 2, 3
FAIL_CHOICES = ["none", "info", "low", "medium", "high", "critical"]


def _die(message: str, code: int) -> typer.Exit:
    typer.secho(message, fg=typer.colors.RED, err=True)
    return typer.Exit(code)


def _check_choice(value: str, choices: list[str], label: str) -> str:
    if value not in choices:
        raise _die(f"invalid {label} {value!r}; choose from {', '.join(choices)}", EXIT_USAGE)
    return value


def _emit(result: ScanResult, fmt: str, output: Path | None, fail_on: str) -> None:
    rendered = RENDERERS[fmt](result)
    if output:
        output.write_text(rendered, encoding="utf-8")
        typer.echo(f"Report written to {output}", err=True)
    else:
        typer.echo(rendered, nl=False)
    if fail_on != "none" and exceeds_threshold(result.findings, Severity(fail_on)):
        typer.secho(f"Failing: findings at or above '{fail_on}'.", fg=typer.colors.RED, err=True)
        raise typer.Exit(EXIT_THRESHOLD)


Format = Annotated[
    str, typer.Option("--format", "-f", help="text, json, markdown, html, sarif or csv")
]
Output = Annotated[Path | None, typer.Option("--output", "-o", help="Write the report to a file")]
FailOn = Annotated[
    str, typer.Option(help="Exit 1 on findings at/above: " + ", ".join(FAIL_CHOICES))
]
ProfileOpt = Annotated[
    str | None, typer.Option("--profile", help="Built-in profile: " + ", ".join(PROFILES))
]
ProfileFileOpt = Annotated[
    Path | None, typer.Option("--profile-file", help="YAML profile (see examples/)")
]
Ignore = Annotated[list[str] | None, typer.Option("--ignore", help="Rule ID to skip (repeatable)")]


def _validated_ignore(ignore: list[str] | None) -> frozenset[str]:
    ids = frozenset(ignore or [])
    unknown = sorted(ids - set(load_rules()))
    if unknown:
        raise _die(f"unknown rule id(s): {', '.join(unknown)}", EXIT_USAGE)
    return ids


def _resolve_profile(
    profile: str | None, profile_file: Path | None, scope_profile: str | None = None
) -> tuple[Profile | str, str]:
    """Return (profile, source). A scope entry's profile is only a default."""
    if profile and profile_file:
        raise _die("use either --profile or --profile-file, not both", EXIT_USAGE)
    if profile_file:
        try:
            return load_profile_file(profile_file), "file"
        except ProfileFileError as exc:
            raise _die(str(exc), EXIT_USAGE) from exc
    chosen = profile or scope_profile or "web"
    _check_choice(chosen, list(PROFILES), "profile")
    return chosen, "builtin"


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="Target URL (http:// or https://)")],
    authorized: Annotated[
        bool,
        typer.Option(
            "--authorized",
            envvar="SHA_AUTHORIZED",
            help="Confirm you own this target or have written permission to assess it.",
        ),
    ] = False,
    scope: Annotated[
        Path | None,
        typer.Option(help="Scope file: who authorised which hosts (replaces --authorized)"),
    ] = None,
    profile: ProfileOpt = None,
    profile_file: ProfileFileOpt = None,
    fmt: Format = "text",
    output: Output = None,
    fail_on: FailOn = "high",
    ignore: Ignore = None,
    route: Annotated[
        list[str] | None,
        typer.Option("--route", help="Extra path on the same host, e.g. /login (max 10)"),
    ] = None,
    probe_404: Annotated[
        bool, typer.Option("--probe-404/--no-probe-404", help="Also request a random missing path")
    ] = True,
    check_http_redirect: Annotated[
        bool,
        typer.Option(
            "--check-http-redirect/--no-check-http-redirect",
            help="Probe http://host/ once to verify the redirect to HTTPS",
        ),
    ] = True,
    max_requests: Annotated[
        int, typer.Option(min=1, max=100, help="Hard cap on requests per scan")
    ] = 20,
    delay: Annotated[
        float, typer.Option(min=0.0, max=10.0, help="Seconds between requests to the same host")
    ] = 0.5,
    timeout: Annotated[float, typer.Option(help="Read timeout in seconds")] = 10.0,
    max_redirects: Annotated[int, typer.Option(min=0, max=10)] = 5,
    allow_private: Annotated[
        bool, typer.Option(help="Permit RFC 1918/loopback targets (internal apps only).")
    ] = False,
    insecure: Annotated[bool, typer.Option(help="Disable TLS verification (unsafe).")] = False,
    ca_bundle: Annotated[
        str | None, typer.Option(help="PEM file with extra trusted CA certificates")
    ] = None,
    no_nonce_check: Annotated[
        bool, typer.Option(help="Skip the second request used to detect nonce reuse.")
    ] = False,
) -> None:
    """Scan a URL (a few read-only GET requests, headers only)."""
    scope_obj = None
    scope_entry = None
    scope_profile = None
    if scope is not None:
        try:
            scope_obj = load_scope(scope)
        except ScopeFileError as exc:
            raise _die(str(exc), EXIT_USAGE) from exc
        host = (urlsplit(url).hostname or "").lower()
        entry = scope_obj.match(host) if host else None
        if entry is None:
            raise _die(
                f"{host or url!r} is outside the authorised scope. In scope: "
                f"{', '.join(scope_obj.hosts())}",
                EXIT_USAGE,
            )
        scope_entry = {"host": entry.host, "owner": entry.owner, "note": entry.note or ""}
        scope_profile = entry.profile
    elif not authorized:
        raise _die(
            "Refusing to scan: confirm you are authorised with --authorized "
            "(or SHA_AUTHORIZED=1), or pass --scope with a scope file. Only assess systems you "
            "own or have written permission to test.",
            EXIT_USAGE,
        )
    _check_choice(fmt, list(RENDERERS), "format")
    _check_choice(fail_on, FAIL_CHOICES, "--fail-on")
    resolved_profile, profile_source = _resolve_profile(profile, profile_file, scope_profile)
    ignored = _validated_ignore(ignore)
    try:
        routes = [normalise_route(r) for r in (route or [])]
    except RouteError as exc:
        raise _die(str(exc), EXIT_USAGE) from exc
    if len(routes) > MAX_ROUTES:
        raise _die(f"at most {MAX_ROUTES} routes are allowed", EXIT_USAGE)
    if insecure:
        typer.secho("WARNING: TLS verification is disabled.", fg=typer.colors.YELLOW, err=True)
    if allow_private:
        typer.secho(
            "WARNING: private-network targets are allowed.", fg=typer.colors.YELLOW, err=True
        )

    opts = FetchOptions(
        timeout=timeout,
        max_redirects=max_redirects,
        allow_private=allow_private,
        insecure=insecure,
        ca_bundle=ca_bundle,
        max_requests=max_requests,
        delay=delay,
        scope=scope_obj,
    )
    try:
        result = run_scan(
            url,
            opts,
            profile=resolved_profile,
            ignore=ignored,
            nonce_check=not no_nonce_check,
            check_http_redirect=check_http_redirect,
            routes=routes,
            probe_404=probe_404,
            scope_entry=scope_entry,
            profile_source=profile_source,
        )
    except ScanError as exc:
        raise _die(f"scan failed: {exc}", EXIT_SCAN) from exc
    _emit(result, fmt, output, fail_on)


@app.command()
def analyze(
    file: Annotated[Path, typer.Argument(help="File with raw response headers ('-' for stdin)")],
    url: Annotated[str, typer.Option(help="URL the headers came from (decides HTTPS rules)")],
    profile: ProfileOpt = None,
    profile_file: ProfileFileOpt = None,
    fmt: Format = "text",
    output: Output = None,
    fail_on: FailOn = "high",
    ignore: Ignore = None,
) -> None:
    """Analyse saved headers offline (no network access)."""
    _check_choice(fmt, list(RENDERERS), "format")
    _check_choice(fail_on, FAIL_CHOICES, "--fail-on")
    resolved_profile, profile_source = _resolve_profile(profile, profile_file)
    ignored = _validated_ignore(ignore)
    try:
        text = sys.stdin.read() if str(file) == "-" else file.read_text(encoding="utf-8")
    except OSError as exc:
        raise _die(f"cannot read {file}: {exc}", EXIT_USAGE) from exc
    snapshot = parse_raw_headers(text, url)
    result = run_analysis(snapshot, target=url, profile=resolved_profile, ignore=ignored)
    result.profile_source = profile_source
    _emit(result, fmt, output, fail_on)


@app.command()
def rules(category: Annotated[str | None, typer.Option(help="Filter by category")] = None) -> None:
    """List all rules."""
    for rule in sorted(load_rules().values(), key=lambda r: (r.category, r.id)):
        if category and rule.category != category:
            continue
        typer.echo(f"{rule.id:34} {rule.severity.value:7} {rule.category:22} {rule.title}")


@app.command()
def explain(rule_id: Annotated[str, typer.Argument()]) -> None:
    """Show the rationale, impact, fix and references for one rule."""
    try:
        rule = get_rule(rule_id.upper())
    except KeyError as exc:
        raise _die(str(exc), EXIT_USAGE) from exc
    typer.echo(
        f"{rule.id}: {rule.title}\nSeverity: {rule.severity.value}  "
        f"Confidence: {rule.confidence.value}  Category: {rule.category}\n"
    )
    typer.echo(
        f"Why it matters: {rule.rationale}\n\nImpact: {rule.impact}\n\nFix: {rule.recommendation}"
    )
    for framework, snippet in rule.fixes.items():
        typer.echo(f"\n[{framework}]\n{snippet.rstrip()}")
    if rule.references:
        typer.echo("\nReferences:\n  " + "\n  ".join(rule.references))


@app.command()
def profiles() -> None:
    """List policy profiles."""
    for prof in PROFILES.values():
        typer.echo(f"{prof.name:10} {prof.description}")


server_cli.register(app)


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)
