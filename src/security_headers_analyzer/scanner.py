"""Scan orchestration. All network access goes through a ScanSession (budget, scope, pacing)."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit

from security_headers_analyzer.analyzers.common import Profile
from security_headers_analyzer.analyzers.csp import csp_policies
from security_headers_analyzer.collector.errors import ScanError
from security_headers_analyzer.collector.http_client import FetchOptions, ScanSession
from security_headers_analyzer.engine.analysis import run_analysis
from security_headers_analyzer.models import ResponseSnapshot, RouteInfo, ScanResult

MAX_ROUTES = 10
MAX_ROUTE_LENGTH = 200


class RouteError(ValueError):
    """A --route value is not a safe, same-host path."""


class SessionLike(Protocol):
    requests_made: int

    def fetch(self, url: str) -> ResponseSnapshot: ...
    def fetch_once(self, url: str) -> ResponseSnapshot: ...


def normalise_route(route: str) -> str:
    """Routes are PATHS on the already-validated host; they can never redirect the scanner."""
    if not isinstance(route, str) or not route:
        raise RouteError("route must be a non-empty path such as /login")
    if len(route) > MAX_ROUTE_LENGTH:
        raise RouteError(f"route is longer than {MAX_ROUTE_LENGTH} characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in route):
        raise RouteError(f"route {route!r} contains whitespace or control characters")
    if not route.startswith("/") or route.startswith("//"):
        raise RouteError(f"route {route!r} must start with a single '/' (paths only, no hosts)")
    if "\\" in route or "#" in route:
        raise RouteError(f"route {route!r} must not contain backslashes or fragments")
    parts = urlsplit(route)
    if parts.scheme or parts.netloc:
        raise RouteError(f"route {route!r} must be a path, not a URL")
    return route


def http_probe_url(url: str) -> tuple[str | None, str | None]:
    """Return (probe_url, skip_reason) for the plain-HTTP redirect probe."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        return None, "target is not HTTPS; HTTP redirect check does not apply"
    if parts.port not in (None, 443):
        return None, "non-standard HTTPS port; the HTTP probe was skipped"
    host = parts.hostname or ""
    literal = f"[{host}]" if ":" in host else host
    return f"http://{literal}/", None


@dataclass
class Collected:
    snapshot: ResponseSnapshot
    second: ResponseSnapshot | None = None
    http_snapshot: ResponseSnapshot | None = None
    http_error: str | None = None
    samples: list[tuple[str, ResponseSnapshot]] = field(default_factory=list)
    route_infos: list[RouteInfo] = field(default_factory=list)


def _route_of(snapshot: ResponseSnapshot) -> str:
    parts = urlsplit(snapshot.url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def collect(
    session: SessionLike,
    url: str,
    *,
    nonce_check: bool = True,
    check_http_redirect: bool = True,
    routes: Sequence[str] = (),
    probe_404: bool = True,
    probe_token: str | None = None,
) -> Collected:
    clean_routes = [normalise_route(r) for r in routes]
    if len(clean_routes) > MAX_ROUTES:
        raise RouteError(f"at most {MAX_ROUTES} routes are allowed")

    snapshot = session.fetch(url)  # a failure here is fatal: there is nothing to assess
    out = Collected(snapshot=snapshot)

    if nonce_check and any(p.nonces() for p in csp_policies(snapshot)):
        try:
            out.second = session.fetch(snapshot.url)
        except ScanError:
            out.second = None  # reported as "not assessed"

    if check_http_redirect:
        probe, reason = http_probe_url(url)
        if probe is None:
            out.http_error = reason
        else:
            try:
                out.http_snapshot = session.fetch_once(probe)
            except ScanError as exc:  # closed port 80 is not a finding
                out.http_error = f"plain-HTTP probe not assessed: {exc}"

    main_route = _route_of(snapshot)
    out.samples.append((main_route, snapshot))
    out.route_infos.append(
        RouteInfo(
            route=main_route,
            url=snapshot.url,
            status_code=snapshot.status_code,
            content_type=snapshot.content_type,
        )
    )
    paths = [r for r in dict.fromkeys(clean_routes) if r != main_route]
    if probe_404:
        paths.append(f"/sha-probe-{probe_token or secrets.token_hex(4)}")
    parts = urlsplit(snapshot.url)
    origin = f"{parts.scheme}://{parts.netloc}"
    for path in paths:
        try:
            snap = session.fetch(origin + path)
        except ScanError as exc:
            out.route_infos.append(RouteInfo(route=path, url=origin + path, error=str(exc)))
            if "budget" in str(exc):
                break
            continue
        out.samples.append((path, snap))
        out.route_infos.append(
            RouteInfo(
                route=path,
                url=snap.url,
                status_code=snap.status_code,
                content_type=snap.content_type,
            )
        )
    return out


def scan_with_session(
    session: SessionLike,
    url: str,
    *,
    profile: Profile | str = "web",
    ignore: frozenset[str] = frozenset(),
    nonce_check: bool = True,
    check_http_redirect: bool = True,
    routes: Sequence[str] = (),
    probe_404: bool = True,
    probe_token: str | None = None,
    scope_entry: dict[str, str] | None = None,
    profile_source: str = "builtin",
) -> ScanResult:
    got = collect(
        session,
        url,
        nonce_check=nonce_check,
        check_http_redirect=check_http_redirect,
        routes=routes,
        probe_404=probe_404,
        probe_token=probe_token,
    )
    result = run_analysis(
        got.snapshot,
        target=url,
        profile=profile,
        second_snapshot=got.second,
        ignore=ignore,
        http_snapshot=got.http_snapshot,
        http_error=got.http_error,
        routes=got.samples,
    )
    result.requests_made = session.requests_made
    result.routes = got.route_infos
    result.scope_entry = scope_entry
    result.profile_source = profile_source
    return result


def run_scan(url: str, opts: FetchOptions | None = None, **kwargs) -> ScanResult:  # noqa: ANN003
    with ScanSession(opts) as session:
        return scan_with_session(session, url, **kwargs)
