"""Controlled HTTP collection: revalidated redirects, IP pinning, no cookies, headers only.

All requests of one scan go through a ScanSession, which enforces the scope, the request budget
and the delay between requests in one place, so no later feature can bypass them.
"""

from __future__ import annotations

import http.cookiejar
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from security_headers_analyzer import __version__
from security_headers_analyzer.collector.errors import (
    BudgetExceeded,
    NetworkError,
    OutOfScope,
    ScanError,
)
from security_headers_analyzer.collector.scope import Scope
from security_headers_analyzer.collector.url_validator import (
    Resolver,
    UnsafeTargetError,
    ValidatedTarget,
    default_resolver,
    validate_url,
)
from security_headers_analyzer.models import ResponseSnapshot

__all__ = [
    "BudgetExceeded",
    "FetchOptions",
    "NetworkError",
    "OutOfScope",
    "ScanError",
    "ScanSession",
    "fetch",
    "fetch_once",
]

REDIRECT_CODES = {301, 302, 303, 307, 308}
USER_AGENT = (
    f"security-headers-analyzer/{__version__} "
    "(authorized security configuration assessment; read-only)"
)


@dataclass
class FetchOptions:
    timeout: float = 10.0  # for each single wait on the network
    connect_timeout: float = 5.0
    total_timeout: float | None = None  # for a whole request; three times `timeout` if not set
    max_redirects: int = 5
    allow_private: bool = False
    insecure: bool = False
    ca_bundle: str | None = None  # extra trusted CA file, e.g. an internal CA
    resolver: Resolver = field(default=default_resolver)
    max_requests: int = 20  # hard cap per scan; every redirect hop counts
    delay: float = 0.0  # minimum seconds between requests to the same host
    scope: Scope | None = None  # when set, every hop must match an entry
    clock: Callable[[], float] = field(default=time.monotonic)  # injectable for tests
    sleep: Callable[[float], None] = field(default=time.sleep)  # injectable for tests


class _Deadline:
    """Ends a request that takes too long as a whole.

    httpx limits each single wait only, so a site that sends one byte now and then could hold a
    scan, and with it a worker, for ever. Shutting the socket down wakes the waiting thread.
    """

    def __init__(self, opts: FetchOptions) -> None:
        self.seconds = opts.timeout * 3 if opts.total_timeout is None else opts.total_timeout
        self.passed = False
        self._socket: socket.socket | None = None
        self._lock = threading.Lock()
        self._timer = threading.Timer(self.seconds, self._cut)
        self._timer.daemon = True

    def __enter__(self) -> _Deadline:
        self._timer.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._timer.cancel()

    def trace(self, event: str, info: dict) -> None:
        """httpx calls this for every step, which is how the socket of a connection is found."""
        if event in ("connection.connect_tcp.complete", "connection.start_tls.complete"):
            with self._lock:
                self._socket = info["return_value"].get_extra_info("socket")
                if self.passed:
                    self._shut_down()

    def _cut(self) -> None:
        with self._lock:
            self.passed = True
            self._shut_down()

    def _shut_down(self) -> None:
        if self._socket is not None:
            try:
                # the plain method: the one of SSLSocket would change state that is in use
                socket.socket.shutdown(self._socket, socket.SHUT_RDWR)
            except OSError:
                pass  # already closed


def _snapshot(url: str, response: httpx.Response, chain: list[str]) -> ResponseSnapshot:
    headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in response.headers.raw]
    return ResponseSnapshot(
        url=url, status_code=response.status_code, headers=headers, redirect_chain=list(chain)
    )


def _tls_verify(opts: FetchOptions) -> ssl.SSLContext | bool:
    if opts.insecure:
        return False
    if opts.ca_bundle:
        return ssl.create_default_context(cafile=opts.ca_bundle)
    return True


def _build_client(opts: FetchOptions) -> httpx.Client:
    # An empty allowed_domains list makes the jar refuse every cookie, so nothing we receive
    # is ever sent back (to the same host or to a redirect target).
    jar = http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
    return httpx.Client(
        follow_redirects=False,
        trust_env=False,  # ignore proxy environment variables; they would bypass IP pinning
        verify=_tls_verify(opts),
        cookies=httpx.Cookies(jar),
        timeout=httpx.Timeout(opts.timeout, connect=opts.connect_timeout),
        limits=httpx.Limits(max_keepalive_connections=0),  # _Deadline has to see each connection
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
    )


def _request_headers_only(
    client: httpx.Client, target: ValidatedTarget, chain: list[str], deadline: _Deadline
) -> ResponseSnapshot:
    last_error: Exception | None = None
    for ip in target.ips[:3]:
        if deadline.passed:
            break
        extensions: dict = {"trace": deadline.trace}
        if target.scheme == "https":
            extensions["sni_hostname"] = target.host
        try:
            with client.stream(
                "GET",
                target.pinned_url(ip),
                headers={"Host": target.host_header},
                extensions=extensions,
            ) as response:
                # Body is intentionally never read: headers are all we assess.
                return _snapshot(target.url, response, chain)
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            last_error = exc
            continue
        except httpx.HTTPError as exc:
            if deadline.passed:
                break
            raise NetworkError(f"request to {target.url} failed: {exc}") from exc
    if deadline.passed:
        raise NetworkError(f"request to {target.url} took longer than {deadline.seconds:g} seconds")
    raise NetworkError(f"could not connect to {target.url}: {last_error}")


class ScanSession:
    """All requests of one scan: one client, one budget, one scope, one pacing policy."""

    def __init__(self, opts: FetchOptions | None = None) -> None:
        self.opts = opts or FetchOptions()
        self.requests_made = 0
        self._last_request: dict[str, float] = {}
        self._client: httpx.Client | None = None

    def __enter__(self) -> ScanSession:
        self._client = _build_client(self.opts)
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    # ---- guards every request must pass -------------------------------------------------
    def _validated(self, url: str, *, redirect: bool = False) -> ValidatedTarget:
        try:
            target = validate_url(
                url, allow_private=self.opts.allow_private, resolver=self.opts.resolver
            )
        except UnsafeTargetError as exc:
            kind = "redirect refused" if redirect else "target refused"
            raise ScanError(f"{kind}: {exc}") from exc
        scope = self.opts.scope
        if scope is not None and scope.match(target.host) is None:
            kind = "redirect" if redirect else "target"
            raise OutOfScope(
                f"{kind} refused: {target.host} is outside the authorised scope "
                f"({', '.join(scope.hosts())})"
            )
        return target

    def _before_request(self, target: ValidatedTarget) -> None:
        if self.requests_made >= self.opts.max_requests:
            raise BudgetExceeded(
                f"request budget exceeded (max {self.opts.max_requests} requests per scan)"
            )
        last = self._last_request.get(target.host)
        if self.opts.delay > 0 and last is not None:
            wait = self.opts.delay - (self.opts.clock() - last)
            if wait > 0:
                self.opts.sleep(wait)
        self.requests_made += 1
        self._last_request[target.host] = self.opts.clock()

    def _send(self, target: ValidatedTarget, chain: list[str]) -> ResponseSnapshot:
        if self._client is None:
            raise RuntimeError("ScanSession must be used as a context manager")
        self._before_request(target)
        with _Deadline(self.opts) as deadline:
            return _request_headers_only(self._client, target, chain, deadline)

    # ---- public API ---------------------------------------------------------------------
    def fetch(self, url: str) -> ResponseSnapshot:
        """Fetch headers, following and re-validating up to max_redirects redirects."""
        chain: list[str] = []
        target = self._validated(url)
        for _hop in range(self.opts.max_redirects + 1):
            snapshot = self._send(target, chain)
            location = snapshot.get("location")
            if snapshot.status_code in REDIRECT_CODES and location:
                chain.append(f"{snapshot.status_code} {target.url} -> {location}")
                target = self._validated(urljoin(target.url, location), redirect=True)
                continue
            return snapshot
        raise ScanError(f"too many redirects (limit {self.opts.max_redirects})")

    def fetch_once(self, url: str) -> ResponseSnapshot:
        """One validated, IP-pinned request. Redirects are returned, never followed."""
        return self._send(self._validated(url), [])


def fetch(url: str, opts: FetchOptions | None = None) -> ResponseSnapshot:
    with ScanSession(opts) as session:
        return session.fetch(url)


def fetch_once(url: str, opts: FetchOptions | None = None) -> ResponseSnapshot:
    with ScanSession(opts) as session:
        return session.fetch_once(url)
