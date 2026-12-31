import pytest

from security_headers_analyzer.collector.errors import BudgetExceeded, NetworkError, ScanError
from security_headers_analyzer.collector.http_client import FetchOptions, ScanSession
from security_headers_analyzer.models import Status
from security_headers_analyzer.scanner import (
    MAX_ROUTES,
    RouteError,
    collect,
    http_probe_url,
    normalise_route,
    scan_with_session,
)


@pytest.mark.parametrize("route", ["/", "/login", "/a/b?c=d", "/api/v1/health", "/@user"])
def test_valid_routes(route):
    assert normalise_route(route) == route


@pytest.mark.parametrize(
    "route",
    [
        "",
        "login",
        "http://evil.test/",
        "https://evil.test",
        "//evil.test",
        "//evil.test/x",
        "/a b",
        "/a\tb",
        "/a\nb",
        "/\\evil.test",
        "/x#frag",
        "/" + "a" * 300,
        "\x00",
        "ftp://x",
    ],
)
def test_invalid_routes_are_rejected(route):
    with pytest.raises(RouteError):
        normalise_route(route)


def test_http_probe_url():
    assert http_probe_url("https://example.test/path?q=1")[0] == "http://example.test/"
    assert http_probe_url("https://example.test:443/")[0] == "http://example.test/"
    assert http_probe_url("https://[2001:db8::1]/")[0] == "http://[2001:db8::1]/"
    url, reason = http_probe_url("http://example.test/")
    assert url is None and "not HTTPS" in reason
    url, reason = http_probe_url("https://example.test:8443/")
    assert url is None and "non-standard" in reason


class FakeSession:
    """Duck-typed stand-in for ScanSession with scripted responses."""

    def __init__(self, responses):
        self.responses = responses
        self.calls: list[tuple[str, str]] = []
        self.requests_made = 0

    def _get(self, kind, url):
        self.calls.append((kind, url))
        self.requests_made += 1
        value = self.responses[url]
        if isinstance(value, Exception):
            raise value
        return value

    def fetch(self, url):
        return self._get("fetch", url)

    def fetch_once(self, url):
        return self._get("once", url)


def test_collect_order_probe_and_routes(snap):
    main = snap({"X-Content-Type-Options": "nosniff"}, url="https://example.test/home")
    http_resp = snap({"Location": "https://example.test/"}, url="http://example.test/", status=301)
    fake = FakeSession(
        {
            "https://example.test/start": main,
            "http://example.test/": http_resp,
            "https://example.test/login": snap({}, url="https://example.test/login"),
            "https://example.test/sha-probe-abc12345": snap(
                {}, status=404, url="https://example.test/sha-probe-abc12345"
            ),
        }
    )
    got = collect(
        fake,
        "https://example.test/start",
        routes=["/login", "/login", "/home"],
        probe_token="abc12345",
    )
    assert [c for c in fake.calls] == [
        ("fetch", "https://example.test/start"),
        ("once", "http://example.test/"),
        ("fetch", "https://example.test/login"),
        ("fetch", "https://example.test/sha-probe-abc12345"),
    ]  # "/login" deduplicated, "/home" skipped because it is the main route
    assert got.http_snapshot is http_resp
    assert [r.route for r in got.route_infos] == ["/home", "/login", "/sha-probe-abc12345"]


def test_probe_failure_is_not_a_scan_failure(snap):
    main = snap({}, url="https://example.test/")
    fake = FakeSession(
        {"https://example.test/": main, "http://example.test/": NetworkError("could not connect")}
    )
    got = collect(fake, "https://example.test/", probe_404=False)
    assert got.http_snapshot is None and "not assessed" in got.http_error


def test_main_fetch_failure_is_fatal(snap):
    fake = FakeSession({"https://example.test/": ScanError("target refused")})
    with pytest.raises(ScanError):
        collect(fake, "https://example.test/")


def test_budget_exhaustion_in_routes_stops_gracefully(snap):
    main = snap({}, url="https://example.test/")
    fake = FakeSession(
        {
            "https://example.test/": main,
            "http://example.test/": BudgetExceeded("request budget exceeded"),
            "https://example.test/a": BudgetExceeded("request budget exceeded (max 3)"),
            "https://example.test/b": snap({}, url="https://example.test/b"),
        }
    )
    got = collect(fake, "https://example.test/", routes=["/a", "/b"], probe_404=False)
    assert got.route_infos[-1].error and "budget" in got.route_infos[-1].error
    assert ("fetch", "https://example.test/b") not in fake.calls  # stopped after the budget error


def test_too_many_routes_is_an_error(snap):
    fake = FakeSession({})
    with pytest.raises(RouteError):
        collect(fake, "http://x.test/", routes=[f"/r{i}" for i in range(MAX_ROUTES + 1)])


def test_nonce_refetch_failure_degrades_to_not_assessed(snap):
    main = snap({"Content-Security-Policy": "script-src 'nonce-abcdef123'"}, url="https://e.test/")

    class Flaky(FakeSession):
        def fetch(self, url):
            self.calls.append(("fetch", url))
            if len([c for c in self.calls if c[0] == "fetch"]) == 1:
                return main
            raise NetworkError("boom")

    fake = Flaky({})
    got = collect(fake, "https://e.test/", check_http_redirect=False, probe_404=False)
    assert got.second is None
    assert [c[0] for c in fake.calls] == ["fetch", "fetch"]


def test_end_to_end_against_local_server_reports_route_inconsistency(local_server):
    base, _ = local_server
    opts = FetchOptions(allow_private=True)
    with ScanSession(opts) as session:
        result = scan_with_session(
            session,
            base + "/consistent-a",
            routes=["/consistent-b", "/inconsistent"],
            probe_token="deadbeef",
        )
    failing = [f for f in result.failures() if f.rule_id == "ROUTE_HEADER_INCONSISTENT"]
    csp = next(f for f in failing if f.evidence["control"] == "Content-Security-Policy")
    assert "/inconsistent" in csp.evidence["missing_on"]
    assert "/consistent-a" in csp.evidence["present_on"]
    assert result.requests_made == 4  # main + 2 routes + 404 probe (http target: no redirect probe)
    assert [r.route for r in result.routes] == [
        "/consistent-a",
        "/consistent-b",
        "/inconsistent",
        "/sha-probe-deadbeef",
    ]
    probe = next(r for r in result.routes if r.route.startswith("/sha-probe-"))
    assert probe.status_code == 404
    http_states = {f.rule_id: f.status for f in result.findings if f.rule_id.startswith("HTTP_")}
    assert set(http_states.values()) == {Status.NOT_ASSESSED}


def test_a_route_that_redirects_to_a_blocked_address_is_recorded_not_followed(local_server):
    base, _ = local_server
    with ScanSession(FetchOptions(allow_private=True)) as session:
        result = scan_with_session(
            session, base + "/consistent-a", routes=["/to-metadata"], probe_404=False
        )
    bad = next(r for r in result.routes if r.route == "/to-metadata")
    assert bad.error and "redirect refused" in bad.error and bad.status_code is None


def test_budget_is_shared_by_all_features_of_a_scan(local_server):
    base, _ = local_server
    with ScanSession(FetchOptions(allow_private=True, max_requests=2)) as session:
        result = scan_with_session(
            session,
            base + "/consistent-a",
            routes=["/consistent-b", "/inconsistent"],
            probe_404=False,
        )
    assert result.requests_made == 2
    assert any(r.error and "budget" in r.error for r in result.routes)
