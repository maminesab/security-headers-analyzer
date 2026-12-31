"""ScanSession: budget, pacing, scope enforcement and fetch_once, all inside the collector."""

import pytest

from security_headers_analyzer.collector.errors import BudgetExceeded, OutOfScope, ScanError
from security_headers_analyzer.collector.http_client import FetchOptions, ScanSession, fetch_once
from security_headers_analyzer.collector.scope import Scope, ScopeEntry


class FakeClock:
    def __init__(self):
        self.now = 100.0
        self.sleeps: list[float] = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(round(seconds, 3))
        self.now += seconds


def opts(**kw):
    return FetchOptions(allow_private=True, **kw)


def test_fetch_once_does_not_follow_redirects(local_server):
    base, _ = local_server
    snap = fetch_once(f"{base}/redir", opts())
    assert snap.status_code == 302 and snap.get("location") == "/final"


def test_fetch_once_still_refuses_private_targets_by_default(local_server):
    base, _ = local_server
    with pytest.raises(ScanError, match="target refused"):
        fetch_once(base + "/")


def test_budget_is_enforced_across_requests_of_one_session(local_server):
    base, _ = local_server
    with ScanSession(opts(max_requests=2)) as session:
        session.fetch(base + "/")
        session.fetch(base + "/")
        assert session.requests_made == 2
        with pytest.raises(BudgetExceeded, match="request budget exceeded"):
            session.fetch(base + "/")


def test_every_redirect_hop_counts_against_the_budget(local_server):
    base, _ = local_server
    with ScanSession(opts(max_requests=1)) as session, pytest.raises(BudgetExceeded):
        session.fetch(f"{base}/redir")  # hop 1 is the 302, hop 2 would be /final
    with ScanSession(opts(max_requests=2)) as session:
        assert session.fetch(f"{base}/redir").url.endswith("/final")
        assert session.requests_made == 2


def test_delay_uses_injected_sleep_and_clock(local_server):
    base, _ = local_server
    clock = FakeClock()
    with ScanSession(opts(delay=2.0, clock=clock, sleep=clock.sleep)) as session:
        session.fetch(base + "/")
        session.fetch(base + "/")
        clock.now += 0.5  # half a second passes before the third request
        session.fetch(base + "/")
    assert clock.sleeps == [2.0, 1.5]


def test_no_delay_by_default(local_server):
    base, _ = local_server
    clock = FakeClock()
    with ScanSession(opts(clock=clock, sleep=clock.sleep)) as session:
        session.fetch(base + "/")
        session.fetch(base + "/")
    assert clock.sleeps == []


def scope_for(*hosts):
    return Scope(targets=[ScopeEntry(host=h, owner="sec@example.com") for h in hosts])


def test_scope_allows_listed_host_and_pins_connection(local_server):
    _, port = local_server
    resolver = lambda host, p: ["127.0.0.1"]  # noqa: E731
    o = opts(scope=scope_for("good.test"), resolver=resolver)
    with ScanSession(o) as session:
        assert session.fetch(f"http://good.test:{port}/").status_code == 200


def test_scope_refuses_unlisted_initial_target(local_server):
    base, _ = local_server
    with ScanSession(opts(scope=scope_for("other.test"))) as session, pytest.raises(OutOfScope):
        session.fetch(base + "/")


def test_scope_is_enforced_on_redirect_hops(local_server):
    _, port = local_server
    resolver = lambda host, p: ["127.0.0.1"]  # noqa: E731
    # /redir stays on the same host (allowed); /to-metadata would leave scope AND is blocked
    o = opts(scope=scope_for("good.test"), resolver=resolver)
    with ScanSession(o) as session:
        assert session.fetch(f"http://good.test:{port}/redir").url.endswith("/final")
    with ScanSession(o) as session, pytest.raises(ScanError, match="redirect refused"):
        session.fetch(f"http://good.test:{port}/to-metadata")


def test_redirect_to_host_outside_scope_is_refused(local_server, monkeypatch):
    """Same-IP, different hostname: allowed by SSRF rules but outside the scope."""
    _, port = local_server
    resolver = lambda host, p: ["127.0.0.1"]  # noqa: E731
    o = opts(scope=scope_for("good.test"), resolver=resolver)
    with ScanSession(o) as session:
        target = session._validated(f"http://good.test:{port}/")
        assert target.host == "good.test"
        with pytest.raises(OutOfScope, match="outside the authorised scope"):
            session._validated(f"http://evil.test:{port}/", redirect=True)


def test_session_requires_context_manager():
    session = ScanSession(opts())
    with pytest.raises(RuntimeError):
        session.fetch_once("http://93.184.216.34/")
