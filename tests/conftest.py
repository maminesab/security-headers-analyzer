from __future__ import annotations

import http.server
import secrets
import threading

import pytest

from security_headers_analyzer.models import ResponseSnapshot


def make_snapshot(
    headers: dict[str, str | list[str]] | None = None,
    *,
    url: str = "https://example.test/",
    status: int = 200,
    content_type: str | None = "text/html; charset=utf-8",
) -> ResponseSnapshot:
    pairs: list[tuple[str, str]] = []
    if content_type:
        pairs.append(("Content-Type", content_type))
    for name, value in (headers or {}).items():
        for v in value if isinstance(value, list) else [value]:
            pairs.append((name, v))
    return ResponseSnapshot(url=url, status_code=status, headers=pairs)


@pytest.fixture
def snap():
    return make_snapshot


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence test output
        pass

    def do_GET(self):  # noqa: N802
        path = self.path
        status = 404 if path.startswith(("/sha-probe-", "/missing")) else 200
        self.send_response(status)
        self.send_header("Content-Type", "application/json" if path == "/json" else "text/html")
        self.send_header("X-Seen-Host", self.headers.get("Host", ""))
        self.send_header("X-Seen-UA", self.headers.get("User-Agent", ""))
        if self.headers.get("Cookie"):
            self.send_header("X-Saw-Cookie", self.headers["Cookie"])
        if path == "/cookie":
            self.send_header("Set-Cookie", "sessionid=abc; Path=/")
        secure = {
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
            "Referrer-Policy": "no-referrer",
        }
        if path in ("/consistent-a", "/consistent-b", "/inconsistent", "/"):
            for name, value in secure.items():
                if path == "/inconsistent" and name == "Content-Security-Policy":
                    continue
                self.send_header(name, value)
        if path == "/json":
            pass
        if path == "/nonce-static":
            self.send_header("Content-Security-Policy", "script-src 'nonce-AAAAfixed1234'")
        if path == "/nonce-dynamic":
            self.send_header(
                "Content-Security-Policy", f"script-src 'nonce-{secrets.token_hex(8)}'"
            )
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


class _RedirectingHandler(_Handler):
    def do_GET(self):  # noqa: N802
        redirects = {
            "/redir": "/final",
            "/loop": "/loop",
            "/to-metadata": "http://169.254.169.254/latest/meta-data/",
        }
        if self.path in redirects:
            self.send_response(302)
            self.send_header("Location", redirects[self.path])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        super().do_GET()


@pytest.fixture(scope="session")
def local_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectingHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", server.server_port
    server.shutdown()


@pytest.fixture
def fixture_text():
    import pathlib

    base = pathlib.Path(__file__).parent / "fixtures"
    return lambda name: (base / name).read_text(encoding="utf-8")


@pytest.fixture
def parsed():
    from security_headers_analyzer.collector.raw_headers import parse_raw_headers

    return lambda text, url="https://example.test/": parse_raw_headers(text, url)


# ---- registry fixtures -----------------------------------------------------------------
class FakeClock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, **kwargs):
        from datetime import timedelta

        self.now += timedelta(**kwargs)
        return self.now


@pytest.fixture
def clock():
    from datetime import UTC, datetime

    return FakeClock(datetime(2026, 12, 19, 9, 30, tzinfo=UTC))


TABLES = (
    "targets, schedules, reports, report_results, audit, workers, users, sessions, login_failures"
)


@pytest.fixture(scope="session")
def database():
    """Connection string of an empty, migrated database that belongs to this test run only.

    SHA_TEST_DATABASE_URL names a server where databases may be created (see CONTRIBUTING.md).
    """
    import os
    import secrets as _secrets

    url = os.environ.get("SHA_TEST_DATABASE_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("SHA_TEST_DATABASE_URL must be set in CI: these tests may not be skipped")
        pytest.skip("needs PostgreSQL: set SHA_TEST_DATABASE_URL (see CONTRIBUTING.md)")
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    from security_headers_analyzer.registry.migrate import migrate

    name = f"sha_test_{_secrets.token_hex(6)}"
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    conninfo = make_conninfo(url, dbname=name)
    try:
        migrate(conninfo)
        yield conninfo
    finally:
        with psycopg.connect(url, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture
def store(database):
    from security_headers_analyzer.registry.store import Store

    with Store(database, pool_size=10) as opened:
        with opened.tx() as conn:
            conn.execute(f"TRUNCATE {TABLES} RESTART IDENTITY CASCADE")
        yield opened


@pytest.fixture(autouse=True, scope="session")
def cheap_password_hashes():
    """Real scrypt cost would add minutes to the suite; one test checks the real parameters."""
    try:
        from security_headers_analyzer.registry import accounts
    except ImportError:  # the server extra is not installed
        yield
        return
    real, accounts._N = accounts._N, 2**4
    yield
    accounts._N = real


@pytest.fixture
def old_registry(tmp_path):
    from old_registry import write_old_registry

    return write_old_registry(tmp_path)


@pytest.fixture
def make_env(store, clock):
    """Factory for a full registry stack (store, service, runner, scheduler)."""
    from security_headers_analyzer.registry.accounts import AccountService
    from security_headers_analyzer.registry.runner import ScanRunner
    from security_headers_analyzer.registry.scheduler import Scheduler
    from security_headers_analyzer.registry.service import Capabilities, RegistryService

    class Env:
        pass

    def build(*, scan_fn=None, **caps):
        env = Env()
        env.clock = clock
        env.store = store
        env.service = RegistryService(env.store, Capabilities(**caps), clock=clock)
        env.accounts = AccountService(env.store, clock=clock)
        kwargs = {"scan_fn": scan_fn} if scan_fn else {}
        env.runner = ScanRunner(env.service, clock=clock, **kwargs)
        env.scheduler = Scheduler(env.store, env.runner, clock=clock, tick_seconds=0.05)
        return env

    return build


TARGET_FORM = {
    "name": "Main site",
    "url": "https://app.example.com/",
    "owner": "security@example.com",
    "environment": "production",
    "profile": "web",
    "fail_on": "high",
    "authorised": "on",
    "probe_404": "on",
    "check_http_redirect": "on",
    "max_requests": "20",
    "delay": "0.5",
}


@pytest.fixture
def target_form():
    return dict(TARGET_FORM)
