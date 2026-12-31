"""One test per weakness found in the v0.3.0 security audit (docs/SECURITY_AUDIT.md)."""

import ipaddress
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from security_headers_analyzer.collector.errors import NetworkError
from security_headers_analyzer.collector.http_client import FetchOptions, _Deadline, fetch
from security_headers_analyzer.collector.url_validator import blocked_reason

PW = "correct horse battery"


@pytest.fixture
def env(make_env, target_form, monkeypatch):
    monkeypatch.setattr(
        "socket.getaddrinfo", lambda host, port, *a, **k: [(2, 1, 6, "", ("93.184.216.34", port))]
    )
    env = make_env()
    env.accounts.create_user("anna", PW, "admin", actor="test", must_change=False)
    env.accounts.create_user("vera", PW, "viewer", actor="test", must_change=False)
    env.service.create_target(target_form, "anna")
    return env


# ------------------------------------------------------------ A1: a site that never stops answering
@pytest.fixture(params=["header bytes", "interim responses"])
def dripping_site(request):
    """Sends something just often enough that no single read ever times out."""
    piece = b"a" if request.param == "header bytes" else b"HTTP/1.1 103 Early Hints\r\n\r\n"
    stop = threading.Event()
    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        try:
            conn, _ = server.accept()
            with conn:
                conn.recv(65536)
                if request.param == "header bytes":
                    conn.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
                while not stop.wait(0.05):
                    conn.sendall(piece)
        except OSError:
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.getsockname()[1]}/"
    stop.set()
    server.close()
    thread.join(5)


def test_a_dripping_site_cannot_hold_a_worker(dripping_site):
    opts = FetchOptions(allow_private=True)
    opts.total_timeout = 0.5
    done = []

    def scan():
        with pytest.raises(NetworkError, match="longer than"):
            fetch(dripping_site, opts)
        done.append(True)

    thread = threading.Thread(target=scan, daemon=True)
    thread.start()
    thread.join(5)
    assert done, "still waiting for the site"


def test_the_total_time_is_limited_by_default():
    with _Deadline(FetchOptions()) as deadline:
        assert 0 < deadline.seconds <= 60


# --------------------------------------------------------------------------- A2: metadata addresses
@pytest.mark.parametrize(
    "ip",
    [
        "100.100.100.200",
        "168.63.129.16",
        "192.0.0.192",
        "fd00:ec2::254",
        "fd20:ce::254",
        "::ffff:168.63.129.16",
    ],
)
@pytest.mark.parametrize("allow_private", [True, False])
def test_metadata_services_outside_link_local_are_blocked(ip, allow_private):
    assert blocked_reason(ipaddress.ip_address(ip), allow_private=allow_private)


# ------------------------------------------------------------------------- A3: password reset race
def test_a_login_with_the_old_password_does_not_survive_a_reset(env, monkeypatch):
    from security_headers_analyzer.registry import accounts as acc

    real = acc.verify_password

    def slow_verify(password, stored):
        ok = real(password, stored)
        env.accounts.reset_password("vera", "a brand new secret", actor="anna")
        return ok

    monkeypatch.setattr(acc, "verify_password", slow_verify)
    with pytest.raises(acc.LoginRefused):
        env.accounts.login("vera", PW, "192.0.2.1")
    with env.store.tx() as conn:
        assert conn.execute("SELECT count(*) AS n FROM sessions").fetchone()["n"] == 0


def test_an_old_session_cannot_overwrite_a_reset(env, monkeypatch):
    from security_headers_analyzer.registry import accounts as acc
    from security_headers_analyzer.registry.service import FormError

    session = env.accounts.login("vera", PW, "192.0.2.1")
    real = acc.verify_password

    def slow_verify(password, stored):
        ok = real(password, stored)
        env.accounts.reset_password("vera", "a brand new secret", actor="anna")
        return ok

    monkeypatch.setattr(acc, "verify_password", slow_verify)
    with pytest.raises(FormError):
        env.accounts.change_own_password(session, PW, "attackers choice", "attackers choice")
    monkeypatch.setattr(acc, "verify_password", real)
    assert env.accounts.login("vera", "a brand new secret", "192.0.2.1")


# ---------------------------------------------------------------------------- A4: guessing passwords
def test_an_ipv6_network_counts_as_one_address(env):
    from security_headers_analyzer.registry.accounts import LoginRefused

    outcomes = []
    for i in range(12):
        with pytest.raises(LoginRefused) as caught:
            env.accounts.login("vera", "wrong", f"2001:db8:1:2::{i:x}")
        outcomes.append(caught.value.throttled)
    assert outcomes[5:] == [True] * 7


def test_the_current_password_cannot_be_guessed_from_a_stolen_session(env):
    from security_headers_analyzer.registry.service import FormError

    session = env.accounts.login("vera", PW, "192.0.2.1")
    for _ in range(5):
        with pytest.raises(FormError):
            env.accounts.change_own_password(session, "wrong", "another secret", "another secret")
    with pytest.raises(FormError, match="Too many"):
        env.accounts.change_own_password(session, PW, "another secret", "another secret")


def test_parallel_guesses_do_not_slip_past_the_limit(env, monkeypatch):
    from security_headers_analyzer.registry import accounts as acc

    tried = []

    def slow_verify(password, stored):
        tried.append(1)
        time.sleep(0.2)
        return False

    monkeypatch.setattr(acc, "verify_password", slow_verify)

    def guess(_):
        with pytest.raises(acc.LoginRefused):
            env.accounts.login("vera", "wrong", "192.0.2.1")

    with ThreadPoolExecutor(9) as pool:
        list(pool.map(guess, range(18)))
    assert len(tried) <= acc.MAX_PER_USER_AND_ADDRESS


# ------------------------------------------------------------------------------- A5: complete audit
@pytest.mark.parametrize(
    "action",
    ["create_target", "update", "archive", "run", "schedule", "user", "role", "disable", "reset"],
)
def test_nothing_happens_without_an_audit_entry(env, target_form, monkeypatch, action):
    """If the audit entry cannot be written, the change itself must not stay either."""
    schedule = {"when": "daily", "time_of_day": "07:30"}
    actions = {
        "create_target": lambda: env.service.create_target({**target_form, "name": "New"}, "anna"),
        "update": lambda: env.service.update_target(
            "T0001", {**target_form, "name": "New"}, "anna"
        ),
        "archive": lambda: env.service.archive_target("T0001", True, "anna"),
        "run": lambda: env.service.run_now("T0001", "anna"),
        "schedule": lambda: env.service.create_schedule("T0001", schedule, "anna"),
        "user": lambda: env.accounts.create_user("evil", PW, "admin", actor="anna"),
        "role": lambda: env.accounts.set_role("vera", "admin", actor="anna"),
        "disable": lambda: env.accounts.set_disabled("vera", True, actor="anna"),
        "reset": lambda: env.accounts.reset_password("vera", "a brand new secret", actor="anna"),
    }

    def state():
        with env.store.tx() as conn:
            return [
                conn.execute(f"SELECT * FROM {table} ORDER BY id").fetchall()
                for table in ("targets", "schedules", "reports", "users")
            ]

    def broken(**kwargs):
        raise RuntimeError("audit storage is full")

    before = state()
    monkeypatch.setattr(env.store, "audit", broken)
    with pytest.raises(RuntimeError):
        actions[action]()
    assert state() == before


# --------------------------------------------------------------------------- A6: flooding the queue
def test_scan_now_cannot_pile_up_scans_of_one_target(env):
    from security_headers_analyzer.webapp.app import Request, WebApp

    env.accounts.set_role("vera", "operator", actor="anna")
    session = env.accounts.login("vera", PW, "192.0.2.1")
    app = WebApp(env.service, env.accounts, allowed_hosts=frozenset({"h"}))

    def post(path, **form):
        return app.handle(
            Request(
                "POST",
                path,
                {},
                {k: [v] for k, v in {**form, "csrf_token": session.csrf_token}.items()},
                {"host": "h", "cookie": f"sha-session={session.token}"},
            )
        )

    def click(i):
        if i % 2:
            return post("/schedules", target="T0001", when="now")
        return post("/targets/T0001/run")

    with ThreadPoolExecutor(8) as pool:
        statuses = {r.status for r in pool.map(click, range(16))}
    assert env.store.list_reports()[1] == 1
    assert statuses <= {303, 422}
