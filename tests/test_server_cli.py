"""The server commands, and the health checks against a real server."""

import json

import pytest
from live import PASSWORD, LiveServer, set_database
from typer.testing import CliRunner

from security_headers_analyzer.cli import app
from security_headers_analyzer.registry.accounts import AccountService
from security_headers_analyzer.registry.schedule import utcnow


@pytest.fixture
def run(store, database, monkeypatch):
    set_database(monkeypatch, database)

    def invoke(*args, **kwargs):
        return CliRunner().invoke(app, list(args), **kwargs)

    return invoke


def test_manage_users(run, store):
    add = run("users", "add", "Root", "--role", "admin", "--password-stdin", input=PASSWORD + "\n")
    assert add.exit_code == 0 and "root (admin)" in add.output and PASSWORD not in add.output
    accounts = AccountService(store)
    assert accounts.login("root", PASSWORD, "x").user.must_change_password is False
    assert run("users", "add", "root", "--password-stdin", input=PASSWORD).exit_code == 2
    assert run("users", "add", "weak", "--password-stdin", input="short").exit_code == 2
    assert run("users", "disable", "root").exit_code == 2  # the last administrator
    assert run("users", "add", "bob", "--password-stdin", input=PASSWORD).exit_code == 0
    assert run("users", "set-role", "bob", "operator").exit_code == 0
    assert run("users", "disable", "bob").exit_code == 0
    listing = run("users", "list").output
    assert "operator" in listing and "disabled" in listing
    assert run("users", "enable", "bob").exit_code == 0
    assert (
        run("users", "set-password", "bob", "--password-stdin", input="a new long one").exit_code
        == 0
    )
    assert accounts.login("bob", "a new long one", "x")
    assert run("users", "enable", "nobody").exit_code == 2


def test_database_commands(run, tmp_path):
    assert "up to date" in run("db", "migrate").output
    assert run("db", "check").exit_code == 0
    missing = run("db", "import-sqlite", str(tmp_path))
    assert missing.exit_code == 2 and "registry.sqlite3" in missing.output


def test_configuration_and_database_errors_are_one_clear_line(run, monkeypatch):
    monkeypatch.setenv("SHA_LOG_FORMAT", "xml")
    bad = run("worker")
    assert bad.exit_code == 2 and "SHA_LOG_FORMAT" in bad.output
    monkeypatch.delenv("SHA_LOG_FORMAT")
    monkeypatch.setenv("SHA_DB_PORT", "1")
    down = run("db", "migrate")
    assert down.exit_code == 3 and "Traceback" not in down.output


def test_server_commands_explain_the_missing_extra(monkeypatch):
    monkeypatch.setattr("importlib.util.find_spec", lambda name: None)
    result = CliRunner().invoke(app, ["web"])
    assert result.exit_code == 2 and "[server]" in result.output


def test_health_checks(run, store, monkeypatch):
    assert run("healthcheck", "worker").exit_code == 3
    assert run("healthcheck", "nonsense").exit_code == 2
    with LiveServer(store, scan_fn=lambda *a, **k: None) as live:
        monkeypatch.setenv("SHA_PORT", str(live.port))
        assert run("healthcheck", "web").exit_code == 0
        assert run("healthcheck", "worker").exit_code == 0
        for path in ("/healthz", "/readyz"):
            response, body = live.send("GET", path, Host="10.0.0.1")
            assert response.status == 200 and body == b"ok"
        with store.tx() as conn:
            conn.execute("UPDATE schema_migrations SET checksum = 'x' || checksum")
        try:
            assert live.send("GET", "/healthz")[0].status == 200
            assert live.send("GET", "/readyz")[0].status == 503
            assert run("healthcheck", "web").exit_code == 3
        finally:
            with store.tx() as conn:
                conn.execute("UPDATE schema_migrations SET checksum = substr(checksum, 2)")
    assert run("healthcheck", "web").exit_code == 3


def test_requests_are_logged_without_secrets(store, caplog):
    caplog.set_level("INFO")
    with LiveServer(store, scan_fn=lambda *a, **k: None) as live:
        assert live.sign_in("not the password").status == 401
        assert live.sign_in().status == 303
        response, _ = live.send("GET", "/reports?q=private-search")
    record = [r for r in caplog.records if getattr(r, "path", "") == "/reports"][-1]
    assert (record.user, record.status) == ("admin", 200)
    assert record.request_id == response.getheader("X-Request-ID")
    dump = json.dumps([vars(r) for r in caplog.records], default=str)
    assert PASSWORD not in dump and "not the password" not in dump
    assert "private-search" not in dump and live.cookies["sha-session"] not in dump


def test_forwarded_addresses_need_a_trusted_proxy(store):
    def failed_from(live):
        live.send("GET", "/login")
        body = f"username=x&password=y&csrf_token={live.cookies['sha-login']}"
        live.send(
            "POST",
            "/login",
            body,
            Content_Type="application/x-www-form-urlencoded",
            X_Forwarded_For="203.0.113.7",
        )
        with store.tx() as conn:
            row = conn.execute("SELECT address FROM login_failures ORDER BY id DESC").fetchone()
        return row["address"]

    with LiveServer(store, scan_fn=lambda *a, **k: None) as live:
        assert failed_from(live) == "127.0.0.1"  # anyone can send this header
    with store.tx() as conn:
        conn.execute("DELETE FROM users")
    with LiveServer(store, scan_fn=lambda *a, **k: None, trusted_proxy="127.0.0.1") as live:
        assert failed_from(live) == "203.0.113.7"


def test_worker_sign_off(store):
    with LiveServer(store, scan_fn=lambda *a, **k: None):
        pass
    assert store.live_workers(utcnow()) == []
