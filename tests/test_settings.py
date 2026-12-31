"""Configuration from the environment, and log output."""

import json
import logging
import sys

import pytest

from security_headers_analyzer.logs import JsonFormatter, TextFormatter
from security_headers_analyzer.settings import Settings, SettingsError


def test_defaults_are_safe():
    s = Settings.from_env({})
    assert s.listen_host == "127.0.0.1" and not s.allow_private_targets
    assert not s.trusted_proxy and not s.allow_insecure_http


def test_values_are_read_and_empty_ones_ignored():
    s = Settings.from_env(
        {"SHA_PORT": "9000", "SHA_ALLOW_PRIVATE_TARGETS": "true", "SHA_TIMEZONE": "", "OTHER": "x"},
        max_targets=7,
        timezone=None,
    )
    assert (s.port, s.allow_private_targets, s.timezone, s.max_targets) == (9000, True, "UTC", 7)


@pytest.mark.parametrize("env,mention", [
    ({"SHA_PORT": "99999"}, "SHA_PORT"), ({"SHA_PORT": "x"}, "SHA_PORT"),
    ({"SHA_TIMEZONE": "Mars/Base"}, "SHA_TIMEZONE"), ({"SHA_LOG_LEVEL": "loud"}, "SHA_LOG_LEVEL"),
    ({"SHA_ALLOW_PRIVATE_TARGETS": "maybe"}, "SHA_ALLOW_PRIVATE_TARGETS"),
    ({"SHA_DB_SSLMODE": "off"}, "SHA_DB_SSLMODE"),
    ({"SHA_PUBLIC_URL": "headers.example.com"}, "SHA_PUBLIC_URL"),
    ({"SHA_PUBLIC_URL": "https://headers.example.com/app"}, "path"),
    ({"SHA_PUBLIC_URL": "http://headers.example.com"}, "https"),
    ({"SHA_PUBLIC_URL": "http://192.168.1.5:8080"}, "https"),
])  # fmt: skip
def test_mistakes_are_named(env, mention):
    with pytest.raises(SettingsError, match=mention):
        Settings.from_env(env)


def test_secrets_come_from_files_and_never_show_up(tmp_path):
    file = tmp_path / "password"
    file.write_text("hunter2 'quoted'\n", "utf-8")
    s = Settings.from_env({"SHA_DB_PASSWORD_FILE": str(file)})
    assert s.db_password.get_secret_value() == "hunter2 'quoted'"
    assert "hunter2" not in repr(s) and "hunter2" not in s.model_dump_json()
    with pytest.raises(SettingsError, match="not both"):
        Settings.from_env({"SHA_DB_PASSWORD_FILE": str(file), "SHA_DB_PASSWORD": "x"})
    with pytest.raises(SettingsError, match="SHA_DB_PASSWORD_FILE"):
        Settings.from_env({"SHA_DB_PASSWORD_FILE": str(tmp_path / "missing")})
    file.write_text("\n")
    with pytest.raises(SettingsError, match="empty"):
        Settings.from_env({"SHA_DB_PASSWORD_FILE": str(file)})


def test_connection_string_is_escaped():
    conninfo = pytest.importorskip("psycopg.conninfo")
    s = Settings.from_env({"SHA_DB_PASSWORD": "a b'c\\", "SHA_DB_SSLMODE": "verify-full"})
    values = conninfo.conninfo_to_dict(s.conninfo)
    assert values["password"] == "a b'c\\" and values["sslmode"] == "verify-full"


@pytest.mark.parametrize("url,hosts", [
    ("https://headers.example.com", {"headers.example.com", "headers.example.com:443"}),
    ("https://Headers.example.com:8443/", {"headers.example.com:8443"}),
    ("http://localhost:8080", {"localhost:8080", "127.0.0.1:8080"}),
])  # fmt: skip
def test_allowed_hosts_follow_the_public_url(url, hosts):
    assert Settings.from_env({"SHA_PUBLIC_URL": url}).allowed_hosts == hosts


def _record(message, **extra):
    record = logging.getLogger("t").makeRecord(
        "t", logging.INFO, "f", 1, message, (), None, extra=extra
    )
    return record


def test_log_lines_cannot_be_forged():
    record = _record("request", path="/a\n2026-01-01 INFO forged", status=200)
    text = TextFormatter().format(record)
    assert "\n" not in text and "status=200" in text
    line = JsonFormatter().format(record)
    assert "\n" not in line and json.loads(line)["path"].startswith("/a\n")


def test_exceptions_are_logged_with_their_traceback():
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        record = logging.getLogger("t").makeRecord("t", 40, "f", 1, "bad", (), sys.exc_info())
    entry = json.loads(JsonFormatter().format(record))
    assert entry["level"] == "ERROR" and "RuntimeError: boom" in entry["exception"]
