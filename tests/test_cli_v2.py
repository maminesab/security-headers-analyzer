import json
import pathlib

import pytest
from typer.testing import CliRunner

from security_headers_analyzer.cli import app

runner = CliRunner()
FIX = pathlib.Path(__file__).parent / "fixtures"


def scan(base, *extra, path="/consistent-a"):
    return runner.invoke(
        app, ["scan", base + path, "--authorized", "--allow-private", "--delay", "0", *extra]
    )


def test_scan_with_routes_reports_consistency_and_request_count(local_server):
    base, _ = local_server
    r = scan(
        base,
        "--route",
        "/consistent-b",
        "--route",
        "/inconsistent",
        "-f",
        "json",
        "--fail-on",
        "none",
    )
    assert r.exit_code == 0, r.output
    data = json.loads(r.stdout)
    assert data["requests_made"] == 4 and data["schema_version"] == "1"
    assert [x["route"] for x in data["routes"]][:3] == [
        "/consistent-a",
        "/consistent-b",
        "/inconsistent",
    ]
    assert any(
        f["rule_id"] == "ROUTE_HEADER_INCONSISTENT" and f["status"] == "fail"
        for f in data["findings"]
    )


def test_no_probe_404_reduces_requests(local_server):
    base, _ = local_server
    r = scan(base, "--no-probe-404", "-f", "json", "--fail-on", "none")
    assert json.loads(r.stdout)["requests_made"] == 1


@pytest.mark.parametrize("route", ["http://evil.test/", "//evil.test", "login", "/a b", "/x#y"])
def test_invalid_routes_exit_2_before_any_request(route, local_server):
    base, _ = local_server
    r = scan(base, "--route", route)
    assert r.exit_code == 2


def test_more_than_ten_routes_is_a_usage_error(local_server):
    base, _ = local_server
    args = [x for i in range(11) for x in ("--route", f"/r{i}")]
    assert scan(base, *args).exit_code == 2


def test_max_requests_stops_a_redirect_chain(local_server):
    base, _ = local_server
    r = runner.invoke(
        app,
        [
            "scan",
            base + "/redir",
            "--authorized",
            "--allow-private",
            "--delay",
            "0",
            "--max-requests",
            "1",
        ],
    )
    assert r.exit_code == 3 and "budget" in r.output


@pytest.mark.parametrize(
    "args",
    [["--max-requests", "0"], ["--max-requests", "101"], ["--delay", "-1"], ["--delay", "11"]],
)
def test_out_of_range_budget_options_exit_2(args, local_server):
    base, _ = local_server
    assert scan(base, *args).exit_code == 2


def test_sarif_and_csv_formats_via_cli(tmp_path):
    for fmt, name in (("sarif", "r.sarif"), ("csv", "r.csv")):
        out = tmp_path / name
        r = runner.invoke(
            app,
            [
                "analyze",
                str(FIX / "bad_headers.txt"),
                "--url",
                "https://x.test/",
                "-f",
                fmt,
                "-o",
                str(out),
                "--fail-on",
                "none",
            ],
        )
        assert r.exit_code == 0 and out.read_text()
    assert json.loads((tmp_path / "r.sarif").read_text())["version"] == "2.1.0"


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_profile_file_with_analyze_applies_overrides(tmp_path):
    p = write(tmp_path, "p.yaml", "name: mine\nseverity_overrides: {XCTO_MISSING: critical}\n")
    r = runner.invoke(
        app,
        [
            "analyze",
            str(FIX / "bad_headers.txt"),
            "--url",
            "https://x.test/",
            "--profile-file",
            str(p),
            "-f",
            "json",
            "--fail-on",
            "critical",
        ],
    )
    assert r.exit_code == 1  # the override made a finding critical
    data = json.loads(r.stdout)
    assert data["profile"] == "mine" and data["profile_source"] == "file"


def test_profile_and_profile_file_together_is_a_usage_error(tmp_path):
    p = write(tmp_path, "p.yaml", "name: mine\n")
    r = runner.invoke(
        app,
        [
            "analyze",
            str(FIX / "bad_headers.txt"),
            "--url",
            "https://x.test/",
            "--profile",
            "api",
            "--profile-file",
            str(p),
        ],
    )
    assert r.exit_code == 2 and "not both" in r.output


def test_invalid_profile_file_exits_2_with_message(tmp_path):
    p = write(tmp_path, "p.yaml", "name: mine\nallow_private: true\n")
    r = runner.invoke(
        app,
        [
            "analyze",
            str(FIX / "bad_headers.txt"),
            "--url",
            "https://x.test/",
            "--profile-file",
            str(p),
        ],
    )
    assert r.exit_code == 2 and "allow_private" in r.output


# ----------------------------------------------------------------------------- scope
def scope_file(tmp_path, host="127.0.0.1", profile=None):
    text = f"targets:\n  - host: {host}\n    owner: security@example.com\n    note: lab\n"
    if profile:
        text += f"    profile: {profile}\n"
    return write(tmp_path, "scope.yaml", text)


def test_scope_replaces_authorized_flag_for_hosts_in_scope(local_server, tmp_path):
    base, _ = local_server
    # the scope host must be a valid hostname; the local server is an IP, so use a resolver-free
    # check that an IP target outside scope is refused with exit code 2 and a clear message
    scope = scope_file(tmp_path, host="app.example.com")
    r = runner.invoke(app, ["scan", base + "/", "--scope", str(scope), "--allow-private"])
    assert r.exit_code == 2 and "outside the authorised scope" in r.output
    assert "app.example.com" in r.output


def test_scan_without_authorized_or_scope_is_refused(local_server):
    base, _ = local_server
    r = runner.invoke(app, ["scan", base + "/", "--allow-private"])
    assert r.exit_code == 2 and "--scope" in r.output


def test_invalid_scope_file_exits_2(tmp_path, local_server):
    base, _ = local_server
    bad = write(tmp_path, "s.yaml", "targets:\n  - host: app.example.com\n")  # no owner
    r = runner.invoke(app, ["scan", base + "/", "--scope", str(bad)])
    assert r.exit_code == 2 and "owner" in r.output


@pytest.fixture
def fake_dns(monkeypatch):
    """Resolve lab.example.com to the local test server through the real default resolver."""
    import socket

    real = socket.getaddrinfo

    def fake(host, port, *args, **kwargs):
        if host == "lab.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port or 80))]
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake)


def test_scope_with_matching_host_runs_and_records_the_owner(tmp_path, local_server, fake_dns):
    _, port = local_server
    scope = scope_file(tmp_path, host="lab.example.com", profile="internal")
    r = runner.invoke(
        app,
        [
            "scan",
            f"http://lab.example.com:{port}/consistent-a",
            "--scope",
            str(scope),
            "--allow-private",
            "--delay",
            "0",
            "-f",
            "json",
            "--fail-on",
            "none",
        ],
    )
    assert r.exit_code == 0, r.output
    data = json.loads(r.stdout)
    assert data["scope_entry"]["owner"] == "security@example.com"
    assert data["scope_entry"]["host"] == "lab.example.com"
    assert data["profile"] == "internal"  # default taken from the scope entry


def test_explicit_profile_overrides_the_scope_default(tmp_path, local_server, fake_dns):
    _, port = local_server
    scope = scope_file(tmp_path, host="lab.example.com", profile="internal")
    r = runner.invoke(
        app,
        [
            "scan",
            f"http://lab.example.com:{port}/",
            "--scope",
            str(scope),
            "--allow-private",
            "--delay",
            "0",
            "--profile",
            "api",
            "-f",
            "json",
            "--fail-on",
            "none",
        ],
    )
    assert json.loads(r.stdout)["profile"] == "api"


def test_a_scope_cannot_be_used_to_reach_another_host_via_the_url(tmp_path, local_server, fake_dns):
    """Userinfo tricks: the real host is 127.0.0.1, not the scoped name."""
    base, port = local_server
    scope = scope_file(tmp_path, host="lab.example.com")
    r = runner.invoke(
        app,
        [
            "scan",
            f"http://lab.example.com@127.0.0.1:{port}/",
            "--scope",
            str(scope),
            "--allow-private",
        ],
    )
    assert r.exit_code == 2  # the hostname is 127.0.0.1, which is outside scope
