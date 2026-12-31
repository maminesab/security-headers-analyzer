import json
import pathlib

from typer.testing import CliRunner

from security_headers_analyzer import __version__
from security_headers_analyzer.cli import app

runner = CliRunner()
FIX = pathlib.Path(__file__).parent / "fixtures"


def test_scan_refuses_without_authorization():
    result = runner.invoke(app, ["scan", "https://example.com"])
    assert result.exit_code == 2 and "--authorized" in result.output


def test_scan_blocked_private_target_exits_3():
    result = runner.invoke(app, ["scan", "http://127.0.0.1:1/", "--authorized"])
    assert result.exit_code == 3


def test_scan_against_local_server_with_allow_private(local_server):
    base, _ = local_server
    result = runner.invoke(
        app,
        ["scan", base + "/", "--authorized", "--allow-private", "-f", "json", "--fail-on", "none"],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["status_code"] == 200 and data["summary"]["fail"] > 0


def test_env_var_can_authorise(local_server, monkeypatch):
    base, _ = local_server
    monkeypatch.setenv("SHA_AUTHORIZED", "1")
    result = runner.invoke(app, ["scan", base + "/", "--allow-private", "--fail-on", "none"])
    assert result.exit_code == 0


def test_analyze_bad_headers_fails_the_gate_and_good_passes():
    bad = runner.invoke(app, ["analyze", str(FIX / "bad_headers.txt"), "--url", "https://x.test/"])
    good = runner.invoke(
        app, ["analyze", str(FIX / "good_headers.txt"), "--url", "https://x.test/"]
    )
    assert bad.exit_code == 1 and good.exit_code == 0


def test_fail_on_none_never_fails():
    result = runner.invoke(
        app,
        ["analyze", str(FIX / "bad_headers.txt"), "--url", "https://x.test/", "--fail-on", "none"],
    )
    assert result.exit_code == 0


def test_usage_errors():
    args = ["analyze", str(FIX / "bad_headers.txt"), "--url", "https://x.test/"]
    assert runner.invoke(app, [*args, "--ignore", "NOT_A_RULE"]).exit_code == 2
    assert runner.invoke(app, [*args, "--fail-on", "bogus"]).exit_code == 2
    assert runner.invoke(app, [*args, "-f", "pdf"]).exit_code == 2
    assert runner.invoke(app, [*args, "--profile", "nope"]).exit_code == 2


def test_explain_rules_profiles_and_version():
    assert "Why it matters" in runner.invoke(app, ["explain", "csp_missing"]).output
    assert runner.invoke(app, ["explain", "NOPE"]).exit_code == 2
    assert "HSTS_MISSING" in runner.invoke(app, ["rules"]).output
    assert "api" in runner.invoke(app, ["profiles"]).output
    assert runner.invoke(app, ["version"]).output.strip() == __version__


def test_output_file_is_written(tmp_path):
    out = tmp_path / "r.md"
    result = runner.invoke(
        app,
        [
            "analyze",
            str(FIX / "bad_headers.txt"),
            "--url",
            "https://x.test/",
            "-f",
            "markdown",
            "-o",
            str(out),
            "--fail-on",
            "none",
        ],
    )
    assert result.exit_code == 0 and out.read_text().startswith("# Security Headers Report")
