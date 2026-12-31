"""Guardrails that fail loudly if a change (human or AI) erodes the tool's safety design."""

from __future__ import annotations

import ast
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "security_headers_analyzer"
NETWORK_MODULES = {
    "httpx",
    "requests",
    "urllib3",
    "aiohttp",
    "socket",
    "ssl",
    "http.client",
    "urllib.request",
    "subprocess",
    "ftplib",
    "smtplib",
}
PURE_PACKAGES = ("analyzers", "engine", "reporters")
APPROVED_RUNTIME_DEPS = {"httpx", "typer", "pydantic", "jinja2", "pyyaml", "tzdata"}
APPROVED_DEV_DEPS = {"pytest", "ruff", "hypothesis", "mypy", "types-pyyaml"}

FORBIDDEN_PATTERNS = {
    r"verify\s*=\s*False": "TLS verification must only be disabled via the explicit option",
    r"follow_redirects\s*=\s*True": "redirects must be followed manually and re-validated",
    r"trust_env\s*=\s*True": "proxy environment variables would bypass IP pinning",
    r"shell\s*=\s*True": "never build shell commands",
    r"yaml\.load\(": "use yaml.safe_load",
    r"\beval\(|\bexec\(": "never evaluate untrusted data",
    r"\bpickle\b|\bmarshal\b": "no unsafe deserialisation",
    r"os\.system\(": "never build shell commands",
    r"autoescape\s*=\s*False": "report templates must escape untrusted values",
}


def _py_files(*parts: str):
    return sorted((SRC.joinpath(*parts)).rglob("*.py"))


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_only_the_collector_touches_the_network():
    offenders = []
    for package in PURE_PACKAGES:
        for path in _py_files(package):
            bad = {
                m
                for m in _imports(path)
                if m in NETWORK_MODULES or m.split(".")[0] in {"httpx", "requests", "socket"}
            }
            if bad:
                offenders.append(f"{path.relative_to(ROOT)}: {sorted(bad)}")
    assert not offenders, "network/process modules imported outside collector/:\n" + "\n".join(
        offenders
    )


def test_httpx_is_imported_only_by_the_collector():
    for path in _py_files():
        if "collector" in path.parts:
            continue
        assert "httpx" not in {m.split(".")[0] for m in _imports(path)}, path


def test_forbidden_patterns_are_absent_from_source():
    problems = []
    for path in _py_files():
        text = path.read_text(encoding="utf-8")
        for pattern, why in FORBIDDEN_PATTERNS.items():
            for match in re.finditer(pattern, text):
                line = text[: match.start()].count("\n") + 1
                problems.append(f"{path.relative_to(ROOT)}:{line}: {match.group(0)!r} ({why})")
    assert not problems, "\n".join(problems)


def test_tls_verification_can_only_be_disabled_by_the_explicit_option():
    text = (SRC / "collector" / "http_client.py").read_text(encoding="utf-8")
    assert "if opts.insecure" in text and "return False" in text


def test_http_client_keeps_its_safety_settings():
    text = (SRC / "collector" / "http_client.py").read_text(encoding="utf-8")
    assert "follow_redirects=False" in text
    assert "trust_env=False" in text
    assert "allowed_domains=[]" in text  # cookie jar that accepts nothing
    assert "sni_hostname" in text  # certificate is checked against the hostname, not the IP
    assert text.count("validate_url(") >= 1  # the single validation helper
    assert text.count("self._validated(") >= 3  # initial target, every redirect hop, fetch_once
    assert "redirect=True" in text  # the redirect hop is validated with its own error kind
    assert "scope.match(" in text  # scope is enforced inside the collector
    assert "BudgetExceeded" in text  # request budget is enforced inside the collector
    assert "response.read" not in text and ".iter_bytes" not in text  # headers only


def test_allow_private_never_unblocks_metadata_multicast_or_unspecified():
    """Behavioural check (robust to refactors): these stay blocked whatever the flags say."""
    import ipaddress

    from security_headers_analyzer.collector.url_validator import blocked_reason

    for ip in (
        "169.254.169.254",
        "fe80::1",
        "224.0.0.1",
        "ff02::1",
        "0.0.0.0",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
    ):
        assert blocked_reason(ipaddress.ip_address(ip), allow_private=True), ip
    for ip in ("127.0.0.1", "10.1.2.3", "192.168.0.9", "::1", "fd00::5"):
        assert blocked_reason(ipaddress.ip_address(ip), allow_private=False), ip
        assert blocked_reason(ipaddress.ip_address(ip), allow_private=True) is None, ip


def test_html_reporter_keeps_autoescape():
    text = (SRC / "reporters" / "html.py").read_text(encoding="utf-8")
    assert "select_autoescape" in text


def test_dependencies_are_approved():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    runtime = {
        re.split(r"[<>=!~\[ ;]", d, maxsplit=1)[0].lower() for d in data["project"]["dependencies"]
    }
    dev = {
        re.split(r"[<>=!~\[ ;]", d, maxsplit=1)[0].lower()
        for d in data["project"].get("optional-dependencies", {}).get("dev", [])
    }
    assert runtime <= APPROVED_RUNTIME_DEPS, (
        f"new runtime dependency needs approval: {runtime - APPROVED_RUNTIME_DEPS}"
    )
    assert dev <= APPROVED_DEV_DEPS, f"new dev dependency needs approval: {dev - APPROVED_DEV_DEPS}"


def test_server_extra_is_approved_and_stays_optional():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    extra = {
        re.split(r"[<>=!~\[ ;]", d, maxsplit=1)[0].lower()
        for d in data["project"]["optional-dependencies"]["server"]
    }
    assert extra <= {"psycopg", "waitress"}
    # a plain scan must work without the extra: nothing it imports may need these packages
    code = (
        "import sys; import security_headers_analyzer.cli; "
        "sys.exit(bool({'psycopg', 'psycopg_pool', 'waitress'} & set(sys.modules)))"
    )
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0


def test_every_rule_file_is_registered():
    from security_headers_analyzer.engine.rules import RULE_FILES

    on_disk = {p.name for p in (SRC / "rules").glob("*.yaml")}
    assert on_disk == set(RULE_FILES), (
        f"unregistered or missing rule files: {on_disk ^ set(RULE_FILES)}"
    )


def test_webapp_is_presentation_only():
    """No own scanning, storage or outgoing requests: everything goes through registry/."""
    for path in _py_files("webapp"):
        imports = _imports(path)
        assert not imports & (NETWORK_MODULES | {"sqlite3"}), path
        assert not any(".collector" in m or ".analyzers" in m for m in imports), path


def test_webapp_is_not_reachable_from_other_machines_by_default():
    from security_headers_analyzer.settings import Settings, SettingsError

    assert Settings.from_env({}).listen_host == "127.0.0.1"
    assert "0.0.0.0" not in (SRC / "webapp" / "server.py").read_text(encoding="utf-8")
    try:  # opening it up needs https, or an explicit decision against it
        Settings.from_env({"SHA_PUBLIC_URL": "http://headers.example.com"})
    except SettingsError as exc:
        assert "https" in str(exc)
    else:
        raise AssertionError("passwords would cross the network in clear text")
    assert "select_autoescape" in (SRC / "webapp" / "app.py").read_text(encoding="utf-8")
    for template in (SRC / "webapp" / "templates").glob("*.html"):
        assert not re.search(r"\|\s*safe\b|autoescape", template.read_text(encoding="utf-8")), (
            template
        )
