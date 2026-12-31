import tomllib
from pathlib import Path

from security_headers_analyzer import __version__
from security_headers_analyzer.models import ScanResult

ROOT = Path(__file__).resolve().parents[1]


def test_package_and_pyproject_versions_match():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["version"] == __version__


def test_changelog_mentions_the_current_version():
    assert f"## {__version__}" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_report_declares_tool_version_and_schema_version():
    result = ScanResult(
        target="https://x.test/", final_url="https://x.test/", status_code=200, profile="web"
    )
    assert result.tool_version == __version__ and result.schema_version == "1"
