"""The documentation fits the code."""

import re
from pathlib import Path

import pytest

from security_headers_analyzer.engine.rules import load_rules

ROOT = Path(__file__).resolve().parents[1]
PAGES = [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")]


def test_every_check_is_documented_with_its_severity():
    text = (ROOT / "docs" / "CHECKS.md").read_text("utf-8")
    documented = dict(re.findall(r"^\| `([A-Z_]+)` \| (\w+) \|", text, re.M))
    assert documented == {rule.id: rule.severity.value for rule in load_rules().values()}


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_links_between_files_work(page):
    for link in re.findall(r"\]\((?!https?:|#|mailto:)([^)#\s]+)", page.read_text("utf-8")):
        assert (page.parent / link).exists(), link
