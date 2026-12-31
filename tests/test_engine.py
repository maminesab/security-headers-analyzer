import json
import pathlib
import re

import security_headers_analyzer.analyzers.headers as headers_mod
from security_headers_analyzer.engine.analysis import run_analysis
from security_headers_analyzer.engine.findings import remediation_priority
from security_headers_analyzer.engine.profiles import PROFILES
from security_headers_analyzer.engine.rules import load_rules
from security_headers_analyzer.engine.scoring import exceeds_threshold
from security_headers_analyzer.models import Confidence, Severity, Status
from security_headers_analyzer.reporters import RENDERERS


def test_every_rule_used_in_code_exists_in_yaml_and_vice_versa():
    """Scans EVERY analyzer module (not a fixed list), so new analyzers are covered automatically."""
    known = set(load_rules())
    prefixes = {rule_id.split("_")[0] for rule_id in known}
    used: set[str] = set()
    for path in pathlib.Path(headers_mod.__file__).parent.glob("*.py"):
        used |= set(re.findall(r'"([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)"', path.read_text()))
    rule_like = {u for u in used if u.split("_")[0] in prefixes}
    assert rule_like - known == set(), f"rules in code but not in YAML: {rule_like - known}"
    assert known - rule_like == set(), f"rules in YAML but never emitted: {known - rule_like}"


def test_rule_metadata_is_complete():
    for rule in load_rules().values():
        assert rule.rationale and rule.impact and rule.recommendation and rule.references


def test_priority_is_separate_from_severity_and_confidence():
    assert remediation_priority(Severity.HIGH, Confidence.HIGH) == "P1"
    assert remediation_priority(Severity.HIGH, Confidence.LOW) == "P2"
    assert remediation_priority(Severity.MEDIUM, Confidence.LOW) == "P3"
    assert remediation_priority(Severity.INFO, Confidence.HIGH) == "P4"


def test_good_fixture_has_no_failures(fixture_text, parsed):
    result = run_analysis(parsed(fixture_text("good_headers.txt")))
    assert [f.rule_id for f in result.failures()] == []
    assert result.summary["pass"] > 15


def test_bad_fixture_reports_expected_findings(fixture_text, parsed):
    result = run_analysis(parsed(fixture_text("bad_headers.txt")))
    ids = {f.rule_id for f in result.failures()}
    assert {
        "HSTS_MAX_AGE_LOW",
        "CSP_UNSAFE_INLINE",
        "CSP_UNSAFE_EVAL",
        "CSP_WILDCARD_SOURCE",
        "COOKIE_MISSING_SECURE",
        "COOKIE_MISSING_HTTPONLY",
        "LEGACY_XSS_PROTECTION",
        "INFO_DISCLOSURE",
        "XCTO_MISSING",
        "FRAME_PROTECTION_MISSING",
    } <= ids
    assert exceeds_threshold(result.findings, Severity.HIGH)
    assert not exceeds_threshold(result.findings, Severity.CRITICAL)


def test_failures_are_sorted_by_severity(fixture_text, parsed):
    result = run_analysis(parsed(fixture_text("bad_headers.txt")))
    fails = result.failures()
    assert [f.severity.rank for f in fails] == sorted(
        (f.severity.rank for f in fails), reverse=True
    )


def test_api_profile_skips_document_controls(snap):
    s = snap({}, content_type="application/json")
    web = run_analysis(s, profile="web")
    api = run_analysis(s, profile="api")
    assert api.summary["fail"] < web.summary["fail"] or web.summary["fail"] == api.summary["fail"]
    assert "CSP_MISSING" not in {f.rule_id for f in api.failures()}


def test_api_profile_forces_not_applicable_even_on_html(snap):
    result = run_analysis(snap({}), profile="api")
    csp = next(f for f in result.findings if f.rule_id == "CSP_MISSING")
    assert csp.status is Status.NOT_APPLICABLE


def test_ignore_removes_rule_from_results(snap):
    result = run_analysis(snap({}), ignore=frozenset({"XCTO_MISSING"}))
    assert "XCTO_MISSING" not in {f.rule_id for f in result.findings}


def test_internal_profile_relaxes_hsts_threshold(snap):
    s = snap({"Strict-Transport-Security": "max-age=3000000; includeSubDomains"})
    assert "HSTS_MAX_AGE_LOW" in {f.rule_id for f in run_analysis(s, profile="web").failures()}
    assert "HSTS_MAX_AGE_LOW" not in {
        f.rule_id for f in run_analysis(s, profile="internal").failures()
    }


def test_static_profile_skips_cookies(snap):
    s = snap({"Set-Cookie": "sid=1"})
    assert not [f for f in run_analysis(s, profile="static").failures() if f.category == "cookies"]


def test_all_reporters_render_and_json_is_valid(fixture_text, parsed):
    result = run_analysis(parsed(fixture_text("bad_headers.txt")))
    for name, render in RENDERERS.items():
        assert render(result), name
    data = json.loads(RENDERERS["json"](result))
    assert data["findings"][0]["rule_id"] and data["tool"] == "security-headers-analyzer"
    assert set(data["summary"]) >= {"pass", "fail", "not_applicable", "not_assessed"}


def test_html_report_escapes_attacker_controlled_header_values(snap):
    evil = "<script>alert(1)</script>"
    result = run_analysis(snap({"Server": f"nginx/1.18.0 {evil}"}))
    html = RENDERERS["html"](result)
    assert evil not in html and "&lt;script&gt;" in html


def test_every_profile_runs(snap):
    for name in PROFILES:
        assert run_analysis(snap({}), profile=name).profile == name
