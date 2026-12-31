import pytest

from security_headers_analyzer.engine.analysis import run_analysis
from security_headers_analyzer.engine.profile_file import ProfileFileError, load_profile_file
from security_headers_analyzer.models import Severity, Status

VALID = """\
name: internal-strict
description: Internal apps behind the VPN
hsts_min_max_age: 31536000
not_applicable:
  - PERMISSIONS_POLICY_MISSING
severity_overrides:
  XCTO_MISSING: high
  CSP_MISSING: low
cookie_checks: true
"""


def write(tmp_path, text, name="p.yaml"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_valid_profile_loads(tmp_path):
    prof = load_profile_file(write(tmp_path, VALID))
    assert prof.name == "internal-strict" and prof.hsts_min_max_age == 31536000
    assert prof.not_applicable == frozenset({"PERMISSIONS_POLICY_MISSING"})
    assert prof.severity_overrides["XCTO_MISSING"] is Severity.HIGH


def test_minimal_profile_gets_defaults(tmp_path):
    prof = load_profile_file(write(tmp_path, "name: tiny\n"))
    assert prof.hsts_min_max_age == 15_552_000 and prof.cookie_checks is True


def test_override_applies_and_is_explained_in_the_note(tmp_path, snap):
    prof = load_profile_file(write(tmp_path, VALID))
    result = run_analysis(snap({}), profile=prof)
    xcto = next(f for f in result.findings if f.rule_id == "XCTO_MISSING")
    assert xcto.status is Status.FAIL and xcto.severity is Severity.HIGH
    assert "overridden by profile 'internal-strict': low -> high" in xcto.note
    csp = next(f for f in result.findings if f.rule_id == "CSP_MISSING")
    assert csp.severity is Severity.LOW and "medium -> low" in csp.note
    pp = next(f for f in result.findings if f.rule_id == "PERMISSIONS_POLICY_MISSING")
    assert pp.status is Status.NOT_APPLICABLE
    assert result.profile == "internal-strict"


def test_overrides_do_not_touch_passing_rules(tmp_path, snap):
    prof = load_profile_file(write(tmp_path, VALID))
    result = run_analysis(snap({"X-Content-Type-Options": "nosniff"}), profile=prof)
    xcto = next(f for f in result.findings if f.rule_id == "XCTO_MISSING")
    assert xcto.status is Status.PASS and xcto.note is None


@pytest.mark.parametrize(
    "text,fragment",
    [
        ("", "mapping"),
        ("- a\n- b\n", "mapping"),
        ("description: no name\n", "name"),
        ("name: bad name!\n", "name must be"),
        ("name: " + "x" * 50 + "\n", "name must be"),
        ("name: ok\nunknown_key: 1\n", "unknown_key"),
        ("name: ok\nallow_private: true\n", "allow_private"),
        ("name: ok\ninsecure: true\n", "insecure"),
        ("name: ok\nhsts_min_max_age: -1\n", "hsts_min_max_age"),
        ("name: ok\nhsts_min_max_age: abc\n", "hsts_min_max_age"),
        ("name: ok\nnot_applicable: [NOT_A_RULE]\n", "unknown rule"),
        ("name: ok\nseverity_overrides: {NOT_A_RULE: low}\n", "unknown rule"),
        ("name: ok\nseverity_overrides: {XCTO_MISSING: catastrophic}\n", "not one of"),
        ("name: ok\ncookie_checks: maybe-not\n", "cookie_checks"),
        ("name: [unclosed\n", "not valid YAML"),
        ("name: !!python/object/apply:os.system ['echo hi']\n", "not valid YAML"),
    ],
)
def test_invalid_profiles_are_rejected_with_readable_errors(tmp_path, text, fragment):
    with pytest.raises(ProfileFileError, match=fragment):
        load_profile_file(write(tmp_path, text))


def test_oversized_binary_and_missing_files(tmp_path):
    with pytest.raises(ProfileFileError, match="larger"):
        load_profile_file(write(tmp_path, "name: x\n# " + "a" * 70_000))
    binary = tmp_path / "b.yaml"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ProfileFileError, match="UTF-8"):
        load_profile_file(binary)
    with pytest.raises(ProfileFileError, match="cannot read"):
        load_profile_file(tmp_path / "nope.yaml")


def test_severity_names_are_case_insensitive(tmp_path):
    prof = load_profile_file(
        write(tmp_path, "name: ok\nseverity_overrides: {XCTO_MISSING: HIGH}\n")
    )
    assert prof.severity_overrides["XCTO_MISSING"] is Severity.HIGH
