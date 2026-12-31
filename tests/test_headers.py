import pytest

from security_headers_analyzer.analyzers.common import Profile
from security_headers_analyzer.analyzers.headers import (
    analyze_framing,
    analyze_hsts,
    analyze_isolation,
    analyze_legacy,
    analyze_nosniff,
    analyze_permissions,
    analyze_referrer,
    parse_hsts,
)
from security_headers_analyzer.models import Severity, Status

PROFILE = Profile(name="t", description="")


def by_id(results):
    return {r.rule_id: r for r in results}


def test_hsts_missing_over_https_fails(snap):
    r = by_id(analyze_hsts(snap({}), PROFILE))
    assert r["HSTS_MISSING"].status is Status.FAIL


def test_hsts_not_applicable_over_http(snap):
    r = by_id(analyze_hsts(snap({}, url="http://example.test/"), PROFILE))
    assert r["HSTS_MISSING"].status is Status.NOT_APPLICABLE


def test_hsts_good(snap):
    r = by_id(
        analyze_hsts(
            snap({"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"}),
            PROFILE,
        )
    )
    assert all(x.status in (Status.PASS,) for x in r.values())


@pytest.mark.parametrize(
    "value,rule",
    [
        ("includeSubDomains", "HSTS_INVALID"),  # no max-age
        ("max-age=abc", "HSTS_INVALID"),
        ("max-age=100; max-age=200", "HSTS_INVALID"),
        ("max-age=3600", "HSTS_MAX_AGE_LOW"),
        ("max-age=31536000", "HSTS_NO_INCLUDE_SUBDOMAINS"),
        ("max-age=3600; includeSubDomains; preload", "HSTS_PRELOAD_INVALID"),
    ],
)
def test_hsts_failures(snap, value, rule):
    r = by_id(analyze_hsts(snap({"Strict-Transport-Security": value}), PROFILE))
    assert r[rule].status is Status.FAIL


def test_hsts_max_age_zero_is_medium(snap):
    r = by_id(analyze_hsts(snap({"Strict-Transport-Security": "max-age=0"}), PROFILE))
    assert r["HSTS_MAX_AGE_LOW"].severity is Severity.MEDIUM


def test_hsts_header_sent_twice_is_invalid(snap):
    s = snap({"Strict-Transport-Security": ["max-age=31536000", "max-age=31536000"]})
    assert by_id(analyze_hsts(s, PROFILE))["HSTS_INVALID"].status is Status.FAIL


def test_parse_hsts_quoted_value():
    assert parse_hsts('max-age="600"')["max_age"] == 600


def test_nosniff(snap):
    assert by_id(analyze_nosniff(snap({})))["XCTO_MISSING"].status is Status.FAIL
    assert (
        by_id(analyze_nosniff(snap({"X-Content-Type-Options": "NoSniff"})))["XCTO_MISSING"].status
        is Status.PASS
    )
    assert (
        by_id(analyze_nosniff(snap({"X-Content-Type-Options": "sniff"})))["XCTO_INVALID"].status
        is Status.FAIL
    )


def test_framing_accepts_csp_frame_ancestors_without_xfo(snap):
    s = snap({"Content-Security-Policy": "frame-ancestors 'none'"})
    assert by_id(analyze_framing(s))["FRAME_PROTECTION_MISSING"].status is Status.PASS


def test_framing_missing_and_invalid(snap):
    assert by_id(analyze_framing(snap({})))["FRAME_PROTECTION_MISSING"].status is Status.FAIL
    r = by_id(analyze_framing(snap({"X-Frame-Options": "ALLOW-FROM https://a.test"})))
    assert r["XFO_INVALID"].status is Status.FAIL
    assert r["FRAME_PROTECTION_MISSING"].status is Status.FAIL  # ALLOW-FROM is not protection


def test_framing_not_applicable_for_json(snap):
    r = analyze_framing(snap({}, content_type="application/json"))
    assert all(x.status is Status.NOT_APPLICABLE for x in r)


def test_referrer_last_recognised_token_wins(snap):
    r = by_id(analyze_referrer(snap({"Referrer-Policy": "unsafe-url, strict-origin"})))
    assert r["REFERRER_POLICY_UNSAFE"].status is Status.PASS
    r = by_id(analyze_referrer(snap({"Referrer-Policy": "strict-origin, unsafe-url"})))
    assert r["REFERRER_POLICY_UNSAFE"].status is Status.FAIL
    r = by_id(analyze_referrer(snap({"Referrer-Policy": "bogus"})))
    assert r["REFERRER_POLICY_INVALID"].status is Status.FAIL


def test_permissions_policy(snap):
    r = by_id(analyze_permissions(snap({"Permissions-Policy": "camera=*, microphone=()"})))
    assert r["PERMISSIONS_POLICY_BROAD"].status is Status.FAIL
    assert r["PERMISSIONS_POLICY_BROAD"].evidence["features"] == ["camera"]
    r = by_id(analyze_permissions(snap({"Permissions-Policy": "garbage"})))
    assert r["PERMISSIONS_POLICY_INVALID"].status is Status.FAIL
    r = by_id(analyze_permissions(snap({})))
    assert r["PERMISSIONS_POLICY_MISSING"].status is Status.FAIL


def test_isolation_headers_are_not_assessed_when_absent(snap):
    r = by_id(analyze_isolation(snap({})))
    assert all(x.status is Status.NOT_ASSESSED for x in r.values())
    r = by_id(
        analyze_isolation(
            snap(
                {
                    "Cross-Origin-Opener-Policy": "same-origin; report-to=x",
                    "Cross-Origin-Embedder-Policy": "nonsense",
                }
            )
        )
    )
    assert r["COOP_INVALID"].status is Status.PASS
    assert r["COEP_INVALID"].status is Status.FAIL


def test_legacy_and_disclosure(snap):
    r = by_id(
        analyze_legacy(
            snap(
                {
                    "X-XSS-Protection": "1; mode=block",
                    "Expect-CT": "max-age=1",
                    "Public-Key-Pins": "pin",
                    "Server": "nginx/1.18.0",
                }
            )
        )
    )
    assert all(
        r[k].status is Status.FAIL
        for k in (
            "LEGACY_XSS_PROTECTION",
            "LEGACY_EXPECT_CT",
            "LEGACY_PUBLIC_KEY_PINS",
            "INFO_DISCLOSURE",
        )
    )
    clean = by_id(analyze_legacy(snap({"X-XSS-Protection": "0", "Server": "nginx"})))
    assert all(x.status is Status.PASS for x in clean.values())


# --- regressions found by the property-based tests --------------------------------------
def test_hsts_max_age_with_thousands_of_digits_does_not_crash(snap):
    """A hostile server must not be able to crash the scanner (int() digit limit)."""
    s = snap({"Strict-Transport-Security": "max-age=" + "9" * 5000 + "; includeSubDomains"})
    r = by_id(analyze_hsts(s, PROFILE))
    assert r["HSTS_INVALID"].status is Status.PASS
    assert r["HSTS_MAX_AGE_LOW"].status is Status.PASS  # absurdly large is not "low"


def test_hsts_max_age_unicode_digits_are_invalid_not_a_crash(snap):
    for value in ("max-age=\u00b2", "max-age=\u0663\u0664", "max-age=\u2460"):
        r = by_id(analyze_hsts(snap({"Strict-Transport-Security": value}), PROFILE))
        assert r["HSTS_INVALID"].status is Status.FAIL


def test_hsts_max_age_leading_zeros(snap):
    assert parse_hsts("max-age=000600")["max_age"] == 600
    assert parse_hsts("max-age=0000")["max_age"] == 0
