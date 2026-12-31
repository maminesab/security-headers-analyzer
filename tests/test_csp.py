import pytest

from security_headers_analyzer.analyzers.csp import (
    analyze_csp,
    analyze_nonce_reuse,
    parse_header,
    parse_policy,
)
from security_headers_analyzer.models import Severity, Status


def by_id(results):
    return {r.rule_id: r for r in results}


def csp(snap, value, **kw):
    return by_id(analyze_csp(snap({"Content-Security-Policy": value}, **kw)))


def test_parse_policy_first_directive_wins_and_unknown_detected():
    p = parse_policy("default-src 'self'; default-src *; scirpt-src 'none'")
    assert p.directives["default-src"] == ["'self'"]
    assert p.unknown == ["scirpt-src"]


def test_multiple_policies_in_one_header_and_across_headers():
    assert len(parse_header(["default-src 'self', script-src 'none'", "object-src 'none'"])) == 3


def test_missing_csp_is_a_failure_and_other_rules_not_applicable(snap):
    r = by_id(analyze_csp(snap({})))
    assert r["CSP_MISSING"].status is Status.FAIL
    assert r["CSP_UNSAFE_INLINE"].status is Status.NOT_APPLICABLE


def test_report_only_is_not_enforcement(snap):
    r = by_id(analyze_csp(snap({"Content-Security-Policy-Report-Only": "default-src 'self'"})))
    assert r["CSP_MISSING"].status is Status.FAIL
    assert r["CSP_MISSING"].evidence["report_only_present"] is True


def test_csp_not_applicable_for_non_html(snap):
    r = analyze_csp(snap({}, content_type="application/json"))
    assert all(x.status is Status.NOT_APPLICABLE for x in r)


def test_unsafe_inline_flagged_without_nonce(snap):
    r = csp(snap, "script-src 'self' 'unsafe-inline'")
    assert r["CSP_UNSAFE_INLINE"].status is Status.FAIL


@pytest.mark.parametrize(
    "policy",
    [
        "script-src 'self' 'unsafe-inline' 'nonce-abc123'",
        "script-src 'unsafe-inline' 'sha256-AbCd+/=='",
        "script-src 'unsafe-inline' 'strict-dynamic'",
    ],
)
def test_unsafe_inline_neutralised_by_nonce_hash_or_strict_dynamic(snap, policy):
    assert csp(snap, policy)["CSP_UNSAFE_INLINE"].status is Status.PASS


def test_default_src_fallback_applies(snap):
    assert (
        csp(snap, "default-src 'unsafe-inline' 'unsafe-eval'")["CSP_UNSAFE_INLINE"].status
        is Status.FAIL
    )
    assert csp(snap, "default-src 'unsafe-eval'")["CSP_UNSAFE_EVAL"].status is Status.FAIL


def test_wildcard_and_scheme_sources(snap):
    r = csp(snap, "script-src * https: data:")
    assert r["CSP_WILDCARD_SOURCE"].status is Status.FAIL
    assert set(r["CSP_WILDCARD_SOURCE"].evidence["broad_sources"]) == {"*", "https:", "data:"}
    ok = csp(snap, "script-src 'nonce-x' 'strict-dynamic' https:")
    assert ok["CSP_WILDCARD_SOURCE"].status is Status.PASS


def test_object_src_and_base_uri(snap):
    r = csp(snap, "script-src 'self'")
    assert r["CSP_MISSING_OBJECT_SRC"].status is Status.FAIL
    assert r["CSP_MISSING_BASE_URI"].status is Status.FAIL
    assert r["CSP_MISSING_BASE_URI"].severity is None  # default (low) for non nonce-based policy
    good = csp(snap, "default-src 'none'; base-uri 'none'")
    assert good["CSP_MISSING_OBJECT_SRC"].status is Status.PASS
    assert good["CSP_MISSING_BASE_URI"].status is Status.PASS


def test_base_uri_severity_is_raised_for_nonce_policies(snap):
    r = csp(snap, "script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'")
    assert r["CSP_MISSING_BASE_URI"].severity is Severity.MEDIUM


def test_insecure_http_source(snap):
    r = csp(snap, "img-src http://cdn.test; script-src 'self'")
    assert r["CSP_INSECURE_SCHEME"].status is Status.FAIL


def test_weakness_requires_all_policies_to_allow_it(snap):
    """Browsers enforce every policy, so a strict second policy neutralises a lax first one."""
    s = snap({"Content-Security-Policy": ["script-src 'unsafe-inline'", "script-src 'self'"]})
    assert by_id(analyze_csp(s))["CSP_UNSAFE_INLINE"].status is Status.PASS


def test_nonce_reuse_detection(snap):
    a = snap({"Content-Security-Policy": "script-src 'nonce-SAMEVALUE123'"})
    b = snap({"Content-Security-Policy": "script-src 'nonce-SAMEVALUE123'"})
    c = snap({"Content-Security-Policy": "script-src 'nonce-DIFFERENT456'"})
    assert analyze_nonce_reuse(a, b).status is Status.FAIL
    assert analyze_nonce_reuse(a, c).status is Status.PASS
    assert analyze_nonce_reuse(a, None).status is Status.NOT_ASSESSED
    assert (
        analyze_nonce_reuse(snap({"Content-Security-Policy": "script-src 'self'"}), None).status
        is Status.NOT_APPLICABLE
    )
