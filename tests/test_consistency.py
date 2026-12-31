from security_headers_analyzer.analyzers.consistency import analyze_route_consistency
from security_headers_analyzer.models import Confidence, Severity, Status

SECURE = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000",
}


def fails(results):
    return [r for r in results if r.status is Status.FAIL]


def test_fewer_than_two_routes_is_not_assessed(snap):
    assert analyze_route_consistency([("/", snap(SECURE))])[0].status is Status.NOT_ASSESSED
    assert analyze_route_consistency([])[0].status is Status.NOT_ASSESSED


def test_consistent_routes_pass(snap):
    r = analyze_route_consistency([("/", snap(SECURE)), ("/a", snap(SECURE))])
    assert [x.status for x in r] == [Status.PASS]


def test_all_routes_equally_unprotected_is_consistent(snap):
    r = analyze_route_consistency([("/", snap({})), ("/a", snap({}))])
    assert all(x.status is Status.PASS for x in r)


def test_csp_missing_on_error_page_is_reported_with_evidence(snap):
    missing_csp = {k: v for k, v in SECURE.items() if k != "Content-Security-Policy"}
    r = fails(analyze_route_consistency([("/", snap(SECURE)), ("/404", snap(missing_csp))]))
    csp = next(x for x in r if x.evidence["control"] == "Content-Security-Policy")
    assert csp.severity is Severity.MEDIUM and csp.confidence is Confidence.MEDIUM
    assert csp.evidence["present_on"] == ["/"] and csp.evidence["missing_on"] == ["/404"]
    # missing CSP frame-ancestors also removes framing protection on that route
    assert any(x.evidence["control"] == "Framing protection" for x in r)


def test_low_severity_controls(snap):
    no_ref = {k: v for k, v in SECURE.items() if k != "Referrer-Policy"}
    r = fails(analyze_route_consistency([("/", snap(SECURE)), ("/x", snap(no_ref))]))
    assert [x.evidence["control"] for x in r] == ["Referrer-Policy"]
    assert r[0].severity is Severity.LOW


def test_html_and_json_routes_are_never_compared_with_each_other(snap):
    json_route = snap({}, content_type="application/json")
    r = analyze_route_consistency([("/", snap(SECURE)), ("/api", json_route)])
    assert [x.status for x in r] == [Status.NOT_ASSESSED]


def test_json_routes_are_compared_on_transport_and_nosniff_only(snap):
    a = snap({"X-Content-Type-Options": "nosniff"}, content_type="application/json")
    b = snap({}, content_type="application/json")
    r = fails(analyze_route_consistency([("/api/a", a), ("/api/b", b)]))
    assert [x.evidence["control"] for x in r] == ["X-Content-Type-Options"]
    assert r[0].evidence["content_class"] == "other"


def test_hsts_does_not_apply_over_plain_http(snap):
    a = snap({}, url="http://example.test/")
    b = snap({"Strict-Transport-Security": "max-age=1"}, url="http://example.test/b")
    r = analyze_route_consistency([("/", a), ("/b", b)])
    assert not [x for x in fails(r) if x.evidence["control"] == "Strict-Transport-Security"]


def test_hsts_inconsistency_over_https_is_medium(snap):
    no_hsts = {k: v for k, v in SECURE.items() if k != "Strict-Transport-Security"}
    r = fails(analyze_route_consistency([("/", snap(SECURE)), ("/e", snap(no_hsts))]))
    hsts = next(x for x in r if x.evidence["control"] == "Strict-Transport-Security")
    assert hsts.severity is Severity.MEDIUM


def test_report_only_csp_is_not_a_present_control(snap):
    ro = {
        **{k: v for k, v in SECURE.items() if k != "Content-Security-Policy"},
        "Content-Security-Policy-Report-Only": "default-src 'self'",
    }
    r = fails(analyze_route_consistency([("/", snap(SECURE)), ("/ro", snap(ro))]))
    assert any(x.evidence["control"] == "Content-Security-Policy" for x in r)
