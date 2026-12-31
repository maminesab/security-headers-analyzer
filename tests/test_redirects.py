from security_headers_analyzer.analyzers.redirects import analyze_http_redirect
from security_headers_analyzer.engine.analysis import run_analysis
from security_headers_analyzer.models import Confidence, Status


def by_id(results):
    return {r.rule_id: r for r in results}


def http_snap(snap, status, location=None):
    headers = {"Location": location} if location else {}
    return snap(headers, url="http://example.test/", status=status)


def test_unreachable_port_80_is_not_assessed_never_a_failure():
    r = analyze_http_redirect(None, "plain-HTTP probe not assessed: could not connect")
    assert all(x.status is Status.NOT_ASSESSED for x in r)
    assert "could not connect" in r[0].note


def test_not_probed_is_not_assessed():
    assert all(x.status is Status.NOT_ASSESSED for x in analyze_http_redirect(None))


def test_permanent_redirect_to_https_passes_everything(snap):
    r = by_id(analyze_http_redirect(http_snap(snap, 301, "https://example.test/")))
    assert all(x.status is Status.PASS for x in r.values())


def test_308_is_permanent(snap):
    r = by_id(analyze_http_redirect(http_snap(snap, 308, "https://example.test/")))
    assert r["HTTP_REDIRECT_TEMPORARY"].status is Status.PASS


def test_temporary_redirect_is_informational(snap):
    for code in (302, 303, 307):
        r = by_id(analyze_http_redirect(http_snap(snap, code, "https://example.test/")))
        assert r["HTTP_REDIRECT_TEMPORARY"].status is Status.FAIL
        assert r["HTTP_NOT_REDIRECTED_TO_HTTPS"].status is Status.PASS


def test_redirect_to_another_http_url_fails(snap):
    r = by_id(analyze_http_redirect(http_snap(snap, 301, "HTTP://example.test/login")))
    assert r["HTTP_REDIRECT_INSECURE_TARGET"].status is Status.FAIL


def test_relative_location_is_not_insecure(snap):
    r = by_id(analyze_http_redirect(http_snap(snap, 301, "/secure")))
    assert r["HTTP_REDIRECT_INSECURE_TARGET"].status is Status.PASS


def test_content_served_over_http_fails_with_high_confidence(snap):
    r = by_id(analyze_http_redirect(http_snap(snap, 200)))
    assert r["HTTP_NOT_REDIRECTED_TO_HTTPS"].status is Status.FAIL
    assert r["HTTP_NOT_REDIRECTED_TO_HTTPS"].confidence is Confidence.HIGH
    assert r["HTTP_REDIRECT_TEMPORARY"].status is Status.NOT_APPLICABLE


def test_error_page_over_http_has_lower_confidence(snap):
    r = by_id(analyze_http_redirect(http_snap(snap, 404)))
    assert r["HTTP_NOT_REDIRECTED_TO_HTTPS"].confidence is Confidence.MEDIUM


def test_3xx_without_location_counts_as_no_redirect(snap):
    r = by_id(analyze_http_redirect(http_snap(snap, 301)))
    assert r["HTTP_NOT_REDIRECTED_TO_HTTPS"].status is Status.FAIL
    assert "without a Location" in r["HTTP_NOT_REDIRECTED_TO_HTTPS"].note


def test_engine_reports_the_redirect_rules(snap):
    main = snap({})
    with_probe = run_analysis(main, http_snapshot=http_snap(snap, 200))
    assert "HTTP_NOT_REDIRECTED_TO_HTTPS" in {f.rule_id for f in with_probe.failures()}
    offline = run_analysis(main)  # offline `analyze` path
    states = {f.rule_id: f.status for f in offline.findings if f.rule_id.startswith("HTTP_")}
    assert set(states.values()) == {Status.NOT_ASSESSED}
