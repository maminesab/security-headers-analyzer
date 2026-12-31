from security_headers_analyzer.analyzers.cookies import analyze_cookies, parse_set_cookie
from security_headers_analyzer.models import Confidence, Severity, Status


def fails(results, rule):
    return [r for r in results if r.rule_id == rule and r.status is Status.FAIL]


def test_parse_set_cookie_attributes():
    c = parse_set_cookie("sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=60")
    assert (c.name, c.secure, c.http_only, c.same_site, c.path, c.max_age) == (
        "sid",
        True,
        True,
        "lax",
        "/",
        "60",
    )
    assert parse_set_cookie("garbage") is None


def test_no_cookies_means_not_applicable(snap):
    assert all(r.status is Status.NOT_APPLICABLE for r in analyze_cookies(snap({})))


def test_session_cookie_is_weighted_higher_than_other_cookies(snap):
    r = analyze_cookies(snap({"Set-Cookie": ["sessionid=1; Path=/", "theme=dark; Path=/"]}))
    sess, other = fails(r, "COOKIE_MISSING_SECURE")
    assert sess.evidence["cookie_name"] == "sessionid" and sess.severity is Severity.MEDIUM
    assert other.severity is Severity.LOW and other.confidence is Confidence.LOW


def test_csrf_cookie_readable_by_script_is_not_flagged_httponly(snap):
    r = analyze_cookies(snap({"Set-Cookie": "csrftoken=x; Secure; SameSite=Lax"}))
    assert not fails(r, "COOKIE_MISSING_HTTPONLY")


def test_secure_not_required_over_plain_http(snap):
    r = analyze_cookies(
        snap({"Set-Cookie": "sid=1; HttpOnly; SameSite=Lax"}, url="http://example.test/")
    )
    assert not fails(r, "COOKIE_MISSING_SECURE")


def test_samesite_none_requires_secure(snap):
    r = analyze_cookies(snap({"Set-Cookie": "sid=1; HttpOnly; SameSite=None"}))
    assert fails(r, "COOKIE_SAMESITE_NONE_INSECURE")


def test_prefix_rules(snap):
    r = analyze_cookies(
        snap({"Set-Cookie": ["__Host-a=1; Secure; Path=/x; Domain=example.test", "__Secure-b=1"]})
    )
    problems = [p for f in fails(r, "COOKIE_PREFIX_VIOLATION") for p in f.evidence["problems"]]
    assert "__Host- requires Path=/" in problems and "__Host- forbids Domain" in problems
    assert "__Secure- requires Secure" in problems


def test_well_configured_cookie_passes_everything(snap):
    r = analyze_cookies(
        snap({"Set-Cookie": "__Host-sid=1; Secure; HttpOnly; SameSite=Strict; Path=/"})
    )
    assert all(x.status is Status.PASS for x in r)
