import csv
import io
import json

from security_headers_analyzer.engine.analysis import run_analysis
from security_headers_analyzer.models import Status
from security_headers_analyzer.reporters import RENDERERS
from security_headers_analyzer.reporters.csv_report import COLUMNS, neutralise
from security_headers_analyzer.reporters.sarif import fingerprint

BAD = {
    "Server": "Apache/2.4.41",
    "Strict-Transport-Security": "max-age=300",
    "Content-Security-Policy": "script-src 'unsafe-inline' *",
}


def sarif(result):
    return json.loads(RENDERERS["sarif"](result))


def test_sarif_has_required_structure(snap):
    doc = sarif(run_analysis(snap(BAD)))
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "security-headers-analyzer"
    assert run["results"], "bad headers must produce results"
    for res in run["results"]:
        assert {
            "ruleId",
            "ruleIndex",
            "level",
            "message",
            "locations",
            "partialFingerprints",
        } <= set(res)
        assert run["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith(
            "https://"
        )


def test_sarif_only_contains_failed_findings_and_maps_levels(snap):
    result = run_analysis(snap(BAD))
    doc = sarif(result)
    failed = {f.rule_id: f.severity.value for f in result.failures()}
    assert {r["ruleId"] for r in doc["runs"][0]["results"]} == set(failed)
    levels = {r["ruleId"]: r["level"] for r in doc["runs"][0]["results"]}
    assert levels["CSP_UNSAFE_INLINE"] == "error"  # high
    assert levels["HSTS_MAX_AGE_LOW"] == "note"  # low
    assert levels["XCTO_MISSING"] == "note"
    assert levels["FRAME_PROTECTION_MISSING"] == "warning"  # medium
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert all("helpUri" in r and r["help"]["text"] for r in rules)


def test_sarif_fingerprints_are_stable_and_asset_specific(snap):
    a1 = sarif(run_analysis(snap(BAD, url="https://a.test/")))["runs"][0]["results"]
    a2 = sarif(run_analysis(snap(BAD, url="https://a.test/")))["runs"][0]["results"]
    b = sarif(run_analysis(snap(BAD, url="https://b.test/")))["runs"][0]["results"]
    fp = lambda res: [r["partialFingerprints"]["securityHeaders/v1"] for r in res]  # noqa: E731
    assert fp(a1) == fp(a2) and set(fp(a1)).isdisjoint(fp(b))


def test_fingerprint_ignores_raw_header_values(snap):
    one = run_analysis(snap({"Server": "nginx/1.18.0"}))
    two = run_analysis(snap({"Server": "nginx/9.99.9"}))
    f1 = [
        r["partialFingerprints"]
        for r in sarif(one)["runs"][0]["results"]
        if r["ruleId"] == "INFO_DISCLOSURE"
    ]
    f2 = [
        r["partialFingerprints"]
        for r in sarif(two)["runs"][0]["results"]
        if r["ruleId"] == "INFO_DISCLOSURE"
    ]
    assert f1 == f2 and f1
    assert fingerprint("X", "https://a/", ["b", "a"]) == fingerprint("X", "https://a/", ["a", "b"])


def test_sarif_with_no_failures_is_still_valid(snap, fixture_text, parsed):
    result = run_analysis(parsed(fixture_text("good_headers.txt")))
    doc = sarif(result)
    assert doc["runs"][0]["results"] == [] and doc["runs"][0]["tool"]["driver"]["rules"] == []


def test_csv_round_trips_with_the_csv_module(snap):
    result = run_analysis(snap(BAD))
    rows = list(csv.reader(io.StringIO(RENDERERS["csv"](result))))
    assert rows[0] == COLUMNS
    assert len(rows) - 1 == len(result.failures())
    assert all(len(r) == len(COLUMNS) for r in rows)


def test_csv_neutralises_formula_injection(snap):
    for dangerous in ('=HYPERLINK("http://evil")', "+1+1", "-2+3", "@SUM(A1)", "\t=cmd", "\r=cmd"):
        assert neutralise(dangerous).startswith("'")
    assert neutralise("normal text") == "normal text"
    result = run_analysis(snap({"Server": "nginx/1.0"}, url="https://x.test/=cmd"))
    body = RENDERERS["csv"](result)
    assert ",https://x.test/=cmd," in body  # URLs start with a letter, so unaffected


def test_csv_with_no_failures_has_only_the_header(fixture_text, parsed):
    result = run_analysis(parsed(fixture_text("good_headers.txt")))
    assert RENDERERS["csv"](result).strip() == ",".join(COLUMNS)


def test_reports_show_routes_and_requests(snap):
    from security_headers_analyzer.models import RouteInfo

    result = run_analysis(snap({}))
    result.requests_made = 3
    result.routes = [
        RouteInfo(
            route="/", url="https://example.test/", status_code=200, content_type="text/html"
        ),
        RouteInfo(route="/<script>", url="https://example.test/x", error="bad <b>"),
    ]
    text, md, html = (RENDERERS[k](result) for k in ("text", "markdown", "html"))
    assert "Requests: 3" in text and "/<script>" in text
    assert "Requests made:** 3" in md and "## Routes" in md
    assert "<script>" not in html and "&lt;script&gt;" in html


def test_json_is_backwards_compatible_and_versioned(snap):
    data = json.loads(RENDERERS["json"](run_analysis(snap({}))))
    assert data["schema_version"] == "1"
    assert {
        "tool",
        "tool_version",
        "target",
        "findings",
        "summary",
        "requests_made",
        "routes",
        "scope_entry",
        "profile_source",
    } <= set(data)
    assert all(f["status"] in {s.value for s in Status} for f in data["findings"])
