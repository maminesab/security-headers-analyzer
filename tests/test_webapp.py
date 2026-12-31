"""Web interface: pages, forms, request checks and the real HTTP server (loopback only)."""

import json
import re
import time
from datetime import date, timedelta
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from live import LiveServer, set_database
from typer.testing import CliRunner

from security_headers_analyzer.collector.errors import ScanError
from security_headers_analyzer.engine.analysis import run_analysis
from security_headers_analyzer.models import (
    Finding,
    ResponseSnapshot,
    ScanResult,
    Severity,
    Status,
)
from security_headers_analyzer.registry.schedule import utcnow
from security_headers_analyzer.registry.service import FormError
from security_headers_analyzer.settings import Settings
from security_headers_analyzer.webapp import charts
from security_headers_analyzer.webapp.app import SECURITY_HEADERS, Request, WebApp
from security_headers_analyzer.webapp.server import MAX_BODY, build_server

HOST = "127.0.0.1:8765"
PASSWORD = "correct horse battery"
XSS = "<script>alert(1)</script>"


def scan_with(*fails):
    """A scan function that reports these (rule id, severity, evidence) failures."""

    def scan(url, opts, **kwargs):
        findings = [
            Finding(
                rule_id=rule,
                title=f"Title of {rule}",
                category="c",
                status=Status.FAIL,
                severity=severity,
                confidence="high",
                priority="P2",
                asset=url,
                evidence=evidence,
                references=["https://developer.mozilla.org/x", "javascript:alert(1)"],
            )
            for rule, severity, evidence in fails
        ]
        summary = {"fail": len(findings), "pass": 5}
        for s in Severity:
            summary[f"fail_{s.value}"] = sum(f.severity is s for f in findings)
        return ScanResult(
            target=url,
            final_url=url,
            status_code=200,
            profile="web",
            findings=findings,
            summary=summary,
            requests_made=3,
        )

    return scan


class Site:
    """Drives WebApp the way a browser does: links by GET, forms by POST with their token."""

    def __init__(self, env):
        self.env = env
        self.app = WebApp(env.service, env.accounts, allowed_hosts=frozenset({HOST}))
        if env.accounts.get_user("alice") is None:
            env.accounts.create_user("alice", PASSWORD, "admin", actor="test", must_change=False)
        self.session = env.accounts.login("alice", PASSWORD, "127.0.0.1")

    def signed_in(self):
        """Tests move the clock by days, which ends sessions: sign in again when needed."""
        if self.env.accounts.resolve(self.session.token) is None:
            self.session = self.env.accounts.login("alice", PASSWORD, "127.0.0.1")
        return {"host": HOST, "cookie": f"sha-session={self.session.token}"}

    def get(self, url, **headers):
        parts = urlsplit(url)
        return self.app.handle(
            Request("GET", parts.path, parse_qs(parts.query), {}, {**self.signed_in(), **headers})
        )

    def text(self, url, status=200):
        response = self.get(url)
        assert response.status == status, response.body.decode()
        return response.body.decode()

    def post(self, path, form=None, *, token=True, **headers):
        fields = {k: v if isinstance(v, list) else [v] for k, v in (form or {}).items()}
        sent = {**self.signed_in(), **headers}
        if token:
            fields["csrf_token"] = [self.session.csrf_token]
        return self.app.handle(Request("POST", path, {}, fields, sent))

    def scan(self, code="T0001", *fails):
        self.env.runner.scan_fn = scan_with(*fails)
        response = self.post(f"/targets/{code}/run")
        assert response.status == 303
        self.env.scheduler.run_pending()
        self.env.clock.advance(minutes=5)
        return response.headers["Location"].removeprefix("/reports/")


@pytest.fixture(autouse=True)
def no_dns(monkeypatch):
    """Registering a target resolves its name; tests must not depend on a real resolver."""
    monkeypatch.setattr("socket.getaddrinfo", _fake_getaddrinfo)


def _fake_getaddrinfo(host, port, *args, **kwargs):
    if host == "127.0.0.1":
        return [(2, 1, 6, "", (host, port))]
    if str(host).endswith(".invalid"):
        raise OSError("name not known")
    return [(2, 1, 6, "", ("93.184.216.34", port))]


@pytest.fixture
def site(make_env):
    return Site(make_env(scan_fn=scan_with()))


@pytest.fixture
def one(site, target_form):
    """A site with one registered target, T0001."""
    assert site.post("/targets", target_form).status == 303
    return site


# ------------------------------------------------------------------------------ request checks
def test_every_response_has_the_security_headers(one):
    for url in ("/", "/nope", "/static/app.css", "/targets/T0001"):
        headers = one.get(url).headers
        assert set(SECURITY_HEADERS) <= set(headers), url
    assert "'unsafe" not in SECURITY_HEADERS["Content-Security-Policy"]


def test_the_interface_passes_its_own_analyzer(one):
    response = one.get("/")
    snapshot = ResponseSnapshot(
        url=f"http://{HOST}/",
        status_code=200,
        headers=[("Content-Type", response.content_type), *response.headers.items()],
    )
    failed = {f.rule_id for f in run_analysis(snapshot, target=snapshot.url).failures()}
    assert not failed


def test_pages_need_no_inline_script_or_style(one):
    report = one.scan("T0001", ("CSP_MISSING", Severity.HIGH, {}))
    for url in ("/", "/targets/T0001", f"/reports/{report}", "/schedules/new", "/compare"):
        html = one.text(url)
        assert not re.search(r"<style|\sstyle=|\son\w+=|<script(?! src=)", html), url


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1:9999", "", "127.0.0.1"])
def test_foreign_host_names_are_refused(one, host):
    """DNS rebinding: a hostile site's name that resolves to 127.0.0.1."""
    response = one.app.handle(Request("GET", "/", headers={"host": host}))
    assert response.status == 421 and b"Main site" not in response.body


def test_forms_need_the_token_and_the_same_origin(one, target_form):
    assert one.post("/targets", target_form, token=False).status == 403
    assert one.post("/targets", {**target_form, "csrf_token": "é"}, token=False).status == 403
    assert one.post("/targets", target_form, origin="https://evil.example").status == 403
    assert one.post("/targets", target_form, origin="null").status == 403
    assert len(one.env.store.list_targets()) == 1
    assert one.post("/targets", target_form, origin=f"http://{HOST}").status == 303


def test_actions_are_not_reachable_by_link(one):
    for url in ("/targets/T0001/run", "/targets/T0001/archive"):
        assert one.get(url).status == 405
    assert one.env.store.list_reports()[1] == 0


@pytest.mark.parametrize("url", [
    "/nope", "/targets/T9999", "/targets/T1", "/targets/T0001/", "/reports/RPT-1",
    "/reports/RPT-20261219-093000-T0001-MAN", "/static/app.py", "/static/..", "/compare?target=T9999",
    "/compare?before=x&after=y", "/targets/T9999/edit",
])  # fmt: skip
def test_unknown_addresses_are_404(one, url):
    assert one.get(url).status == 404


def test_unexpected_errors_do_not_leak_details(one, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("secret /home/alice")

    monkeypatch.setattr(one.env.store, "list_targets", broken)
    response = one.get("/targets")
    assert response.status == 500 and b"secret" not in response.body


def test_notices_come_from_a_fixed_list(one):
    assert "Changes saved." in one.text("/targets/T0001?notice=target-updated")
    assert "Call this number" not in one.text("/targets/T0001?notice=Call+this+number")


# ------------------------------------------------------------------------------------- targets
def test_empty_registry_explains_the_first_step(site):
    assert "Add your first target" in site.text("/")
    for url in ("/targets", "/schedules", "/reports", "/compare", "/audit"):
        site.text(url)
    assert "Add a target before" in site.text("/schedules/new")


def test_create_edit_archive_and_restore_a_target(site, target_form):
    response = site.post("/targets", {**target_form, "routes": "/login\n/api"})
    assert response.headers["Location"] == "/targets/T0001?notice=target-created"
    html = site.text("/targets/T0001")
    assert "Main site" in html and "/login" in html and "by alice" in html

    form = site.text("/targets/T0001/edit")
    assert "/login\n/api</textarea>" in form and 'value="Main site"' in form
    saved = site.post(
        "/targets/T0001/edit", {**target_form, "name": "Renamed", "fail_on": "low", "probe_404": ""}
    )
    assert saved.status == 303
    target = site.env.store.get_target("T0001")
    assert (target.name, target.fail_on, target.probe_404) == ("Renamed", "low", False)

    site.post("/targets/T0001/archive")
    assert "Renamed" not in site.text("/targets")
    assert "Renamed" in site.text("/targets?archived=1")
    assert site.post("/targets/T0001/run").status == 409
    site.post("/targets/T0001/restore")
    assert "Renamed" in site.text("/targets")


def test_invalid_target_form_shows_errors_and_keeps_the_input(site, target_form):
    response = site.post("/targets", {**target_form, "url": "ftp://x", "owner": "", "name": XSS})
    html = response.body.decode()
    assert response.status == 422 and site.env.store.list_targets() == []
    assert "The URL must start with https://" in html and 'aria-describedby="owner-error"' in html
    assert 'value="ftp://x"' in html and XSS not in html and "&lt;script&gt;" in html


def test_authorisation_must_be_confirmed(site, target_form):
    del target_form["authorised"]
    response = site.post("/targets", target_form)
    assert response.status == 422 and b"authorised-error" in response.body


def test_unresolvable_host_is_saved_with_a_warning(site, target_form):
    response = site.post("/targets", {**target_form, "url": "https://gone.invalid/"})
    assert "does not resolve" in site.text(response.headers["Location"])


def test_adding_hosts_later_needs_a_new_confirmation(one, target_form):
    form = {**target_form, "extra_hosts": "www.example.com"}
    del form["authorised"]
    assert one.post("/targets/T0001/edit", form).status == 422
    assert one.env.store.get_target("T0001").extra_hosts == []
    assert one.post("/targets/T0001/edit", {**form, "authorised": "on"}).status == 303
    assert "www.example.com" in one.env.store.list_audit()[0][0].detail
    # unchanged or fewer hosts do not widen the scope
    assert one.post("/targets/T0001/edit", form).status == 303


def test_private_targets_option_is_only_offered_when_the_operator_allows_it(make_env, target_form):
    assert 'name="allow_private"' not in Site(make_env()).text("/targets/new")
    site = Site(make_env(allow_private_targets=True))
    assert 'name="allow_private"' in site.text("/targets/new")


# ----------------------------------------------------------------------------- scans and reports
def test_scan_now_shows_progress_then_the_result(one):
    location = one.post("/targets/T0001/run").headers["Location"]
    waiting = one.text(location)
    assert "Waiting to start" in waiting and 'data-live="busy"' in waiting
    one.env.runner.scan_fn = scan_with(("CSP_MISSING", Severity.HIGH, {"directives": ["x"]}))
    one.env.scheduler.run_pending()
    done = one.text(location)
    assert "FAIL" in done and "Title of CSP_MISSING" in done and "data-live" not in done
    assert "FAIL" in one.text("/") and "FAIL" in one.text("/targets")


def test_second_click_does_not_queue_a_second_scan(one):
    one.post("/targets/T0001/run")
    assert "already-open" in one.post("/targets/T0001/run").headers["Location"]
    assert one.env.store.list_reports()[1] == 1


def test_cancel_a_queued_scan(one):
    location = one.post("/targets/T0001/run").headers["Location"]
    assert "notice=report-cancelled" in one.post(f"{location}/cancel").headers["Location"]
    assert "was cancelled" in one.text(location)
    assert "report-not-cancelled" in one.post(f"{location}/cancel").headers["Location"]


def test_scan_errors_are_shown_without_a_verdict(one):
    def refuse(url, opts, **kwargs):
        raise ScanError(f"target refused {XSS}")

    one.env.runner.scan_fn = refuse
    location = one.post("/targets/T0001/run").headers["Location"]
    one.env.scheduler.run_pending()
    html = one.text(location)
    assert "could not be completed" in html and "Scan error" in html and XSS not in html
    assert one.get(f"{location}/export/json").status == 404


def test_values_from_the_scanned_site_are_escaped(one):
    report = one.scan("T0001", ("CSP_MISSING", Severity.HIGH, {"value": XSS}))
    html = one.text(f"/reports/{report}")
    assert XSS not in html and "&lt;script&gt;alert(1)" in html
    assert 'href="javascript:' not in html and 'href="https://developer.mozilla.org/x"' in html


@pytest.mark.parametrize(
    "fmt,marker",
    [
        ("json", b'"schema_version"'),
        ("html", b"<!doctype html>"),
        ("sarif", b"2.1.0"),
        ("csv", b"rule_id"),
        ("md", b"# Security Headers Report"),
    ],
)
def test_exports_are_downloads(one, fmt, marker):
    report = one.scan("T0001", ("XCTO_MISSING", Severity.LOW, {}))
    assert f"/reports/{report}/export/{fmt}" in one.text(f"/reports/{report}")
    response = one.get(f"/reports/{report}/export/{fmt}")
    assert response.status == 200 and marker in response.body
    assert response.headers["Content-Disposition"] == (
        f'attachment; filename="{report}__app.example.com.{fmt}"'
    )
    assert one.get(f"/reports/{report}/export/exe").status == 404


def drop_result(site, report_id):
    with site.env.store.tx() as conn:
        conn.execute(
            "DELETE FROM report_results WHERE report_id = %s",
            (site.env.store.get_report(report_id).id,),
        )


def test_a_missing_result_file_is_explained(one):
    report = one.scan()
    drop_result(one, report)
    assert "stored result is missing" in one.text(f"/reports/{report}")
    assert one.get(f"/reports/{report}/export/json").status == 404


def test_report_filters_and_pages(one, target_form):
    one.post("/targets", {**target_form, "name": "Other", "url": "https://www.example.org/"})
    bad = one.scan("T0001", ("CSP_MISSING", Severity.HIGH, {}))
    good = one.scan("T0002")

    def shown(query):
        return set(re.findall(r'href="/reports/(RPT[^"/]+)"', one.text(f"/reports?{query}")))

    assert shown("") == {bad, good}
    assert shown("verdict=FAIL") == {bad} and shown("target=T0002") == {good}
    assert shown("q=example.org") == {good} and shown("status=queued") == set()
    assert shown("trigger=MAN&since=2026-12-19&until=2026-12-19") == {bad, good}
    assert shown("since=2026-12-20") == set() == shown("until=2026-12-18")
    assert "not a valid date" in one.text("/reports?since=yesterday")
    for _ in range(25):
        one.scan("T0002")
    first = one.text("/reports?target=T0002")
    assert "Page 1 of 2" in first and "/reports?target=T0002&amp;page=2" in first
    assert len(shown("target=T0002&page=2")) == 1
    for odd in ("0", "-1", "x", "²", "99999999999"):
        one.text(f"/reports?page={odd}")


def test_date_filters_use_the_display_time_zone(make_env, target_form):
    site = Site(make_env(scan_fn=scan_with(), display_timezone="Asia/Tokyo"))
    site.post("/targets", target_form)
    site.env.clock.advance(hours=8)  # 17:30 UTC is 02:30 the next day in Tokyo
    report = site.scan()
    assert report in site.text("/reports?since=2026-12-20")
    assert "2026-12-20 02:30" in site.text(f"/reports/{report}")


# ----------------------------------------------------------------------------------- comparison
def test_compare_two_reports_in_either_order(one):
    old = one.scan("T0001", ("XCTO_MISSING", Severity.LOW, {}), ("HSTS_MISSING", Severity.HIGH, {}))
    new = one.scan("T0001", ("CSP_MISSING", Severity.HIGH, {}), ("HSTS_MISSING", Severity.HIGH, {}))
    for before, after in ((old, new), (new, old)):
        html = one.text(f"/compare?before={before}&after={after}")
        sections = re.split(r"<h2>", html)[1:]
        assert "New problems (1)" in sections[0] and "CSP_MISSING" in sections[0]
        assert "Resolved (1)" in sections[1] and "XCTO_MISSING" in sections[1]
        assert "Still failing (1)" in sections[2] and "HSTS_MISSING" in sections[2]
    assert "1 new" in one.text(f"/reports/{new}")
    assert f'value="{new}" selected' in one.text("/compare?target=T0001")


def test_comparisons_that_make_no_sense_are_refused(one, target_form):
    one.post("/targets", {**target_form, "name": "Other"})
    a, b = one.scan("T0001"), one.scan("T0002")
    assert "two different reports" in one.text(f"/compare?before={a}&after={a}", 422)
    assert "same target" in one.text(f"/compare?before={a}&after={b}", 422)
    assert "at least two completed" in one.text("/compare?target=T0001")
    c = one.scan("T0001")
    drop_result(one, a)
    assert "no stored result" in one.text(f"/compare?before={a}&after={c}", 422)


def test_comparison_mentions_changed_settings(one, target_form):
    a = one.scan()
    one.post("/targets/T0001/edit", {**target_form, "fail_on": "low"})
    b = one.scan()
    assert "threshold changed" in one.text(f"/compare?before={a}&after={b}")


# ------------------------------------------------------------------------------------ schedules
def test_schedule_lifecycle(one):
    assert '<option value="T0001" selected>' in one.text("/schedules/new?target=T0001")
    response = one.post(
        "/schedules",
        {
            "target": "T0001",
            "when": "weekly",
            "time_of_day": "07:30",
            "weekdays": ["0", "4"],
            "timezone": "Europe/Paris",
        },
    )
    assert response.headers["Location"] == "/schedules?notice=schedule-created"
    for url in ("/schedules", "/targets/T0001", "/"):
        assert "Weekly on Mon, Fri at 07:30 (Europe/Paris)" in one.text(url)
    one.post("/schedules/S0001/disable")
    assert one.env.store.get_schedule("S0001").enabled is False
    assert "Turn on" in one.text("/schedules")
    one.post("/schedules/S0001/enable")
    assert one.env.store.get_schedule("S0001").enabled is True
    one.post("/schedules/S0001/delete")
    assert one.env.store.list_schedules() == []
    assert one.post("/schedules/S0001/delete").status == 404


def test_a_schedule_produces_reports(one):
    one.post(
        "/schedules",
        {
            "target": "T0001",
            "when": "interval",
            "interval_value": "1",
            "interval_unit": "hours",
            "timezone": "UTC",
        },
    )
    (report,) = one.env.scheduler.tick()
    one.env.scheduler.run_pending()
    assert "Periodic schedule (S0001)" in one.text(f"/reports/{report}")


def test_invalid_schedules_show_errors_and_keep_the_input(one):
    response = one.post("/schedules", {"target": "T0001", "when": "weekly", "time_of_day": "07:30"})
    html = response.body.decode()
    assert response.status == 422 and "Choose at least one weekday" in html
    assert re.search(r'value="weekly" checked', html) and 'value="07:30"' in html
    assert (
        one.post("/schedules", {"target": "T9999", "when": "daily", "time_of_day": "07:30"}).status
        == 422
    )
    assert one.env.store.list_schedules() == []


def test_a_finished_schedule_cannot_be_turned_on(one):
    one.post("/schedules", {"target": "T0001", "when": "once", "run_at": "2026-12-19T10:00"})
    one.env.scheduler.tick(one.env.clock.advance(minutes=30))
    assert one.post("/schedules/S0001/enable").status == 409
    assert one.post("/schedules/S0001/disable").status == 409


def test_schedule_codes_are_never_reused(one):
    form = {"when": "daily", "time_of_day": "07:30"}
    service, store = one.env.service, one.env.store
    service.create_schedule("T0001", form, "x")
    service.delete_schedule("S0001", "x")
    assert service.create_schedule("T0001", form, "x").code == "S0002"
    assert store.get_schedule("S0001") is None
    service.delete_schedule("S0002", "x")
    assert service.create_schedule("T0001", form, "x").code == "S0003"


def test_audit_log_lists_actions(one):
    one.scan()
    html = one.text("/audit")
    assert "target.create" in html and "report.queue" in html and "alice" in html


# --------------------------------------------------------------------------------------- charts
def test_dashboard_chart_counts_passes_and_failures(one):
    one.scan("T0001", ("CSP_MISSING", Severity.HIGH, {}))
    one.scan("T0001")
    one.scan("T0001")
    assert one.env.store.daily_verdicts(one.env.clock.now.replace(hour=0)) == {"2026-12-19": (2, 1)}
    assert "2026-12-19: 2 pass, 1 fail" in one.text("/")


@pytest.mark.parametrize(
    "maximum,step",
    [(0, 1), (1, 1), (4, 1), (5, 2), (8, 2), (17, 5), (40, 10), (41, 20), (900, 500)],
)
def test_axis_steps_are_clean(maximum, step):
    assert charts.axis_step(maximum) == step


def test_charts_handle_empty_input_and_refuse_markup():
    assert charts.findings_chart([]) == ""
    assert "<svg" in charts.verdict_chart([(date(2026, 12, 19), 0, 0)])
    with pytest.raises(ValueError):
        charts.findings_chart([(XSS, "x", 1, "/reports/x")])


# ------------------------------------------------------------------------------------ the server
@pytest.fixture
def live(store):
    with LiveServer(store, scan_fn=scan_with(("CSP_MISSING", Severity.HIGH, {}))) as server:
        yield server


def send(server, method, path, body=None, **headers):
    return server.send(method, path, body, **headers)


FORM = {"Content_Type": "application/x-www-form-urlencoded"}


def test_whole_flow_over_http(live, target_form):
    live.sign_in()
    _, page = send(live, "GET", "/targets/new")
    token = re.search(rb'name="csrf_token" value="([^"]+)"', page)[1].decode()
    body = urlencode({**target_form, "csrf_token": token})
    response, _ = send(live, "POST", "/targets", body, **FORM)
    assert response.status == 303
    response, _ = send(live, "POST", "/targets/T0001/run", urlencode({"csrf_token": token}), **FORM)
    location = response.getheader("Location")
    for _ in range(200):  # a worker thread picks the scan up by itself
        _, page = send(live, "GET", location)
        if b"data-live" not in page:
            break
        time.sleep(0.05)
    assert b"Title of CSP_MISSING" in page
    response, body = send(live, "GET", f"{location}/export/json")
    assert json.loads(body)["registry"]["target_code"] == "T0001"
    assert "attachment" in response.getheader("Content-Disposition")


def test_server_listens_on_loopback_only_and_hides_its_version(live):
    assert Settings().listen_host == "127.0.0.1"  # unless it is configured otherwise
    response, body = send(live, "HEAD", "/login")
    assert response.status == 200 and body == b"" and int(response.getheader("Content-Length")) > 0
    assert response.getheader("Server") == "sha-registry"


def test_bad_requests_are_refused(live):
    assert send(live, "POST", "/targets", Content_Length=str(MAX_BODY + 1), **FORM)[0].status == 413
    assert send(live, "POST", "/targets", "{}", Content_Type="application/json")[0].status == 415
    assert send(live, "POST", "/targets", b"a=\xff", **FORM)[0].status == 400
    assert (
        send(live, "POST", "/targets", "&".join("a=1" for _ in range(200)), **FORM)[0].status == 400
    )
    assert send(live, "POST", "/targets", "a=1", Content_Length="x", **FORM)[0].status == 400
    assert send(live, "GET", "/", Host="evil.example")[0].status == 421
    assert send(live, "PUT", "/")[0].status == 405


def test_a_second_server_cannot_take_the_same_port(live, store):
    with pytest.raises(OSError):
        build_server(Settings(port=live.port), store)


# ----------------------------------------------------------------------------------- the command
def test_serve_command_passes_its_options_and_stops_on_ctrl_c(store, database, monkeypatch):
    from security_headers_analyzer.cli import app
    from security_headers_analyzer.webapp import server

    seen = {}

    def interrupted(settings, opened):
        seen["caps"] = server.build_app(settings, opened).caps
        seen["workers"] = opened.live_workers(utcnow() - timedelta(minutes=1))
        raise KeyboardInterrupt

    monkeypatch.setattr(server, "serve", interrupted)
    set_database(monkeypatch, database)
    result = CliRunner().invoke(
        app,
        [
            "serve",
            "--port",
            "8799",
            "--timezone",
            "Europe/Paris",
            "--min-interval",
            "5",
            "--workers",
            "3",
            "--allow-private-targets",
        ],
    )
    assert result.exit_code in (0, 130), result.output
    assert "http://127.0.0.1:8799" in result.output and "WARNING" in result.output
    caps = seen["caps"]
    assert (caps.display_timezone, caps.min_interval_minutes) == ("Europe/Paris", 5)
    assert caps.allow_private_targets
    assert store.live_workers(utcnow() - timedelta(minutes=1)) == []  # signed off


@pytest.mark.parametrize("args", [["--timezone", "Nope/Zone"], ["--port", "0"], ["--workers", "0"]])
def test_serve_rejects_bad_options(args):
    from security_headers_analyzer.cli import app

    assert CliRunner().invoke(app, ["serve", *args]).exit_code == 2


def test_the_service_refuses_to_compare_different_targets(one, target_form):
    one.env.service.create_target({**target_form, "name": "Other"}, "x")
    a, b = one.scan("T0001"), one.scan("T0002")
    with pytest.raises(ValueError):
        one.env.service.compare_reports(one.env.store.get_report(a), one.env.store.get_report(b))
    with pytest.raises(FormError):
        one.env.service.update_target("T0001", {**target_form, "name": ""}, "x")
