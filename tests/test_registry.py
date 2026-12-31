import threading
import time

import pytest

from security_headers_analyzer.models import Finding, ScanResult, Severity, Status
from security_headers_analyzer.registry.legacy import LegacyFiles
from security_headers_analyzer.registry.service import (
    Capabilities,
    FormError,
    compare_results,
    finding_key,
    parse_schedule_form,
    parse_target_form,
)
from security_headers_analyzer.registry.store import escape_like


def fake_result(url="https://app.example.com/", fails=(), **kw):
    findings = [
        Finding(
            rule_id=rid,
            title=rid,
            category="c",
            status=Status.FAIL,
            severity=sev,
            confidence="high",
            priority="P2",
            asset=url,
            evidence=ev,
        )
        for rid, sev, ev in fails
    ]
    summary = {"fail": len(findings), "pass": 5, "not_applicable": 0, "not_assessed": 0}
    for s in Severity:
        summary[f"fail_{s.value}"] = sum(1 for f in findings if f.severity is s)
    return ScanResult(
        target=url,
        final_url=url,
        status_code=200,
        profile="web",
        findings=findings,
        summary=summary,
        requests_made=3,
        **kw,
    )


def ok_scan(*fails):
    def scan(url, opts, **kwargs):
        return fake_result(url, fails=fails)

    return scan


# ---------------------------------------------------------------------------- target form
def test_valid_target_form(target_form):
    fields, _ = parse_target_form(target_form, Capabilities(), resolve=False)
    assert fields["host"] == "app.example.com" and fields["url"] == "https://app.example.com/"
    assert fields["routes"] == [] and fields["probe_404"] is True and fields["max_requests"] == 20


def test_url_is_normalised(target_form):
    target_form["url"] = "HTTPS://App.Example.COM:443/Login?x=1#frag"
    fields, _ = parse_target_form(target_form, Capabilities(), resolve=False)
    assert fields["url"] == "https://app.example.com/Login?x=1"
    target_form["url"] = "http://app.example.com:8080/"
    assert (
        parse_target_form(target_form, Capabilities(), resolve=False)[0]["url"]
        == "http://app.example.com:8080/"
    )


@pytest.mark.parametrize(
    "field,value,key",
    [
        ("url", "ftp://app.example.com/", "url"),
        ("url", "javascript:alert(1)", "url"),
        ("url", "https://user:pw@app.example.com/", "url"),
        ("url", "https://localhost/", "url"),
        ("url", "https://app.example.com:99999/", "url"),
        ("url", "https:///nohost", "url"),
        ("url", "https://[::1]/", "url"),
        ("url", "https://app example.com/", "url"),
        ("url", "x" * 600, "url"),
        ("name", "", "name"),
        ("name", "x" * 81, "name"),
        ("name", "bad\x00name", "name"),
        ("owner", "ab", "owner"),
        ("environment", "moon", "environment"),
        ("profile", "nope", "profile"),
        ("fail_on", "bogus", "fail_on"),
        ("max_requests", "0", "max_requests"),
        ("max_requests", "101", "max_requests"),
        ("max_requests", "abc", "max_requests"),
        ("delay", "-1", "delay"),
        ("delay", "11", "delay"),
        ("routes", "http://evil.test/", "routes"),
        ("routes", "//evil.test", "routes"),
        ("extra_hosts", "not a host", "extra_hosts"),
        ("extra_hosts", "*.example.com", "extra_hosts"),
        ("notes", "x" * 1001, "notes"),
    ],
)
def test_invalid_target_fields_are_rejected(target_form, field, value, key):
    target_form[field] = value
    with pytest.raises(FormError) as exc:
        parse_target_form(target_form, Capabilities(), resolve=False)
    assert key in exc.value.errors


def test_authorisation_confirmation_is_mandatory(target_form):
    del target_form["authorised"]
    with pytest.raises(FormError) as exc:
        parse_target_form(target_form, Capabilities(), resolve=False)
    assert "authorised" in exc.value.errors


def test_too_many_routes_and_dedup(target_form):
    target_form["routes"] = "\n".join(f"/r{i}" for i in range(11))
    with pytest.raises(FormError):
        parse_target_form(target_form, Capabilities(), resolve=False)
    target_form["routes"] = "/a, /b\n/a"
    assert parse_target_form(target_form, Capabilities(), resolve=False)[0]["routes"] == [
        "/a",
        "/b",
    ]


def test_private_targets_need_the_operator_capability(target_form):
    target_form["url"] = "http://10.0.0.5/"
    with pytest.raises(FormError) as exc:
        parse_target_form(target_form, Capabilities())
    assert "url" in exc.value.errors
    target_form["allow_private"] = "on"
    with pytest.raises(FormError) as exc:
        parse_target_form(target_form, Capabilities(allow_private_targets=False))
    assert "allow_private" in exc.value.errors
    fields, _ = parse_target_form(target_form, Capabilities(allow_private_targets=True))
    assert fields["allow_private"] is True


def test_metadata_addresses_stay_refused_even_with_the_capability(target_form):
    target_form["url"] = "http://169.254.169.254/"
    target_form["allow_private"] = "on"
    with pytest.raises(FormError) as exc:
        parse_target_form(target_form, Capabilities(allow_private_targets=True))
    assert "url" in exc.value.errors


def test_unresolvable_host_is_only_a_warning(target_form):
    target_form["url"] = "https://does-not-exist.invalid/"
    fields, warnings = parse_target_form(target_form, Capabilities())
    assert fields["host"] == "does-not-exist.invalid" and warnings


# --------------------------------------------------------------------------- schedule form
def test_schedule_form_variants(clock):
    caps = Capabilities()
    assert parse_schedule_form({"when": "now"}, caps, clock.now) is None
    spec = parse_schedule_form(
        {"when": "once", "timezone": "Europe/Paris", "run_at": "2026-12-20T10:00"}, caps, clock.now
    )
    assert spec.run_at.isoformat() == "2026-12-20T09:00:00+00:00"  # 10:00 CET is 09:00Z
    spec = parse_schedule_form(
        {"when": "interval", "interval_value": "6", "interval_unit": "hours"}, caps, clock.now
    )
    assert spec.interval_minutes == 360
    spec = parse_schedule_form(
        {"when": "daily", "time_of_day": "07:30", "timezone": "UTC", "end_date": "2027-01-31"},
        caps,
        clock.now,
    )
    assert spec.end_at.isoformat().startswith("2027-01-31T23:59")
    spec = parse_schedule_form(
        {"when": "weekly", "time_of_day": "07:30", "weekdays": ["0", "4"]}, caps, clock.now
    )
    assert spec.weekdays == (0, 4)


@pytest.mark.parametrize(
    "form",
    [
        {"when": "nonsense"},
        {"when": ""},
        {"when": "once"},
        {"when": "once", "run_at": "tomorrow"},
        {"when": "once", "run_at": "2020-01-01T10:00"},
        {"when": "interval", "interval_value": "5", "interval_unit": "minutes"},
        {"when": "interval", "interval_value": "0", "interval_unit": "hours"},
        {"when": "interval", "interval_value": "x", "interval_unit": "hours"},
        {"when": "interval", "interval_value": "2", "interval_unit": "fortnights"},
        {"when": "daily", "time_of_day": "99:99"},
        {"when": "weekly", "time_of_day": "07:30"},
        {"when": "weekly", "time_of_day": "07:30", "weekdays": ["x"]},
        {"when": "daily", "time_of_day": "07:30", "timezone": "Nope/Zone"},
        {"when": "daily", "time_of_day": "07:30", "end_date": "31/01/2027"},
    ],
)
def test_invalid_schedule_forms(clock, form):
    with pytest.raises(FormError):
        parse_schedule_form(form, Capabilities(), clock.now)


def test_operator_sets_the_minimum_interval(clock):
    form = {"when": "interval", "interval_value": "5", "interval_unit": "minutes"}
    assert parse_schedule_form(form, Capabilities(min_interval_minutes=5), clock.now)


# ------------------------------------------------------------------------------------ store
def test_target_lifecycle_and_audit(make_env, target_form):
    env = make_env()
    target, _ = env.service.create_target(target_form, actor="alice")
    assert target.code == "T0001" and target.authorised_by == "alice"
    assert [t.code for t in env.store.list_targets()] == ["T0001"]
    updated = env.service.update_target(
        "T0001", {**target_form, "name": "Renamed", "fail_on": "medium"}, actor="alice"
    )
    assert updated.name == "Renamed" and updated.fail_on == "medium" and updated.url == target.url
    assert env.service.archive_target("T0001", True, "alice")
    assert env.store.list_targets() == []
    assert len(env.store.list_targets(include_archived=True)) == 1
    entries, total = env.store.list_audit()
    assert [e.action for e in entries][:3] == ["target.archive", "target.update", "target.create"]
    assert "authorisation confirmed" in entries[-1].detail and total == 3


def test_codes_are_never_reused(make_env, target_form):
    env = make_env()
    a, _ = env.service.create_target(target_form, "x")
    env.service.archive_target(a.code, True, "x")
    b, _ = env.service.create_target({**target_form, "name": "Second"}, "x")
    assert (a.code, b.code) == ("T0001", "T0002")


def test_target_limit(make_env, target_form):
    env = make_env(max_targets=1)
    env.service.create_target(target_form, "x")
    with pytest.raises(FormError):
        env.service.create_target(target_form, "x")


def test_report_queue_claim_and_one_run_per_target(make_env, target_form):
    env = make_env()
    env.service.create_target(target_form, "x")
    r1 = env.service.run_now("T0001", "x")
    r2 = env.service.run_now("T0001", "x")
    assert r1.report_id == "RPT-20261219-093000-T0001-MAN"
    assert r2.report_id == "RPT-20261219-093000-T0001-MAN-2"
    claimed = env.store.claim_next_queued(env.clock.now)
    assert claimed.report_id == r1.report_id and claimed.status == "running"
    assert env.store.claim_next_queued(env.clock.now) is None


def test_cancel_only_affects_queued_reports(make_env, target_form):
    env = make_env()
    env.service.create_target(target_form, "x")
    r = env.service.run_now("T0001", "x")
    assert env.service.cancel_report(r.report_id, "x") is True
    assert env.store.get_report(r.report_id).status == "cancelled"
    assert env.service.cancel_report(r.report_id, "x") is False


def test_interrupted_runs_are_failed_on_restart(make_env, target_form):
    env = make_env()
    env.service.create_target(target_form, "x")
    r = env.service.run_now("T0001", "x")
    env.store.claim_next_queued(env.clock.now)
    assert env.store.interrupt_running(env.clock.now) == 1
    rep = env.store.get_report(r.report_id)
    assert rep.status == "failed" and "restart" in rep.error


def test_list_reports_filters_pagination_and_like_escaping(make_env, target_form):
    env = make_env(scan_fn=ok_scan())
    env.service.create_target(target_form, "x")
    env.service.create_target(
        {**target_form, "name": "Other", "url": "https://www.example.org/"}, "x"
    )
    for code in ("T0001", "T0001", "T0002"):
        env.service.run_now(code, "x")
        env.clock.advance(seconds=5)
    env.scheduler.run_pending()
    reports, total = env.store.list_reports()
    assert total == 3 and len(reports) == 3
    assert env.store.list_reports(target="T0002")[1] == 1
    assert env.store.list_reports(trigger="PER")[1] == 0
    assert env.store.list_reports(verdict="PASS")[1] == 3
    assert env.store.list_reports(query="example.org")[1] == 1
    assert len(env.store.list_reports(limit=2, offset=0)[0]) == 2
    assert len(env.store.list_reports(limit=2, offset=2)[0]) == 1
    assert env.store.list_reports(query="%")[1] == 0 and env.store.list_reports(query="_")[1] == 0
    assert escape_like("50%_\\") == "50\\%\\_\\\\"
    assert env.store.list_reports(query="'; DROP TABLE reports; --")[1] == 0
    assert env.store.list_reports()[1] == 3


def test_previous_completed_and_history(make_env, target_form):
    env = make_env(scan_fn=ok_scan())
    env.service.create_target(target_form, "x")
    ids = []
    for _ in range(3):
        ids.append(env.service.run_now("T0001", "x").report_id)
        env.scheduler.run_pending()
        env.clock.advance(minutes=1)
    last = env.store.get_report(ids[2])
    assert env.store.previous_completed(last).report_id == ids[1]
    assert env.store.previous_completed(env.store.get_report(ids[0])) is None
    assert [r.report_id for r in env.store.target_history("T0001")] == ids


# --------------------------------------------------------------------------- report files
def test_report_files_are_confined_to_the_reports_directory(tmp_path):
    # results now live in PostgreSQL; the only reader of report files is the SQLite importer
    files = LegacyFiles(tmp_path)
    for bad in ("../../etc/passwd", "RPT-20261219-093000-T0001-MAN/../../x", "", "x"):
        with pytest.raises(ValueError):
            files.report_path(bad)
    path = files.report_path("RPT-20261219-093000-T0001-MAN")
    assert files.reports_dir.resolve() in path.parents
    rel = path.relative_to(files.reports_dir.resolve()).as_posix()
    assert rel == "2026/12/RPT-20261219-093000-T0001-MAN.json"


def test_run_stores_result_verdict_and_exports(make_env, target_form):
    env = make_env(
        scan_fn=ok_scan(
            ("XCTO_MISSING", Severity.LOW, {}), ("CSP_UNSAFE_INLINE", Severity.HIGH, {})
        )
    )
    env.service.create_target(target_form, "x")
    r = env.service.run_now("T0001", "x")
    assert env.scheduler.run_pending() == 1
    rep = env.store.get_report(r.report_id)
    assert rep.status == "completed" and rep.verdict == "FAIL"
    assert (rep.n_fail, rep.n_high, rep.n_low, rep.n_pass, rep.requests_made) == (2, 1, 1, 5, 3)
    assert rep.duration_seconds == 0
    result = env.service.load_result(rep)
    assert result.registry["report_id"] == r.report_id and result.registry["target_code"] == "T0001"
    for fmt, marker in (
        ("json", b'"schema_version"'),
        ("sarif", b"2.1.0"),
        ("csv", b"rule_id"),
        ("md", b"# Security Headers Report"),
        ("html", b"<!doctype html>"),
    ):
        body, _, name = env.service.export(rep, fmt)
        assert marker in body and name.startswith(f"{r.report_id}__app.example.com.")
    assert r.report_id.encode() in env.service.export(rep, "html")[0]
    with pytest.raises(KeyError):
        env.service.export(rep, "exe")


def test_verdict_respects_the_target_threshold(make_env, target_form):
    env = make_env(scan_fn=ok_scan(("XCTO_MISSING", Severity.LOW, {})))
    env.service.create_target({**target_form, "fail_on": "low"}, "x")
    env.service.create_target({**target_form, "name": "B", "fail_on": "high"}, "x")
    env.service.create_target({**target_form, "name": "C", "fail_on": "none"}, "x")
    ids = [env.service.run_now(c, "x").report_id for c in ("T0001", "T0002", "T0003")]
    env.scheduler.run_pending()
    assert [env.store.get_report(i).verdict for i in ids] == ["FAIL", "PASS", "PASS"]


def test_scan_errors_are_recorded_not_raised(make_env, target_form):
    from security_headers_analyzer.collector.errors import ScanError

    def failing(url, opts, **kw):
        raise ScanError("target refused: private address")

    def crashing(url, opts, **kw):
        raise RuntimeError("secret internal detail /home/user/x")

    env = make_env(scan_fn=failing)
    env.service.create_target(target_form, "x")
    r = env.service.run_now("T0001", "x")
    env.scheduler.run_pending()
    rep = env.store.get_report(r.report_id)
    assert rep.status == "failed" and rep.verdict is None and "target refused" in rep.error
    env.runner.scan_fn = crashing
    r2 = env.service.run_now("T0001", "x")
    env.scheduler.run_pending()
    rep2 = env.store.get_report(r2.report_id)
    assert rep2.status == "failed" and "RuntimeError" in rep2.error
    assert "secret internal detail" not in rep2.error


def test_runner_builds_a_scope_limited_to_the_target_hosts(make_env, target_form):
    seen = {}

    def spy(url, opts, **kw):
        seen["hosts"] = opts.scope.hosts()
        seen["allow_private"] = opts.allow_private
        seen["kw"] = kw
        return fake_result(url)

    env = make_env(scan_fn=spy)
    env.service.create_target(
        {**target_form, "extra_hosts": "www.example.com", "routes": "/login"}, "x"
    )
    env.service.run_now("T0001", "x")
    env.scheduler.run_pending()
    assert seen["hosts"] == ["app.example.com", "www.example.com"]
    assert seen["allow_private"] is False
    assert seen["kw"]["routes"] == ["/login"] and seen["kw"]["profile"] == "web"


def test_runner_ignores_allow_private_when_the_operator_did_not_enable_it(make_env, target_form):
    seen = {}

    def spy(url, opts, **kw):
        seen["ap"] = opts.allow_private
        return fake_result(url)

    env = make_env(scan_fn=spy, allow_private_targets=True)
    env.service.create_target(
        {**target_form, "url": "http://10.1.2.3/", "allow_private": "on"}, "x"
    )
    env.service.run_now("T0001", "x")
    env.scheduler.run_pending()
    assert seen["ap"] is True
    env.service.caps = Capabilities(allow_private_targets=False)  # restart without the flag
    env.service.run_now("T0001", "x")
    env.scheduler.run_pending()
    assert seen["ap"] is False


def test_archived_target_run_is_cancelled(make_env, target_form):
    env = make_env(scan_fn=ok_scan())
    env.service.create_target(target_form, "x")
    r = env.service.run_now("T0001", "x")
    env.store.set_target_archived("T0001", True, env.clock.now)
    env.scheduler.run_pending()
    assert env.store.get_report(r.report_id).status == "cancelled"


# ------------------------------------------------------------------------------- comparison
def test_finding_keys_and_comparison():
    a = fake_result(
        fails=[
            ("COOKIE_MISSING_SECURE", Severity.MEDIUM, {"cookie_name": "sid"}),
            ("XCTO_MISSING", Severity.LOW, {}),
        ]
    )
    b = fake_result(
        fails=[
            ("COOKIE_MISSING_SECURE", Severity.MEDIUM, {"cookie_name": "sid"}),
            ("COOKIE_MISSING_SECURE", Severity.MEDIUM, {"cookie_name": "other"}),
            ("CSP_MISSING", Severity.MEDIUM, {}),
        ]
    )
    cmp = compare_results(a, b)
    assert sorted(f.rule_id for f in cmp.new) == ["COOKIE_MISSING_SECURE", "CSP_MISSING"]
    assert [f.rule_id for f in cmp.resolved] == ["XCTO_MISSING"]
    assert [f.rule_id for f in cmp.unchanged] == ["COOKIE_MISSING_SECURE"]
    assert finding_key(a.failures()[0]) != finding_key(b.failures()[1])
    assert finding_key(a.failures()[0]) == finding_key(b.failures()[0])


def test_compare_with_previous_report(make_env, target_form):
    env = make_env()
    env.service.create_target(target_form, "x")
    env.runner.scan_fn = ok_scan(("XCTO_MISSING", Severity.LOW, {}))
    first = env.service.run_now("T0001", "x")
    env.scheduler.run_pending()
    env.clock.advance(minutes=5)
    env.runner.scan_fn = ok_scan(("CSP_MISSING", Severity.MEDIUM, {}))
    second = env.service.run_now("T0001", "x")
    env.scheduler.run_pending()
    prev, cmp = env.service.compare_with_previous(env.store.get_report(second.report_id))
    assert prev.report_id == first.report_id
    assert [f.rule_id for f in cmp.new] == ["CSP_MISSING"]
    assert [f.rule_id for f in cmp.resolved] == ["XCTO_MISSING"]
    assert env.service.compare_with_previous(env.store.get_report(first.report_id)) is None


# ------------------------------------------------------------------------------- scheduler
def schedule(env, when, **extra):
    return env.service.create_schedule("T0001", {"when": when, "timezone": "UTC", **extra}, "x")


def test_run_now_through_the_schedule_form_queues_a_manual_report(make_env, target_form):
    env = make_env()
    env.service.create_target(target_form, "x")
    report = schedule(env, "now")
    assert report.trigger == "MAN" and report.status == "queued"


def test_one_time_schedule_runs_once_at_the_right_moment(make_env, target_form):
    env = make_env(scan_fn=ok_scan())
    env.service.create_target(target_form, "x")
    s = schedule(env, "once", run_at="2026-12-19T10:00")
    assert s.code == "S0001" and s.next_run_at.hour == 10
    assert env.scheduler.tick(env.clock.advance(minutes=29)) == []
    created = env.scheduler.tick(env.clock.advance(minutes=1))
    assert created == ["RPT-20261219-100000-T0001-LAT"]
    env.scheduler.run_pending()
    after = env.store.get_schedule("S0001")
    assert after.status == "completed" and after.next_run_at is None and after.runs_created == 1
    assert after.last_report_id == created[0]
    assert env.scheduler.tick(env.clock.advance(hours=5)) == []


def test_interval_schedule_creates_periodic_reports(make_env, target_form):
    env = make_env(scan_fn=ok_scan())
    env.service.create_target(target_form, "x")
    schedule(env, "interval", interval_value="1", interval_unit="hours")
    ids = []
    for _ in range(3):
        ids += env.scheduler.tick(env.clock.now)
        env.scheduler.run_pending()
        env.clock.advance(hours=1)
    assert [i.split("-")[-1] for i in ids] == ["PER", "PER", "PER"]
    assert len(set(ids)) == 3
    sch = env.store.get_schedule("S0001")
    assert sch.status == "active" and sch.runs_created == 3


def test_stale_occurrences_are_skipped_or_marked_missed_after_downtime(make_env, target_form):
    env = make_env(scan_fn=ok_scan())
    env.service.create_target(target_form, "x")
    schedule(env, "once", run_at="2026-12-19T10:00")
    schedule(env, "interval", interval_value="1", interval_unit="hours")
    env.clock.advance(hours=6)
    assert env.scheduler.tick() == []
    once, periodic = env.store.get_schedule("S0001"), env.store.get_schedule("S0002")
    assert once.status == "missed" and once.enabled is False
    assert periodic.status == "active" and periodic.next_run_at > env.clock.now
    assert {e.action for e in env.store.list_audit()[0]} >= {"schedule.missed", "schedule.skipped"}


def test_overlapping_runs_are_not_piled_up(make_env, target_form):
    env = make_env(scan_fn=ok_scan())
    env.service.create_target(target_form, "x")
    schedule(env, "interval", interval_value="1", interval_unit="hours")
    assert len(env.scheduler.tick(env.clock.now)) == 1
    assert env.scheduler.tick(env.clock.advance(hours=1)) == []
    assert "previous scan still running" in env.store.list_audit()[0][0].detail
    env.scheduler.run_pending()
    assert len(env.scheduler.tick(env.clock.advance(hours=1))) == 1


def test_disable_enable_delete_and_archive(make_env, target_form):
    env = make_env(scan_fn=ok_scan())
    env.service.create_target(target_form, "x")
    schedule(env, "interval", interval_value="1", interval_unit="hours")
    assert env.service.set_schedule_enabled("S0001", False, "x")
    assert env.scheduler.tick(env.clock.advance(hours=2)) == []
    assert env.service.set_schedule_enabled("S0001", True, "x")
    assert env.store.get_schedule("S0001").status == "active"
    env.service.archive_target("T0001", True, "x")
    assert env.store.get_schedule("S0001").enabled is False
    assert env.scheduler.tick(env.clock.advance(hours=2)) == []
    assert env.service.delete_schedule("S0001", "x") and env.store.get_schedule("S0001") is None
    assert env.service.delete_schedule("S0001", "x") is False


def test_finished_one_time_schedule_cannot_be_re_enabled(make_env, target_form):
    env = make_env(scan_fn=ok_scan())
    env.service.create_target(target_form, "x")
    schedule(env, "once", run_at="2026-12-19T10:00")
    env.scheduler.tick(env.clock.advance(minutes=30))
    with pytest.raises(FormError):
        env.service.set_schedule_enabled("S0001", True, "x")


def test_background_threads_run_queued_reports_and_stop_cleanly(make_env, target_form):
    done = threading.Event()

    def slow(url, opts, **kw):
        time.sleep(0.05)
        done.set()
        return fake_result(url)

    env = make_env(scan_fn=slow)
    env.service.create_target(target_form, "x")
    r = env.service.run_now("T0001", "x")
    env.scheduler.start()
    try:
        assert done.wait(5)
        deadline = time.time() + 5
        while env.store.get_report(r.report_id).status != "completed" and time.time() < deadline:
            time.sleep(0.05)
        assert env.store.get_report(r.report_id).status == "completed"
        assert env.scheduler.is_running()
    finally:
        env.scheduler.stop()
    assert not env.scheduler.is_running()


def test_running_reports_are_failed_when_the_scheduler_starts(make_env, target_form):
    env = make_env(scan_fn=ok_scan())
    env.service.create_target(target_form, "x")
    r = env.service.run_now("T0001", "x")
    env.store.claim_next_queued(env.clock.now)  # simulates a crash mid-run
    env.scheduler.start()
    env.scheduler.stop()
    assert env.store.get_report(r.report_id).status == "failed"


def test_missing_input_is_handled(make_env, target_form):
    env = make_env()
    env.service.create_target(target_form, "x")
    with pytest.raises(FormError):
        env.service.create_schedule("T0001", {"when": "once", "run_at": ""}, "x")
    with pytest.raises(KeyError):
        env.service.create_schedule("T9999", {"when": "now"}, "x")
