"""The job queue with several workers: claims, leases, recovery, schedules and shutdown."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest

from security_headers_analyzer.models import ScanResult
from security_headers_analyzer.registry.runner import ScanRunner
from security_headers_analyzer.registry.scheduler import Scheduler
from security_headers_analyzer.registry.store import StoreUnavailable

LEASE = timedelta(minutes=2)


def result(url="https://app.example.com/", **extra):
    return ScanResult(
        target=url,
        final_url=url,
        status_code=200,
        profile="web",
        findings=[],
        summary={"pass": 1},
        requests_made=1,
        **extra,
    )


@pytest.fixture
def env(make_env, target_form):
    env = make_env(scan_fn=lambda url, opts, **kw: result(url))
    for i in range(6):
        env.service.create_target({**target_form, "name": f"Site {i}"}, "x")
    return env


def together(count, action):
    """Run action(i) in *count* threads that all start at the same moment."""
    barrier = threading.Barrier(count)

    def go(i):
        barrier.wait(10)
        return action(i)

    with ThreadPoolExecutor(count) as pool:
        return list(pool.map(go, range(count)))


def wait_for(condition, seconds=10.0):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.02)


def status(env, report_id):
    return env.store.get_report(report_id).status


def test_workers_never_claim_the_same_report(env):
    now = env.clock()
    queued = {env.service.run_now(f"T000{i}", "x").report_id for i in range(1, 7)}
    claimed = together(
        8, lambda i: env.store.claim_next_queued(now, worker_id=f"w{i}", lease=LEASE)
    )
    ids = [r.report_id for r in claimed if r]
    while (more := env.store.claim_next_queued(now, worker_id="late")) is not None:
        ids.append(more.report_id)
    assert sorted(ids) == sorted(queued)


def test_one_target_is_never_scanned_twice_at_once(env):
    target = env.store.get_target("T0001")
    for _ in range(5):
        env.store.create_report(target=target, trigger="MAN", schedule_id=None, now=env.clock())
    for _ in range(5):
        claimed = together(6, lambda i: env.store.claim_next_queued(env.clock(), worker_id=f"w{i}"))
        running = [r for r in claimed if r]
        assert len(running) == 1
        assert env.store.finish_report(
            running[0], now=env.clock(), status="completed", verdict="PASS"
        )


def test_a_due_schedule_fires_once_with_many_schedulers(env):
    env.service.create_schedule("T0001", {"when": "daily", "time_of_day": "10:00"}, "x")
    now = env.clock.advance(minutes=31)
    schedulers = [
        Scheduler(env.store, env.runner, clock=env.clock, worker_id=f"w{i}") for i in range(6)
    ]
    created = together(6, lambda i: schedulers[i].tick(now))
    assert sum(map(len, created)) == 1
    schedule = env.store.get_schedule("S0001")
    assert schedule.runs_created == 1 and schedule.next_run_at > now
    assert env.store.list_reports()[1] == 1


def test_simultaneous_reports_get_different_ids(env):
    target = env.store.get_target("T0001")
    reports = together(
        8,
        lambda i: env.store.create_report(
            target=target, trigger="MAN", schedule_id=None, now=env.clock()
        ),
    )
    assert len({r.report_id for r in reports}) == 8


def test_a_lost_worker_is_replaced_and_its_late_result_dropped(env):
    rid = env.service.run_now("T0001", "x").report_id
    first = env.store.claim_next_queued(env.clock(), worker_id="w1", lease=LEASE)
    env.scheduler.recover()
    assert status(env, rid) == "running"  # the lease still holds
    env.clock.advance(minutes=3)
    env.scheduler.recover()
    assert status(env, rid) == "queued"
    second = env.store.claim_next_queued(env.clock(), worker_id="w2", lease=LEASE)
    assert (second.report_id, second.attempts) == (rid, 2)
    late = env.store.finish_report(
        first, now=env.clock(), status="failed", verdict=None, error="old"
    )
    assert late is False and status(env, rid) == "running"
    assert env.store.finish_report(
        second,
        now=env.clock(),
        status="completed",
        verdict="PASS",
        result=result().model_dump_json(),
    )
    assert env.service.load_result(env.store.get_report(rid)) is not None
    assert "report.recover" in {e.action for e in env.store.list_audit()[0]}


def test_a_report_that_kills_its_workers_is_given_up(env):
    rid = env.service.run_now("T0001", "x").report_id
    for _ in range(env.scheduler.max_attempts):
        assert status(env, rid) == "queued"
        assert env.store.claim_next_queued(env.clock(), worker_id="w", lease=LEASE)
        env.clock.advance(minutes=3)
        env.scheduler.recover()
    report = env.store.get_report(rid)
    assert report.status == "failed" and "every attempt" in report.error
    assert not env.store.has_open_report(report.target_id)


def test_renewed_leases_do_not_expire(env):
    rid = env.service.run_now("T0001", "x").report_id
    env.store.claim_next_queued(env.clock(), worker_id="w1", lease=LEASE)
    env.clock.advance(minutes=1)
    assert env.store.extend_leases("w1", [rid], env.clock() + LEASE) == 1
    assert env.store.extend_leases("w2", [rid], env.clock() + LEASE) == 0
    env.clock.advance(seconds=90)
    env.scheduler.recover()
    assert status(env, rid) == "running"


def threaded(env, scan, **options):
    runner = ScanRunner(env.service, clock=env.clock, scan_fn=scan)
    return Scheduler(
        env.store, runner, clock=env.clock, tick_seconds=0.05, poll_seconds=0.02, **options
    )


def test_workers_scan_in_parallel(env):
    barrier = threading.Barrier(3)  # only passes when three scans run at the same time

    def scan(url, opts, **kw):
        barrier.wait(10)
        return result(url)

    ids = [env.service.run_now(f"T000{i}", "x").report_id for i in range(1, 4)]
    scheduler = threaded(env, scan, workers=3)
    scheduler.start()
    try:
        wait_for(lambda: all(status(env, i) == "completed" for i in ids))
        assert scheduler.is_healthy()
        assert [w.concurrency for w in env.store.live_workers(env.clock())] == [3]
    finally:
        scheduler.stop()
    assert env.store.live_workers(env.clock()) == []


def test_shutdown_lets_a_running_scan_finish(env):
    started, finish = threading.Event(), threading.Event()

    def scan(url, opts, **kw):
        started.set()
        finish.wait(10)
        return result(url)

    rid = env.service.run_now("T0001", "x").report_id
    scheduler = threaded(env, scan)
    scheduler.start()
    assert started.wait(10)
    scheduler.request_stop()
    waiting = env.service.run_now("T0002", "x").report_id  # comes in while it is stopping
    threading.Timer(0.2, finish.set).start()
    scheduler.stop(timeout=10)
    assert status(env, rid) == "completed" and status(env, waiting) == "queued"


def test_shutdown_hands_a_long_scan_to_another_worker(env):
    started, finish = threading.Event(), threading.Event()

    def scan(url, opts, **kw):
        started.set()
        finish.wait(10)
        return result(url)

    rid = env.service.run_now("T0001", "x").report_id
    scheduler = threaded(env, scan, workers=1)
    scheduler.start()
    assert started.wait(10)
    threads = list(scheduler._threads)
    scheduler.stop(timeout=0.1)
    assert status(env, rid) == "queued"
    finish.set()  # the old scan ends after all: it must not touch the report any more
    for thread in threads:
        thread.join(10)
    assert status(env, rid) == "queued"
    env.scheduler.run_pending()
    assert status(env, rid) == "completed"


def test_worker_threads_survive_a_database_outage(env, monkeypatch):
    monkeypatch.setattr("security_headers_analyzer.registry.scheduler.MAX_BACKOFF", 0.05)
    real, calls = env.store.claim_next_queued, []

    def flaky(*args, **kwargs):
        calls.append(1)
        if len(calls) < 6:
            raise StoreUnavailable("down")
        return real(*args, **kwargs)

    monkeypatch.setattr(env.store, "claim_next_queued", flaky)
    rid = env.service.run_now("T0001", "x").report_id
    scheduler = threaded(env, lambda url, opts, **kw: result(url))
    scheduler.start()
    try:
        wait_for(lambda: status(env, rid) == "completed")
    finally:
        scheduler.stop()


def test_a_result_that_cannot_be_stored_is_scanned_again(env, monkeypatch):
    rid = env.service.run_now("T0001", "x").report_id
    real = env.store.finish_report

    def down(*args, **kwargs):
        raise StoreUnavailable("down")

    monkeypatch.setattr(env.store, "finish_report", down)
    with pytest.raises(StoreUnavailable):
        env.scheduler.run_pending()
    monkeypatch.setattr(env.store, "finish_report", real)
    env.clock.advance(minutes=3)
    env.scheduler.recover()
    env.scheduler.run_pending()
    assert status(env, rid) == "completed" and env.store.get_report(rid).attempts == 2


def test_one_damaged_schedule_does_not_stop_the_others(env):
    for code in ("T0001", "T0002"):
        env.service.create_schedule(code, {"when": "daily", "time_of_day": "10:00"}, "x")
    with env.store.tx() as conn:
        conn.execute("UPDATE schedules SET spec = '{\"kind\": \"nonsense\"}' WHERE code = 'S0001'")
    assert len(env.scheduler.tick(env.clock.advance(minutes=31))) == 1


def test_housekeeping_runs_in_the_background(env):
    called = threading.Event()
    scheduler = threaded(env, lambda url, opts, **kw: result(url), housekeeping=called.set)
    scheduler.start()
    try:
        assert called.wait(10)
    finally:
        scheduler.stop()


def test_retention_keeps_the_latest_result_of_every_target(env):
    ids = []
    for _ in range(3):
        ids.append(env.service.run_now("T0001", "x").report_id)
        env.scheduler.run_pending()
        env.clock.advance(days=10)
    assert env.store.prune_reports(env.clock() - timedelta(days=15)) == 2
    assert env.store.get_report(ids[2]) and not env.store.get_report(ids[0])
    env.clock.advance(days=100)
    assert env.store.prune_reports(env.clock()) == 0
    assert env.service.load_result(env.store.get_report(ids[2])) is not None
