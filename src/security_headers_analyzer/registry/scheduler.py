"""Background work: turns due schedules into queued reports and runs them in worker threads.

Any number of these can run at once, in one process or on many machines. They coordinate only
through the database: a due occurrence can be fired once, a queued report can be claimed once, and
a claimed report is held by a lease that its worker keeps renewing while it scans.
"""

from __future__ import annotations

import logging
import socket
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta

from security_headers_analyzer import __version__
from security_headers_analyzer.registry import schedule as sched
from security_headers_analyzer.registry.runner import ScanRunner
from security_headers_analyzer.registry.store import Report, Store, StoreUnavailable

log = logging.getLogger("security_headers_analyzer.scheduler")

MAX_BACKOFF = 30.0
HOUSEKEEPING_SECONDS = 600.0


class Scheduler:
    def __init__(
        self,
        store: Store,
        runner: ScanRunner,
        *,
        workers: int = 2,
        tick_seconds: float = 15.0,
        poll_seconds: float = 0.5,
        grace: timedelta = timedelta(minutes=15),
        lease: timedelta = timedelta(minutes=2),
        max_attempts: int = 3,
        worker_id: str = "local",
        housekeeping: Callable[[], None] | None = None,
        clock: Callable[[], datetime] = sched.utcnow,
    ) -> None:
        self.store = store
        self.runner = runner
        self.workers = max(1, workers)
        self.tick_seconds = tick_seconds
        self.poll_seconds = poll_seconds
        self.grace = grace
        self.lease = lease
        self.max_attempts = max_attempts
        self.worker_id = worker_id
        self.housekeeping = housekeeping
        self.clock = clock
        self._stop = threading.Event()  # take no new work
        self._halt = threading.Event()  # also stop the heartbeat
        self._threads: list[threading.Thread] = []
        self._heart: threading.Thread | None = None
        self._active: set[str] = set()
        self._active_lock = threading.Lock()
        self._last_pass = time.monotonic()

    # ---- one scheduling pass (also called directly by tests) ---------------------------
    def tick(self, now: datetime | None = None) -> list[str]:
        """Create queued reports for due schedules. Returns the new report IDs."""
        now = now or self.clock()
        created: list[str] = []
        for schedule in self.store.due_schedules(now):
            try:
                with self.store.tx():  # the run and its audit entry belong together
                    report_id = self._fire(schedule, now)
            except StoreUnavailable:
                raise
            except Exception:  # one damaged schedule must not stop the others
                log.exception("cannot run schedule %s", schedule.code)
                continue
            if report_id:
                created.append(report_id)
        return created

    def _fire(self, schedule, now: datetime) -> str | None:  # noqa: ANN001
        assert schedule.next_run_at is not None
        nxt = sched.next_run(sched.spec_from_json(schedule.spec), now)
        status = "active" if nxt else "completed"

        def skip(action: str, detail: str, *, next_run_at=nxt, status=status) -> None:  # noqa: ANN001
            if self.store.advance_schedule(schedule, next_run_at=next_run_at, status=status):
                self._audit(action, schedule.code, detail)

        if now - schedule.next_run_at > self.grace:  # nobody was running: no stale runs
            if schedule.kind == "once":
                due = f"was due {schedule.next_run_at:%Y-%m-%d %H:%M} UTC"
                skip("schedule.missed", due, next_run_at=None, status="missed")
            else:
                skip("schedule.skipped", "stale occurrence skipped")
            return None
        target = self.store.lock_target(schedule.target_code)  # see run_unless_open
        if target is None or target.archived:
            self.store.advance_schedule(schedule, next_run_at=None, status="disabled")
            return None
        if self.store.has_open_report(target.id):
            if schedule.kind != "once":  # one-time runs wait for the next tick instead
                skip("schedule.skipped", "previous scan still running")
            return None
        report = self.store.fire_schedule(
            schedule,
            target,
            trigger="LAT" if schedule.kind == "once" else "PER",
            now=now,
            next_run_at=nxt,
            status=status,
        )
        if report is None:
            return None
        self._audit("report.queue", report.report_id, f"by schedule {schedule.code}")
        return report.report_id

    def recover(self, now: datetime | None = None) -> None:
        """Take over runs whose worker disappeared (crash, lost machine, lost network)."""
        with self.store.tx():
            recovered = self.store.recover_expired(now or self.clock(), self.max_attempts)
            for report_id, status in recovered:
                self._audit("report.recover", report_id, f"worker disappeared, now {status}")
        for report_id, status in recovered:
            log.warning("run lost its worker", extra={"report_id": report_id, "status": status})

    def run_pending(self, now: datetime | None = None) -> int:
        """Run queued reports in the calling thread (used by tests and demos)."""
        count = 0
        while self._run_one(now):
            count += 1
        return count

    def _run_one(self, now: datetime | None = None) -> bool:
        report = self.store.claim_next_queued(
            now or self.clock(), worker_id=self.worker_id, lease=self.lease
        )
        if report is None:
            return False
        self._execute(report)
        return True

    def _execute(self, report: Report) -> None:
        with self._active_lock:
            self._active.add(report.report_id)
        try:
            log.info(
                "scan started",
                extra={"report_id": report.report_id, "attempt": report.attempts},
            )
            self.runner.execute(report)
        finally:
            with self._active_lock:
                self._active.discard(report.report_id)

    def _audit(self, action: str, subject: str, detail: str) -> None:
        self.store.audit(
            now=self.clock(), actor="scheduler", action=action, subject=subject, detail=detail
        )

    # ---- threads -------------------------------------------------------------------------
    def is_running(self) -> bool:
        return any(t.is_alive() for t in self._threads)

    def is_healthy(self) -> bool:
        """All threads are alive and the scheduling loop is not stuck."""
        stuck = time.monotonic() - self._last_pass > self.tick_seconds + 120
        return bool(self._threads) and all(t.is_alive() for t in self._threads) and not stuck

    def start(self) -> None:
        # only runs of this same worker name: others are alive and working
        interrupted = self.store.interrupt_running(self.clock(), self.worker_id)
        if interrupted:
            log.warning("marked %d interrupted run(s) as failed", interrupted)
        self._stop.clear()
        self._halt.clear()
        self._last_pass = time.monotonic()
        jobs = [("sha-scheduler", self._pass)]
        jobs += [(f"sha-worker-{i}", self._work) for i in range(self.workers)]
        self._threads = [
            threading.Thread(target=self._loop, args=(step,), name=name, daemon=True)
            for name, step in jobs
        ]
        for t in self._threads:
            t.start()
        self._heart = threading.Thread(target=self._heartbeat_loop, name="sha-heart", daemon=True)
        self._heart.start()

    def request_stop(self) -> None:
        """Take no new work. Safe to call from a signal handler."""
        self._stop.set()

    def stop(self, timeout: float = 5.0) -> None:
        """Let running scans finish within *timeout*, then hand the rest to another worker."""
        self._stop.set()
        deadline = time.monotonic() + timeout
        for t in self._threads:
            t.join(max(0.0, deadline - time.monotonic()))
        self._halt.set()
        if self._heart:
            self._heart.join(5)
        self._threads = []
        self._heart = None
        try:
            released = self.store.release_running(self.worker_id)
            if released:
                log.warning("put %d unfinished run(s) back into the queue", released)
            self.store.remove_worker(self.worker_id)
        except Exception:  # the lease ends by itself, so the runs are not lost
            log.exception("could not sign off cleanly")

    def _loop(self, step: Callable[[], float]) -> None:
        """Repeat *step* until stopped; after errors wait longer and longer, up to a limit."""
        failures = 0
        while not self._stop.is_set():
            try:
                pause = step()
                failures = 0
            except Exception:  # keep the thread alive whatever happens
                log.exception("%s failed", threading.current_thread().name)
                pause = min(MAX_BACKOFF, 2.0**failures)
                failures = min(failures + 1, 10)
            self._stop.wait(pause)

    def _pass(self) -> float:
        self._last_pass = time.monotonic()
        self.recover()
        self.tick()
        return self.tick_seconds

    def _work(self) -> float:
        return 0.0 if self._run_one() else self.poll_seconds

    def _heartbeat_loop(self) -> None:
        """Own thread: a slow scan or a long scheduling pass must not cost the lease."""
        interval = min(15.0, self.lease.total_seconds() / 4)
        next_cleanup = 0.0
        while True:
            try:
                now = self.clock()
                with self._active_lock:
                    active = sorted(self._active)
                if active:
                    self.store.extend_leases(self.worker_id, active, now + self.lease)
                if self.is_healthy() or self._stop.is_set():
                    self.store.heartbeat(
                        self.worker_id, host=socket.gethostname(), version=__version__,
                        concurrency=self.workers, now=now,
                    )  # fmt: skip
                if self.housekeeping and time.monotonic() >= next_cleanup:
                    next_cleanup = time.monotonic() + HOUSEKEEPING_SECONDS
                    self.housekeeping()
            except Exception:
                log.exception("heartbeat failed")
            if self._halt.wait(interval):
                return
