"""Builds the services from the settings and runs the worker process."""

from __future__ import annotations

import logging
import secrets
import signal
import socket
import sys
import threading
import time
from collections.abc import Callable
from datetime import timedelta

from security_headers_analyzer.registry.accounts import AccountService
from security_headers_analyzer.registry.runner import ScanFn, ScanRunner
from security_headers_analyzer.registry.scheduler import Scheduler
from security_headers_analyzer.registry.service import Capabilities, RegistryService
from security_headers_analyzer.registry.store import Store, StoreUnavailable
from security_headers_analyzer.scanner import run_scan
from security_headers_analyzer.settings import Settings

log = logging.getLogger("security_headers_analyzer.processes")

WORKER_ALIVE = timedelta(seconds=90)  # a worker without a heartbeat for this long is gone


def capabilities(settings: Settings) -> Capabilities:
    return Capabilities(
        allow_private_targets=settings.allow_private_targets,
        min_interval_minutes=settings.min_interval_minutes,
        display_timezone=settings.timezone,
        max_targets=settings.max_targets,
    )


def open_store(settings: Settings, *, wait_seconds: float = 30.0) -> Store:
    """Connect and check the schema. Waits a little: the database may still be starting."""
    store = Store(settings.conninfo, pool_size=settings.db_pool_size)
    deadline = time.monotonic() + wait_seconds
    try:
        while True:
            try:
                store.check_schema()
                return store
            except StoreUnavailable:
                if time.monotonic() >= deadline:
                    raise
                log.warning("waiting for the database")
                time.sleep(1)
    except BaseException:
        store.close()
        raise


def make_scheduler(settings: Settings, store: Store, *, scan_fn: ScanFn = run_scan) -> Scheduler:
    service = RegistryService(store, capabilities(settings))
    accounts = make_accounts(settings, store)

    def housekeeping() -> None:
        now = service.clock()
        accounts.housekeeping()
        store.forget_workers(now - timedelta(days=1))
        if settings.report_retention_days:
            count = store.prune_reports(now - timedelta(days=settings.report_retention_days))
            if count:
                log.info("deleted %d old report(s)", count)

    return Scheduler(
        store,
        ScanRunner(service, scan_fn=scan_fn),
        workers=settings.worker_concurrency,
        poll_seconds=1.0,
        lease=timedelta(seconds=settings.worker_lease_seconds),
        max_attempts=settings.worker_max_attempts,
        # unique per start: a container that comes back must not claim to be its predecessor
        worker_id=f"{socket.gethostname()}:{secrets.token_hex(4)}",
        housekeeping=housekeeping,
    )


def make_accounts(settings: Settings, store: Store) -> AccountService:
    return AccountService(store, idle=settings.session_idle, max_age=settings.session_max)


def open_listener(host: str, port: int) -> socket.socket:
    """Bind the web server's port; raises OSError if another program already has it."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    listener = socket.socket(family, socket.SOCK_STREAM)
    try:
        if sys.platform == "win32":  # without this, Windows lets two servers share one port
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
    except OSError:
        listener.close()
        raise
    return listener


def on_termination(callback: Callable[[], None]) -> None:
    """Call *callback* for SIGTERM (docker stop) and Ctrl+C."""
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: callback())


def run_worker(settings: Settings) -> None:
    done = threading.Event()
    on_termination(done.set)
    with open_store(settings) as store:
        scheduler = make_scheduler(settings, store)
        scheduler.start()
        log.info(
            "worker started",
            extra={"worker": scheduler.worker_id, "concurrency": scheduler.workers},
        )
        while not done.wait(1.0):  # a wait without a limit would block Ctrl+C on Windows
            pass
        log.info("worker is stopping; running scans may finish first")
        scheduler.stop(settings.worker_shutdown_seconds)
        log.info("worker stopped")


def worker_is_healthy(settings: Settings) -> bool:
    """For the container health check: has a worker on this host reported in recently?"""
    with Store(settings.conninfo, pool_size=2) as store:
        now = RegistryService(store, capabilities(settings)).clock()
        return any(w.host == socket.gethostname() for w in store.live_workers(now - WORKER_ALIVE))
