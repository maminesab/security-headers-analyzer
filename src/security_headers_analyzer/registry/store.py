"""PostgreSQL persistence for targets, schedules, reports, the job queue and the audit log.

Every statement is static SQL with bound parameters (filters use the
"(%(param)s::text IS NULL OR column = %(param)s)" pattern), so no query is ever assembled from user
input. Connections come from a bounded pool, and every method is one short transaction, or
part of the one that its caller has opened with ``tx()``. The store is safe to share between threads
and any number of web and worker processes.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, fields
from datetime import datetime, timedelta

import psycopg
from psycopg.errors import UniqueViolation
from psycopg.rows import DictRow, dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool, PoolClosed, PoolTimeout

from security_headers_analyzer.registry import migrate
from security_headers_analyzer.registry import nomenclature as nom

# Server-side limits: a stuck query or a forgotten transaction must not block everyone else.
_SESSION_LIMITS = (
    "-c statement_timeout=30000 -c lock_timeout=10000 "
    "-c idle_in_transaction_session_timeout=60000 -c timezone=UTC"
)


class StoreUnavailable(RuntimeError):
    """The database cannot be reached or did not answer in time. Trying again later may work."""


@dataclass(frozen=True)
class Target:
    id: int
    code: str
    name: str
    url: str
    host: str
    extra_hosts: list[str]
    environment: str
    owner: str
    authorised_by: str
    authorised_at: datetime
    profile: str
    fail_on: str
    routes: list[str]
    probe_404: bool
    check_http_redirect: bool
    max_requests: int
    delay: float
    allow_private: bool
    archived: bool
    notes: str
    created_at: datetime
    updated_at: datetime

    @property
    def scope_hosts(self) -> list[str]:
        return [self.host, *self.extra_hosts]


@dataclass(frozen=True)
class Schedule:
    id: int
    code: str
    target_id: int
    target_code: str
    kind: str
    spec: dict
    description: str
    enabled: bool
    status: str  # active | completed | missed | disabled
    next_run_at: datetime | None
    last_run_at: datetime | None
    last_report_id: str | None
    runs_created: int
    created_at: datetime


@dataclass(frozen=True)
class Report:
    id: int
    report_id: str
    target_id: int
    target_code: str
    target_name: str
    target_host: str
    schedule_id: int | None
    schedule_code: str | None
    trigger: str
    status: str
    verdict: str | None
    fail_on: str
    profile: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    final_url: str | None
    http_status: int | None
    requests_made: int | None
    n_fail: int
    n_critical: int
    n_high: int
    n_medium: int
    n_low: int
    n_info: int
    n_pass: int
    error: str | None
    tool_version: str | None
    schema_version: str | None
    worker_id: str | None
    attempts: int

    @property
    def duration_seconds(self) -> int | None:
        if self.started_at and self.finished_at:
            return int((self.finished_at - self.started_at).total_seconds())
        return None


@dataclass(frozen=True)
class AuditEntry:
    at: datetime
    actor: str
    action: str
    subject: str
    detail: str


@dataclass(frozen=True)
class WorkerInfo:
    id: str
    host: str
    version: str
    concurrency: int
    started_at: datetime
    heartbeat_at: datetime


def _build(cls, row: dict):  # noqa: ANN001, ANN202
    """Make a dataclass from a row that may have more columns than the class has fields."""
    return cls(**{f.name: row[f.name] for f in fields(cls)})


def one(row: DictRow | None) -> DictRow:
    """The row of a statement that always returns one, such as a COUNT or INSERT ... RETURNING."""
    if row is None:
        raise LookupError("the statement returned no row")
    return row


def clean(text: str | None) -> str | None:
    """PostgreSQL text cannot hold NUL characters, but an error message from a site can."""
    return text.replace("\x00", "\\0") if text else text


_REPORT_SELECT = (
    "SELECT r.*, t.code AS target_code, t.name AS target_name, t.host AS target_host, "
    "s.code AS schedule_code FROM reports r JOIN targets t ON t.id = r.target_id "
    "LEFT JOIN schedules s ON s.id = r.schedule_id "
)
_SCHEDULE_SELECT = (
    "SELECT s.*, t.code AS target_code FROM schedules s JOIN targets t ON t.id = s.target_id "
)


def _q(*parts: str) -> str:
    """Join literal fragments at import time. Never used with runtime values."""
    return "".join(parts)


SQL_SCHEDULE_BY_ID = _q(_SCHEDULE_SELECT, "WHERE s.id = %s")
SQL_SCHEDULE_BY_CODE = _q(_SCHEDULE_SELECT, "WHERE s.code = %s")
SQL_SCHEDULE_LIST = _q(
    _SCHEDULE_SELECT,
    "WHERE (%(target)s::text IS NULL OR t.code = %(target)s) ",
    "AND (%(finished)s OR s.status = 'active') ORDER BY s.id",
)
SQL_SCHEDULE_DUE = _q(
    _SCHEDULE_SELECT,
    "WHERE s.enabled AND s.status = 'active' AND NOT t.archived ",
    "AND s.next_run_at <= %s ORDER BY s.next_run_at LIMIT 500",
)
# The update only succeeds while next_run_at is still the value the caller saw. That makes one
# occurrence fire once, however many schedulers run at the same time.
SQL_SCHEDULE_ADVANCE = (
    "UPDATE schedules SET next_run_at = %(next)s, status = %(status)s, "
    "enabled = CASE WHEN %(status)s = 'active' THEN enabled ELSE false END, "
    "last_run_at = COALESCE(%(ran)s::timestamptz, last_run_at), "
    "last_report_id = COALESCE(%(rid)s::text, last_report_id), "
    "runs_created = runs_created + CASE WHEN %(rid)s::text IS NULL THEN 0 ELSE 1 END "
    "WHERE code = %(code)s AND status = 'active' AND enabled "
    "AND next_run_at = %(expected)s RETURNING id"
)
SQL_REPORT_BY_RID = _q(_REPORT_SELECT, "WHERE r.report_id = %s")
SQL_REPORT_BY_ROWID = _q(_REPORT_SELECT, "WHERE r.id = %s")
SQL_REPORT_INSERT = (
    "INSERT INTO reports(report_id, target_id, schedule_id, trigger, status, fail_on, profile, "
    "created_at) VALUES (%s, %s, %s, %s, 'queued', %s, %s, %s) "
    "ON CONFLICT (report_id) DO NOTHING RETURNING id"
)
SQL_REPORT_CLAIM = (
    "UPDATE reports SET status = 'running', started_at = %(now)s, worker_id = %(worker)s, "
    "lease_expires_at = %(lease)s, attempts = attempts + 1 WHERE id = ("
    "SELECT r.id FROM reports r WHERE r.status = 'queued' AND NOT EXISTS ("
    "SELECT 1 FROM reports x WHERE x.target_id = r.target_id AND x.status = 'running') "
    "ORDER BY r.created_at, r.id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING id"
)
SQL_REPORT_FINISH = (
    "UPDATE reports SET status = %(status)s, verdict = %(verdict)s, finished_at = %(now)s, "
    "final_url = %(final_url)s, http_status = %(http_status)s, "
    "requests_made = %(requests_made)s, n_fail = %(n_fail)s, n_critical = %(n_critical)s, "
    "n_high = %(n_high)s, n_medium = %(n_medium)s, n_low = %(n_low)s, n_info = %(n_info)s, "
    "n_pass = %(n_pass)s, error = %(error)s, tool_version = %(tool_version)s, "
    "schema_version = %(schema_version)s, lease_expires_at = NULL "
    "WHERE report_id = %(rid)s AND status = 'running' AND attempts = %(attempt)s RETURNING id"
)
_REPORT_FILTER = _q(
    "WHERE (%(target)s::text IS NULL OR t.code = %(target)s) ",
    "AND (%(trigger)s::text IS NULL OR r.trigger = %(trigger)s) ",
    "AND (%(status)s::text IS NULL OR r.status = %(status)s) ",
    "AND (%(verdict)s::text IS NULL OR r.verdict = %(verdict)s) ",
    "AND (%(since)s::timestamptz IS NULL OR r.created_at >= %(since)s) ",
    "AND (%(until)s::timestamptz IS NULL OR r.created_at <= %(until)s) ",
    "AND (%(q)s::text IS NULL OR r.report_id ILIKE %(q)s OR t.name ILIKE %(q)s ",
    "OR t.host ILIKE %(q)s) ",
)
SQL_REPORT_COUNT = _q(
    "SELECT COUNT(*) AS n FROM reports r JOIN targets t ON t.id = r.target_id ", _REPORT_FILTER
)
SQL_REPORT_LIST = _q(
    _REPORT_SELECT,
    _REPORT_FILTER,
    "ORDER BY r.created_at DESC, r.id DESC LIMIT %(limit)s OFFSET %(offset)s",
)
SQL_REPORT_HISTORY = _q(
    _REPORT_SELECT,
    "WHERE t.code = %s AND r.status = 'completed' ORDER BY r.created_at DESC, r.id DESC LIMIT %s",
)
SQL_REPORT_PREVIOUS = _q(
    _REPORT_SELECT,
    "WHERE r.target_id = %s AND r.status = 'completed' AND (r.created_at, r.id) < (%s, %s) ",
    "ORDER BY r.created_at DESC, r.id DESC LIMIT 1",
)
SQL_DAILY_VERDICTS = (
    "SELECT to_char(created_at, 'YYYY-MM-DD') AS day, "  # the session time zone is UTC
    "COUNT(*) FILTER (WHERE verdict = 'PASS') AS passed, "
    "COUNT(*) FILTER (WHERE verdict = 'FAIL') AS failed "
    "FROM reports WHERE status = 'completed' AND created_at >= %s GROUP BY day ORDER BY day"
)
SQL_REPORT_LATEST = _q(
    _REPORT_SELECT,
    "WHERE r.id IN (SELECT MAX(id) FROM reports WHERE status = 'completed' GROUP BY target_id)",
)
SQL_COUNTS = (
    "SELECT (SELECT COUNT(*) FROM targets WHERE NOT archived) AS targets, "
    "(SELECT COUNT(*) FROM schedules WHERE enabled AND status = 'active') AS schedules, "
    "(SELECT COUNT(*) FROM reports) AS reports_total, "
    "(SELECT COUNT(*) FROM reports WHERE created_at >= %s) AS reports_recent, "
    "(SELECT COUNT(*) FROM reports WHERE status IN ('queued', 'running')) AS queued"
)
# The newest completed report of a target always stays: it is the target's current state.
SQL_REPORT_PRUNE = (
    "DELETE FROM reports WHERE id IN (SELECT id FROM reports r WHERE r.finished_at < %s "
    "AND r.id NOT IN (SELECT MAX(id) FROM reports WHERE status = 'completed' GROUP BY target_id) "
    "ORDER BY id LIMIT 1000)"
)


def escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _configure(conn: psycopg.Connection[DictRow]) -> None:
    conn.row_factory = dict_row


class Store:
    def __init__(self, conninfo: str, *, pool_size: int = 10, timeout: float = 5.0) -> None:
        self._joined = threading.local()  # the transaction this thread is in
        self.pool = ConnectionPool(
            conninfo,
            min_size=1,
            max_size=pool_size,
            timeout=timeout,
            max_idle=300,
            max_lifetime=1800,
            kwargs={"options": _SESSION_LIMITS, "connect_timeout": 5},
            connection_class=psycopg.Connection[DictRow],
            configure=_configure,
            check=ConnectionPool.check_connection,  # replaces connections a restart has cut
            open=True,
            name="sha",
        )

    def close(self) -> None:
        self.pool.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def tx(self) -> Iterator[psycopg.Connection[DictRow]]:
        """One transaction: commits at the end, rolls back on any exception.

        Inside another ``tx()`` of the same thread it joins that one. Use this to make a change
        and its audit entry one unit, and never do slow work (network, password hashing) inside.
        """
        conn = getattr(self._joined, "conn", None)
        if conn is not None:
            yield conn
            return
        try:
            with self.pool.connection() as conn:
                self._joined.conn = conn
                try:
                    yield conn
                finally:
                    self._joined.conn = None
        except (psycopg.OperationalError, psycopg.InterfaceError, PoolTimeout, PoolClosed) as exc:
            raise StoreUnavailable(f"database unavailable ({type(exc).__name__})") from exc

    def check_schema(self) -> None:
        """Raise migrate.SchemaError unless the database fits this version."""
        with self.tx() as conn:
            migrate.check(conn)

    def ping(self) -> None:
        with self.tx() as conn:
            conn.execute("SELECT 1")

    # ---- targets -------------------------------------------------------------------------
    def create_target(self, *, now: datetime, **f) -> Target:  # noqa: ANN003
        with self.tx() as conn:
            number = one(
                conn.execute(
                    "SELECT nextval(pg_get_serial_sequence('targets', 'id')) AS id"
                ).fetchone()
            )["id"]
            row = conn.execute(
                "INSERT INTO targets(id, code, name, url, host, extra_hosts, environment, owner, "
                "authorised_by, authorised_at, profile, fail_on, routes, probe_404, "
                "check_http_redirect, max_requests, delay, allow_private, notes, created_at, "
                "updated_at) VALUES (%(id)s, %(code)s, %(name)s, %(url)s, %(host)s, "
                "%(extra_hosts)s, %(environment)s, %(owner)s, %(authorised_by)s, %(now)s, "
                "%(profile)s, %(fail_on)s, %(routes)s, %(probe_404)s, %(check_http_redirect)s, "
                "%(max_requests)s, %(delay)s, %(allow_private)s, %(notes)s, %(now)s, %(now)s) "
                "RETURNING *",
                {
                    **f,
                    "id": number,
                    "code": nom.target_code(number),
                    "extra_hosts": Jsonb(f["extra_hosts"]),
                    "routes": Jsonb(f["routes"]),
                    "now": now,
                },
            ).fetchone()
        return _build(Target, one(row))

    def update_target(self, code: str, *, now: datetime, **f) -> Target | None:  # noqa: ANN003
        with self.tx() as conn:
            row = conn.execute(
                "UPDATE targets SET name = %(name)s, extra_hosts = %(extra_hosts)s, "
                "environment = %(environment)s, owner = %(owner)s, profile = %(profile)s, "
                "fail_on = %(fail_on)s, routes = %(routes)s, probe_404 = %(probe_404)s, "
                "check_http_redirect = %(check_http_redirect)s, "
                "max_requests = %(max_requests)s, delay = %(delay)s, notes = %(notes)s, "
                "updated_at = %(now)s WHERE code = %(code)s RETURNING *",
                {
                    **f,
                    "code": code,
                    "extra_hosts": Jsonb(f["extra_hosts"]),
                    "routes": Jsonb(f["routes"]),
                    "now": now,
                },
            ).fetchone()
        return _build(Target, row) if row else None

    def set_target_archived(self, code: str, archived: bool, now: datetime) -> bool:
        with self.tx() as conn:
            row = conn.execute(
                "UPDATE targets SET archived = %s, updated_at = %s WHERE code = %s RETURNING id",
                (archived, now, code),
            ).fetchone()
            if row and archived:  # an archived target must not keep running
                conn.execute(
                    "UPDATE schedules SET enabled = false, status = 'disabled' "
                    "WHERE target_id = %s AND status = 'active'",
                    (row["id"],),
                )
        return row is not None

    def get_target(self, code: str) -> Target | None:
        with self.tx() as conn:
            row = conn.execute("SELECT * FROM targets WHERE code = %s", (code,)).fetchone()
        return _build(Target, row) if row else None

    def lock_target(self, code: str) -> Target | None:
        """Like get_target, but others wait here until the caller's transaction ends.

        Whoever wants to queue a scan only if none is open must hold this lock while checking.
        """
        with self.tx() as conn:
            row = conn.execute(
                "SELECT * FROM targets WHERE code = %s FOR NO KEY UPDATE", (code,)
            ).fetchone()
        return _build(Target, row) if row else None

    def get_target_by_id(self, target_id: int) -> Target | None:
        with self.tx() as conn:
            row = conn.execute("SELECT * FROM targets WHERE id = %s", (target_id,)).fetchone()
        return _build(Target, row) if row else None

    def list_targets(self, *, include_archived: bool = False) -> list[Target]:
        with self.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM targets WHERE (%s OR NOT archived) ORDER BY id", (include_archived,)
            ).fetchall()
        return [_build(Target, r) for r in rows]

    # ---- schedules -----------------------------------------------------------------------
    def create_schedule(
        self,
        *,
        target_id: int,
        kind: str,
        spec: dict,
        description: str,
        next_run_at: datetime | None,
        now: datetime,
    ) -> Schedule:
        with self.tx() as conn:
            # a sequence never hands out the number of a deleted schedule
            number = one(
                conn.execute(
                    "SELECT nextval(pg_get_serial_sequence('schedules', 'id')) AS id"
                ).fetchone()
            )["id"]
            conn.execute(
                "INSERT INTO schedules(id, code, target_id, kind, spec, description, next_run_at, "
                "created_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    number,
                    nom.schedule_code(number),
                    target_id,
                    kind,
                    Jsonb(spec),
                    description,
                    next_run_at,
                    now,
                ),
            )
            row = one(conn.execute(SQL_SCHEDULE_BY_ID, (number,)).fetchone())
        return _build(Schedule, row)

    def get_schedule(self, code: str) -> Schedule | None:
        with self.tx() as conn:
            row = conn.execute(SQL_SCHEDULE_BY_CODE, (code,)).fetchone()
        return _build(Schedule, row) if row else None

    def list_schedules(
        self, *, target_code: str | None = None, include_finished: bool = True
    ) -> list[Schedule]:
        with self.tx() as conn:
            rows = conn.execute(
                SQL_SCHEDULE_LIST, {"target": target_code, "finished": include_finished}
            ).fetchall()
        return [_build(Schedule, r) for r in rows]

    def due_schedules(self, now: datetime) -> list[Schedule]:
        with self.tx() as conn:
            rows = conn.execute(SQL_SCHEDULE_DUE, (now,)).fetchall()
        return [_build(Schedule, r) for r in rows]

    def advance_schedule(
        self, schedule: Schedule, *, next_run_at: datetime | None, status: str
    ) -> bool:
        """Move past the current occurrence without a run; False if someone else already did."""
        with self.tx() as conn:
            row = conn.execute(
                SQL_SCHEDULE_ADVANCE,
                {
                    "code": schedule.code,
                    "expected": schedule.next_run_at,
                    "next": next_run_at,
                    "status": status,
                    "ran": None,
                    "rid": None,
                },
            ).fetchone()
        return row is not None

    def fire_schedule(
        self,
        schedule: Schedule,
        target: Target,
        *,
        trigger: str,
        now: datetime,
        next_run_at: datetime | None,
        status: str,
    ) -> Report | None:
        """Queue the due occurrence and move on, in one transaction; None if already fired."""
        with self.tx() as conn, conn.transaction():
            row = self._insert_report(conn, target, trigger, schedule.id, now)
            moved = conn.execute(
                SQL_SCHEDULE_ADVANCE,
                {
                    "code": schedule.code,
                    "expected": schedule.next_run_at,
                    "next": next_run_at,
                    "status": status,
                    "ran": now,
                    "rid": row["report_id"],
                },
            ).fetchone()
            if moved is None:
                raise psycopg.Rollback()
            return _build(Report, row)
        return None

    def set_schedule_enabled(
        self, code: str, enabled: bool, *, next_run_at: datetime | None
    ) -> bool:
        with self.tx() as conn:
            cur = conn.execute(
                "UPDATE schedules SET enabled = %(en)s, status = %(status)s, "
                "next_run_at = %(next)s WHERE code = %(code)s "
                "AND status IN ('active', 'disabled')",
                {
                    "code": code,
                    "en": enabled,
                    "status": "active" if enabled else "disabled",
                    "next": next_run_at if enabled else None,
                },
            )
        return cur.rowcount > 0

    def delete_schedule(self, code: str) -> bool:
        with self.tx() as conn:  # its reports stay (ON DELETE SET NULL)
            return conn.execute("DELETE FROM schedules WHERE code = %s", (code,)).rowcount > 0

    # ---- reports: queue ------------------------------------------------------------------
    def _insert_report(
        self,
        conn: psycopg.Connection[DictRow],
        target: Target,
        trigger: str,
        schedule_id: int | None,
        now: datetime,
    ) -> dict:
        for collision in range(999):
            rid = nom.report_id(now, target.code, trigger, collision)
            row = conn.execute(
                SQL_REPORT_INSERT,
                (rid, target.id, schedule_id, trigger, target.fail_on, target.profile, now),
            ).fetchone()
            if row:
                return one(conn.execute(SQL_REPORT_BY_ROWID, (row["id"],)).fetchone())
        raise ValueError(f"too many reports for {target.code} in one second")

    def create_report(
        self, *, target: Target, trigger: str, schedule_id: int | None, now: datetime
    ) -> Report:
        with self.tx() as conn:
            return _build(Report, self._insert_report(conn, target, trigger, schedule_id, now))

    def claim_next_queued(
        self,
        now: datetime,
        *,
        worker_id: str = "local",
        lease: timedelta = timedelta(minutes=2),
    ) -> Report | None:
        """Atomically lease the oldest queued report to a worker; one run per target at a time.

        SKIP LOCKED lets workers claim different reports without waiting for each other. Two
        workers can still pick two reports of one target in the same instant; the unique index
        refuses the second one, which then simply looks again.
        """
        for _ in range(5):
            try:
                with self.tx() as conn:
                    row = conn.execute(
                        SQL_REPORT_CLAIM, {"now": now, "worker": worker_id, "lease": now + lease}
                    ).fetchone()
                    if row is None:
                        return None
                    return _build(
                        Report, one(conn.execute(SQL_REPORT_BY_ROWID, (row["id"],)).fetchone())
                    )
            except UniqueViolation:
                continue
        return None

    def extend_leases(self, worker_id: str, report_ids: list[str], until: datetime) -> int:
        """Keep the leases of the given runs. Only name runs that are really being worked on."""
        with self.tx() as conn:
            return conn.execute(
                "UPDATE reports SET lease_expires_at = %s "
                "WHERE worker_id = %s AND status = 'running' AND report_id = ANY(%s)",
                (until, worker_id, report_ids),
            ).rowcount

    def finish_report(
        self,
        report: Report,
        *,
        now: datetime,
        status: str,
        verdict: str | None,
        summary: dict | None = None,
        final_url: str | None = None,
        http_status: int | None = None,
        requests_made: int | None = None,
        error: str | None = None,
        tool_version: str | None = None,
        schema_version: str | None = None,
        result: str | None = None,
    ) -> bool:
        """Store the outcome and the full result (JSON text) together.

        False means that this run lost its lease and the report belongs to another attempt now:
        a worker that was cut off for a while must not overwrite what happened since.
        """
        s = summary or {}
        with self.tx() as conn:
            row = conn.execute(
                SQL_REPORT_FINISH,
                {
                    "rid": report.report_id,
                    "attempt": report.attempts,
                    "status": status,
                    "verdict": verdict,
                    "now": now,
                    "final_url": clean(final_url),
                    "http_status": http_status,
                    "requests_made": requests_made,
                    "n_fail": s.get("fail", 0),
                    "n_critical": s.get("fail_critical", 0),
                    "n_high": s.get("fail_high", 0),
                    "n_medium": s.get("fail_medium", 0),
                    "n_low": s.get("fail_low", 0),
                    "n_info": s.get("fail_info", 0),
                    "n_pass": s.get("pass", 0),
                    "error": clean(error),
                    "tool_version": tool_version,
                    "schema_version": schema_version,
                },
            ).fetchone()
            if row and result is not None:
                conn.execute(
                    "INSERT INTO report_results(report_id, result) VALUES (%s, %s::json)",
                    (row["id"], result),
                )
        return row is not None

    def has_open_report(self, target_id: int) -> bool:
        with self.tx() as conn:
            row = conn.execute(
                "SELECT 1 FROM reports WHERE target_id = %s AND status IN ('queued', 'running') "
                "LIMIT 1",
                (target_id,),
            ).fetchone()
        return row is not None

    def cancel_queued(self, report_id: str, now: datetime) -> bool:
        with self.tx() as conn:
            return (
                conn.execute(
                    "UPDATE reports SET status = 'cancelled', finished_at = %s "
                    "WHERE report_id = %s AND status = 'queued'",
                    (now, report_id),
                ).rowcount
                > 0
            )

    def interrupt_running(self, now: datetime, worker_id: str | None = None) -> int:
        """Fail runs that can never finish: those of one restarted worker, or all of them."""
        with self.tx() as conn:
            return conn.execute(
                "UPDATE reports SET status = 'failed', finished_at = %(now)s, "
                "lease_expires_at = NULL, error = 'interrupted by a server restart' "
                "WHERE status = 'running' "
                "AND (%(worker)s::text IS NULL OR worker_id = %(worker)s)",
                {"now": now, "worker": worker_id},
            ).rowcount

    def release_running(self, worker_id: str) -> int:
        """On shutdown: put unfinished runs back so that another worker takes them at once."""
        with self.tx() as conn:
            return conn.execute(
                "UPDATE reports SET status = 'queued', started_at = NULL, worker_id = NULL, "
                "lease_expires_at = NULL WHERE status = 'running' AND worker_id = %s",
                (worker_id,),
            ).rowcount

    def recover_expired(self, now: datetime, max_attempts: int) -> list[tuple[str, str]]:
        """Runs whose worker disappeared: queue them again, or fail them after enough attempts.

        The limit matters: a report that crashes its worker must not take down every worker in
        turn forever. Returns (report ID, new status).
        """
        with self.tx() as conn:
            rows = conn.execute(
                "UPDATE reports SET "
                "status = CASE WHEN attempts >= %(max)s THEN 'failed' ELSE 'queued' END, "
                "finished_at = CASE WHEN attempts >= %(max)s THEN %(now)s::timestamptz END, "
                "error = CASE WHEN attempts >= %(max)s "
                "THEN 'the worker stopped unexpectedly during every attempt' END, "
                "worker_id = NULL, lease_expires_at = NULL "
                "WHERE id IN (SELECT id FROM reports WHERE status = 'running' "
                "AND lease_expires_at < %(now)s FOR UPDATE SKIP LOCKED) "
                "RETURNING report_id, status",
                {"now": now, "max": max_attempts},
            ).fetchall()
        return [(r["report_id"], r["status"]) for r in rows]

    # ---- reports: reading ----------------------------------------------------------------
    def get_result(self, report_row_id: int) -> str | None:
        """The stored scan result as JSON text."""
        with self.tx() as conn:
            row = conn.execute(
                "SELECT result::text AS result FROM report_results WHERE report_id = %s",
                (report_row_id,),
            ).fetchone()
        return row["result"] if row else None

    def get_report(self, report_id: str) -> Report | None:
        with self.tx() as conn:
            row = conn.execute(SQL_REPORT_BY_RID, (report_id,)).fetchone()
        return _build(Report, row) if row else None

    def list_reports(
        self,
        *,
        target: str | None = None,
        trigger: str | None = None,
        status: str | None = None,
        verdict: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        query: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[list[Report], int]:
        params = {
            "target": target or None,
            "trigger": trigger or None,
            "status": status or None,
            "verdict": verdict or None,
            "since": since,
            "until": until,
            "q": f"%{escape_like(query)}%" if query else None,
        }
        with self.tx() as conn:
            total = one(conn.execute(SQL_REPORT_COUNT, params).fetchone())["n"]
            rows = conn.execute(
                SQL_REPORT_LIST,
                {**params, "limit": max(1, min(limit, 200)), "offset": max(0, offset)},
            ).fetchall()
        return [_build(Report, r) for r in rows], total

    def target_history(self, target_code: str, limit: int = 30) -> list[Report]:
        """Completed reports for a target, oldest first (for trend charts)."""
        with self.tx() as conn:
            rows = conn.execute(SQL_REPORT_HISTORY, (target_code, limit)).fetchall()
        return [_build(Report, r) for r in reversed(rows)]

    def previous_completed(self, report: Report) -> Report | None:
        with self.tx() as conn:
            row = conn.execute(
                SQL_REPORT_PREVIOUS, (report.target_id, report.created_at, report.id)
            ).fetchone()
        return _build(Report, row) if row else None

    def latest_completed_by_target(self) -> dict[str, Report]:
        with self.tx() as conn:
            rows = conn.execute(SQL_REPORT_LATEST).fetchall()
        return {r["target_code"]: _build(Report, r) for r in rows}

    def daily_verdicts(self, since: datetime) -> dict[str, tuple[int, int]]:
        """UTC day -> (passed, failed) for completed reports; days without reports are absent."""
        with self.tx() as conn:
            rows = conn.execute(SQL_DAILY_VERDICTS, (since,)).fetchall()
        return {r["day"]: (r["passed"], r["failed"]) for r in rows}

    def counts(self, since: datetime) -> dict[str, int]:
        with self.tx() as conn:
            return one(conn.execute(SQL_COUNTS, (since,)).fetchone())

    def prune_reports(self, before: datetime) -> int:
        """Delete finished reports older than *before*, in small steps to keep locks short."""
        total = 0
        while True:
            with self.tx() as conn:
                count = conn.execute(SQL_REPORT_PRUNE, (before,)).rowcount
            total += count
            if count < 1000:
                return total

    # ---- workers -------------------------------------------------------------------------
    def heartbeat(
        self, worker_id: str, *, host: str, version: str, concurrency: int, now: datetime
    ) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT INTO workers(id, host, version, concurrency, started_at, heartbeat_at) "
                "VALUES (%(id)s, %(host)s, %(version)s, %(n)s, %(now)s, %(now)s) "
                "ON CONFLICT (id) DO UPDATE SET heartbeat_at = %(now)s",
                {"id": worker_id, "host": host, "version": version, "n": concurrency, "now": now},
            )

    def remove_worker(self, worker_id: str) -> None:
        with self.tx() as conn:
            conn.execute("DELETE FROM workers WHERE id = %s", (worker_id,))

    def live_workers(self, since: datetime) -> list[WorkerInfo]:
        with self.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM workers WHERE heartbeat_at >= %s ORDER BY started_at", (since,)
            ).fetchall()
        return [_build(WorkerInfo, r) for r in rows]

    def forget_workers(self, before: datetime) -> int:
        with self.tx() as conn:
            return conn.execute("DELETE FROM workers WHERE heartbeat_at < %s", (before,)).rowcount

    # ---- audit ---------------------------------------------------------------------------
    def audit(
        self, *, now: datetime, actor: str, action: str, subject: str, detail: str = ""
    ) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT INTO audit(at, actor, action, subject, detail) VALUES (%s, %s, %s, %s, %s)",
                (now, clean(actor[:120]), action[:60], clean(subject[:120]), clean(detail[:500])),
            )

    def list_audit(self, limit: int = 100, offset: int = 0) -> tuple[list[AuditEntry], int]:
        with self.tx() as conn:
            total = one(conn.execute("SELECT COUNT(*) AS n FROM audit").fetchone())["n"]
            rows = conn.execute(
                "SELECT * FROM audit ORDER BY id DESC LIMIT %s OFFSET %s",
                (max(1, min(limit, 500)), max(0, offset)),
            ).fetchall()
        return [_build(AuditEntry, r) for r in rows], total
