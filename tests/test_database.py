"""PostgreSQL itself: migrations, permissions, limits, and the import from SQLite."""

import secrets
import sqlite3
from datetime import timedelta

import psycopg
import pytest
from old_registry import DONE, STUCK
from psycopg import errors, sql
from psycopg.conninfo import make_conninfo

from security_headers_analyzer.models import ScanResult
from security_headers_analyzer.registry import migrate as mig
from security_headers_analyzer.registry.legacy import ImportRefused, import_sqlite
from security_headers_analyzer.registry.store import Store, StoreUnavailable


@pytest.fixture
def empty(database):
    """An empty database next to the normal test database."""
    name = f"sha_test_{secrets.token_hex(6)}"
    with psycopg.connect(database, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    yield make_conninfo(database, dbname=name)
    with psycopg.connect(database, autocommit=True) as admin:
        admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


# ------------------------------------------------------------------------------------- migrations
def test_migrations_apply_once(empty):
    expected = [f"{m.version:04d}_{m.name}" for m in mig.available()]
    with Store(empty, pool_size=2) as store:
        with pytest.raises(mig.SchemaError, match="db migrate"):
            store.check_schema()
        assert mig.migrate(empty) == expected and mig.migrate(empty) == []
        store.check_schema()


def test_simultaneous_migrations_wait_for_each_other(empty):
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(4) as pool:
        done = list(pool.map(lambda _: mig.migrate(empty), range(4)))
    assert sum(map(bool, done)) == 1


def test_a_failed_migration_leaves_no_trace(empty, tmp_path):
    (tmp_path / "0001_one.sql").write_text("CREATE TABLE one (id int);")
    mig.migrate(empty, folder=tmp_path)
    (tmp_path / "0002_two.sql").write_text("CREATE TABLE two (id int); SELECT 1/0;")
    with pytest.raises(errors.DivisionByZero):
        mig.migrate(empty, folder=tmp_path)
    with psycopg.connect(empty) as conn:
        assert conn.execute("SELECT to_regclass('two')").fetchone() == (None,)
        assert conn.execute("SELECT count(*) FROM schema_migrations").fetchone() == (1,)


def test_changed_unknown_and_misnumbered_migrations_are_refused(empty, tmp_path):
    first = tmp_path / "0001_one.sql"
    first.write_bytes(b"CREATE TABLE one (id int);\n")
    mig.migrate(empty, folder=tmp_path)
    first.write_bytes(b"CREATE TABLE one (id int);\r\n")  # a Windows checkout is no change
    assert mig.migrate(empty, folder=tmp_path) == []
    first.write_text("CREATE TABLE one (id bigint);")
    with pytest.raises(mig.SchemaError, match="edited"):
        mig.migrate(empty, folder=tmp_path)
    first.unlink()
    with pytest.raises(mig.SchemaError, match="newer version"):
        mig.migrate(empty, folder=tmp_path)
    (tmp_path / "0003_three.sql").write_text("SELECT 1;")
    with pytest.raises(mig.SchemaError, match="gaps"):
        mig.available(tmp_path)


# ------------------------------------------------------------------------------------ permissions
def test_the_application_role_cannot_change_the_schema_or_the_audit_log(empty, clock):
    role = f"sha_role_{secrets.token_hex(4)}"
    with psycopg.connect(empty, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD 'test'").format(sql.Identifier(role)))
    try:
        mig.migrate(empty, app_role=role)
        with Store(make_conninfo(empty, user=role, password="test"), pool_size=2) as store:
            store.check_schema()
            store.audit(now=clock(), actor="a", action="b", subject="c")
            store.heartbeat("w", host="h", version="1", concurrency=1, now=clock())
            assert store.list_audit()[1] == 1 and store.forget_workers(clock.advance(days=1)) == 1
            for statement in (
                "UPDATE audit SET actor = 'x'",
                "DELETE FROM audit",
                "TRUNCATE audit",
                "DELETE FROM schema_migrations",
                "DROP TABLE reports",
                "CREATE TABLE x (id int)",
            ):
                with pytest.raises(errors.InsufficientPrivilege), store.tx() as conn:
                    conn.execute(statement)
    finally:
        with psycopg.connect(empty, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
            admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


# ------------------------------------------------------------------------------------- behaviour
def test_connections_have_limits(store):
    with store.tx() as conn:
        for name in ("statement_timeout", "lock_timeout", "idle_in_transaction_session_timeout"):
            assert conn.execute(f"SHOW {name}").fetchone()[name] != "0"
        assert conn.execute("SHOW timezone").fetchone()["TimeZone"] == "UTC"


def test_the_pool_replaces_broken_connections(store, database):
    store.ping()
    with psycopg.connect(database, autocommit=True) as admin:  # what a database restart does
        admin.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = current_database() AND pid <> pg_backend_pid()"
        )
    store.ping()


def test_an_unreachable_database_is_reported_without_details():
    with Store(
        "host=127.0.0.1 port=1 password=hunter2 dbname=x", pool_size=2, timeout=0.3
    ) as store:
        with pytest.raises(StoreUnavailable) as caught:
            store.ping()
    assert "hunter2" not in str(caught.value) and "127.0.0.1" not in str(caught.value)


def test_hostile_text_from_a_site_can_be_stored(make_env, target_form):
    nasty = "a\x00b' OR 1=1; -- \u2028 \U0001f600"

    def scan(url, opts, **kw):
        return ScanResult(
            target=url,
            final_url=url + nasty,
            status_code=200,
            profile="web",
            findings=[],
            summary={"pass": 1},
            requests_made=1,
        )

    env = make_env(scan_fn=scan)
    env.service.create_target(target_form, "x")
    rid = env.service.run_now("T0001", "x").report_id
    env.scheduler.run_pending()
    report = env.store.get_report(rid)
    assert report.status == "completed", report.error
    assert env.service.load_result(report).final_url.endswith(nasty)


# ------------------------------------------------------------------------------------- the import
def test_import_copies_everything_and_continues_the_numbers(old_registry, make_env, target_form):
    env = make_env()
    before = {p: p.read_bytes() for p in old_registry.rglob("*") if p.is_file()}
    assert import_sqlite(env.store, old_registry) == {
        "targets": 1,
        "schedules": 1,
        "reports": 2,
        "audit": 1,
        "results": 1,
    }
    assert {
        p: p.read_bytes() for p in old_registry.rglob("*") if p.is_file()
    } == before  # only read
    target = env.store.get_target("T0003")
    assert target.scope_hosts == ["shop.example.com", "www.example.com"]
    assert target.routes == ["/login"] and target.check_http_redirect is False
    assert target.authorised_at.isoformat() == "2026-12-01T08:00:00+00:00"
    assert env.store.get_schedule("S0002").spec["time_of_day"] == "07:30"
    assert env.service.load_result(env.store.get_report(DONE)).summary == {"pass": 4}
    assert env.store.get_report(STUCK).status == "failed"
    assert env.service.create_target({**target_form, "name": "New"}, "x")[0].code == "T0004"
    # S0005 was handed out and deleted: its number is not used again
    form = {"when": "daily", "time_of_day": "07:30"}
    assert env.service.create_schedule("T0003", form, "x").code == "S0006"


def test_import_refuses_a_registry_in_use_and_missing_files(
    old_registry, make_env, target_form, tmp_path
):
    env = make_env()
    with pytest.raises(ImportRefused, match="no registry"):
        import_sqlite(env.store, tmp_path / "nothing")
    env.service.create_target(target_form, "x")
    with pytest.raises(ImportRefused, match="empty one"):
        import_sqlite(env.store, old_registry)
    assert len(env.store.list_targets()) == 1


def test_a_broken_import_changes_nothing(old_registry, store):
    conn = sqlite3.connect(old_registry / "registry.sqlite3", isolation_level=None)
    conn.execute("UPDATE audit SET at = 'yesterday'")
    conn.close()
    with pytest.raises(ValueError):
        import_sqlite(store, old_registry)
    assert store.list_targets() == [] and store.counts(_long_ago())["reports_total"] == 0


def _long_ago():
    from security_headers_analyzer.registry.schedule import utcnow

    return utcnow() - timedelta(days=9999)
