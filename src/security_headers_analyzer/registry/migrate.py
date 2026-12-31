"""Schema migrations: numbered SQL files, each applied once and in one transaction.

Forward only. A migration that was applied must never be edited, so its checksum is recorded and
compared. To go back to an older version, restore the backup taken before the upgrade.
"""

from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql
from psycopg.rows import tuple_row

log = logging.getLogger("security_headers_analyzer.migrate")

FOLDER = Path(__file__).parent / "migrations"
_NAME = re.compile(r"(\d{4})_([a-z0-9_]+)\.sql")
_LOCK = 7_350_021  # any fixed number: two migrations at once must wait for each other


class SchemaError(RuntimeError):
    """The database schema does not fit this version of the application."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    text: str

    @property
    def checksum(self) -> str:
        return hashlib.sha256(self.text.encode()).hexdigest()


def available(folder: Path = FOLDER) -> list[Migration]:
    found = []
    for path in sorted(folder.glob("*.sql")):
        match = _NAME.fullmatch(path.name)
        if match is None:
            raise SchemaError(f"unexpected migration file name: {path.name}")
        # read_text() turns CRLF into LF, so a Windows checkout has the same checksum
        found.append(Migration(int(match[1]), match[2], path.read_text("utf-8")))
    if [m.version for m in found] != list(range(1, len(found) + 1)):
        raise SchemaError("migrations must be numbered 0001, 0002, ... without gaps")
    return found


def _applied(conn: psycopg.Connection[Any]) -> dict[int, str]:
    with conn.cursor(row_factory=tuple_row) as cur:  # whatever kind of rows the caller uses
        exists = cur.execute("SELECT to_regclass('schema_migrations')").fetchone()
        if exists is None or exists[0] is None:
            return {}
        return dict(cur.execute("SELECT version, checksum FROM schema_migrations").fetchall())


def pending(conn: psycopg.Connection[Any], migrations: list[Migration]) -> list[Migration]:
    """Migrations still to apply; raises when the database is newer or was changed by hand."""
    applied = _applied(conn)
    known = {m.version: m for m in migrations}
    newer = sorted(set(applied) - set(known))
    if newer:
        raise SchemaError(
            f"the database was migrated by a newer version of the application (migration "
            f"{newer[-1]:04d}); deploy that version or restore an older backup"
        )
    for version, checksum in applied.items():
        if known[version].checksum != checksum:
            raise SchemaError(f"migration {version:04d} was edited after it had been applied")
    return [m for m in migrations if m.version not in applied]


def migrate(conninfo: str, *, app_role: str | None = None, folder: Path = FOLDER) -> list[str]:
    """Apply all pending migrations and return their names."""
    done = []
    with psycopg.connect(conninfo, autocommit=True, connect_timeout=10) as conn:
        conn.execute("SELECT pg_advisory_lock(%s)", (_LOCK,))  # released with the connection
        for migration in pending(conn, available(folder)):
            with conn.transaction():
                conn.execute(migration.text)
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS schema_migrations (version integer PRIMARY KEY, "
                    "name text NOT NULL, checksum text NOT NULL, "
                    "applied_at timestamptz NOT NULL DEFAULT now())"
                )
                conn.execute(
                    "INSERT INTO schema_migrations(version, name, checksum) VALUES (%s, %s, %s)",
                    (migration.version, migration.name, migration.checksum),
                )
            done.append(f"{migration.version:04d}_{migration.name}")
            log.info("applied migration %s", done[-1])
        if app_role:
            with conn.transaction():
                _grant(conn, app_role)
    return done


def _grant(conn: psycopg.Connection, app_role: str) -> None:
    """The web and worker processes get data access only: no schema changes, no audit edits."""
    role = sql.Identifier(app_role)
    for statement in (
        "GRANT USAGE ON SCHEMA public TO {}",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}",
        "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {}",
        "REVOKE UPDATE, DELETE, TRUNCATE ON audit FROM {}",
        "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON schema_migrations FROM {}",
    ):
        conn.execute(sql.SQL(statement).format(role))


def check(conn: psycopg.Connection[Any]) -> None:
    """Raise SchemaError unless the schema is exactly what this version needs."""
    missing = pending(conn, available())
    if missing:
        raise SchemaError(
            f"the database needs {len(missing)} migration(s); "
            "run: security-headers-analyzer db migrate"
        )
