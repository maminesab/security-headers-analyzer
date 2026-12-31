"""One-time import of a registry from before PostgreSQL (SQLite plus one JSON file per report)."""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
from pathlib import Path

from psycopg import sql
from psycopg.types.json import Jsonb

from security_headers_analyzer.models import ScanResult
from security_headers_analyzer.registry import nomenclature as nom
from security_headers_analyzer.registry.schedule import from_iso
from security_headers_analyzer.registry.store import Store, clean, one

_TIMES = {"authorised_at", "created_at", "updated_at", "next_run_at", "last_run_at", "started_at",
          "finished_at", "at"}  # fmt: skip
_JSON = {"extra_hosts", "routes", "spec"}
_FLAGS = {"probe_404", "check_http_redirect", "allow_private", "archived", "enabled"}
_COUNTS = {"n_fail", "n_critical", "n_high", "n_medium", "n_low", "n_info", "n_pass"}


class ImportRefused(RuntimeError):
    """The import cannot run; nothing was changed."""


class LegacyFiles:
    """The old data directory. It is only ever read."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir).expanduser()
        self.reports_dir = self.data_dir / "reports"

    def report_path(self, report_id: str) -> Path:
        year, month, filename = nom.storage_path_parts(report_id)  # raises on an invalid ID
        path = (self.reports_dir / year / month / filename).resolve()
        if self.reports_dir.resolve() not in path.parents:
            raise ValueError("report path escapes the reports directory")
        return path

    def result(self, report_id: str) -> str | None:
        try:
            text = self.report_path(report_id).read_text("utf-8")
            ScanResult.model_validate_json(text)
            return text
        except (OSError, ValueError):
            return None

    def tables(self) -> dict[str, list[dict]]:
        source = self.data_dir / "registry.sqlite3"
        if not source.is_file():
            raise ImportRefused(f"there is no registry.sqlite3 in {self.data_dir}")
        with tempfile.TemporaryDirectory() as folder:
            # Work on a copy, with its write-ahead log: recent changes may only be in there, and
            # SQLite could not open that log on a read-only volume.
            for suffix in ("", "-wal"):
                part = source.with_name(source.name + suffix)
                if part.is_file():
                    shutil.copyfile(part, Path(folder) / part.name)
            conn = sqlite3.connect(Path(folder) / source.name)
            try:
                conn.row_factory = sqlite3.Row
                return {
                    "targets": _rows(conn, "SELECT * FROM targets ORDER BY id"),
                    "schedules": _rows(conn, "SELECT * FROM schedules ORDER BY id"),
                    "reports": _rows(conn, "SELECT * FROM reports ORDER BY id"),
                    "audit": _rows(conn, "SELECT * FROM audit ORDER BY id"),
                    "meta": _rows(conn, "SELECT * FROM meta"),
                }
            except sqlite3.DatabaseError as exc:
                raise ImportRefused(f"cannot read the old database: {exc}") from exc
            finally:
                conn.close()


def _rows(conn: sqlite3.Connection, query: str) -> list[dict]:
    return [dict(row) for row in conn.execute(query)]


def _convert(name: str, value: object) -> object:
    if name in _COUNTS:
        return value or 0
    if value is None:
        return None
    if name in _TIMES:
        return from_iso(str(value))
    if name in _JSON:
        return Jsonb(json.loads(str(value)))
    if name in _FLAGS:
        return bool(value)
    return clean(value) if isinstance(value, str) else value


def import_sqlite(store: Store, data_dir: Path) -> dict[str, int]:
    """Copy everything into an empty registry, in one transaction. Returns what was copied."""
    files = LegacyFiles(data_dir)
    tables = files.tables()
    meta = {row["key"]: row["value"] for row in tables.pop("meta")}
    counts = {name: len(rows) for name, rows in tables.items()}
    counts["results"] = 0
    with store.tx() as conn:
        conn.execute("LOCK TABLE targets, schedules, reports IN ACCESS EXCLUSIVE MODE")
        if one(conn.execute("SELECT EXISTS (SELECT 1 FROM targets) AS used").fetchone())["used"]:
            raise ImportRefused("this registry already has targets; import into an empty one")
        for name, rows in tables.items():
            for row in rows:
                if name == "audit":
                    row.pop("id")  # the new log may already have entries
                if name == "reports" and row["status"] == "running":
                    row |= {"status": "failed", "error": "interrupted by the move to PostgreSQL",
                            "finished_at": row["started_at"]}  # fmt: skip
                columns = sorted(row)
                conn.execute(
                    sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                        sql.Identifier(name),
                        sql.SQL(", ").join(map(sql.Identifier, columns)),
                        sql.SQL(", ").join(sql.Placeholder() * len(columns)),
                    ),
                    [_convert(c, row[c]) for c in columns],
                )
                if name == "reports" and row["status"] == "completed":
                    text = files.result(row["report_id"])
                    if text is not None:
                        conn.execute(
                            "INSERT INTO report_results(report_id, result) VALUES (%s, %s::json)",
                            (row["id"], text),
                        )
                        counts["results"] += 1
        last = {name: max((r["id"] for r in tables[name]), default=0)
                for name in ("targets", "schedules", "reports")}  # fmt: skip
        last["schedules"] = max(last["schedules"], int(meta.get("last_schedule_number", 0)))
        for name, number in last.items():
            if number:
                conn.execute("SELECT setval(pg_get_serial_sequence(%s, 'id'), %s)", (name, number))
    return counts
