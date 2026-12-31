"""Writes a data directory of the SQLite version, for the import tests."""

import json
import shutil
import sqlite3

from security_headers_analyzer.models import ScanResult

OLD_SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE targets (
  id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE, name TEXT NOT NULL, url TEXT NOT NULL,
  host TEXT NOT NULL, extra_hosts TEXT NOT NULL DEFAULT '[]', environment TEXT NOT NULL,
  owner TEXT NOT NULL, authorised_by TEXT NOT NULL, authorised_at TEXT NOT NULL,
  profile TEXT NOT NULL, fail_on TEXT NOT NULL, routes TEXT NOT NULL DEFAULT '[]',
  probe_404 INTEGER NOT NULL DEFAULT 1, check_http_redirect INTEGER NOT NULL DEFAULT 1,
  max_requests INTEGER NOT NULL DEFAULT 20, delay REAL NOT NULL DEFAULT 0.5,
  allow_private INTEGER NOT NULL DEFAULT 0, archived INTEGER NOT NULL DEFAULT 0,
  notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE schedules (
  id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE,
  target_id INTEGER NOT NULL REFERENCES targets(id), kind TEXT NOT NULL, spec TEXT NOT NULL,
  description TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'active', next_run_at TEXT, last_run_at TEXT,
  last_report_id TEXT, runs_created INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
CREATE TABLE reports (
  id INTEGER PRIMARY KEY, report_id TEXT NOT NULL UNIQUE,
  target_id INTEGER NOT NULL REFERENCES targets(id),
  schedule_id INTEGER REFERENCES schedules(id), trigger TEXT NOT NULL, status TEXT NOT NULL,
  verdict TEXT, fail_on TEXT NOT NULL, profile TEXT NOT NULL, created_at TEXT NOT NULL,
  started_at TEXT, finished_at TEXT, final_url TEXT, http_status INTEGER, requests_made INTEGER,
  n_fail INTEGER, n_critical INTEGER, n_high INTEGER, n_medium INTEGER, n_low INTEGER,
  n_info INTEGER, n_pass INTEGER, error TEXT, tool_version TEXT, schema_version TEXT);
CREATE TABLE audit (
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  subject TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
"""
AT = "2026-12-01T08:00:00Z"
DONE, STUCK = "RPT-20261201-080000-T0003-MAN", "RPT-20261201-090000-T0003-MAN"


def write_old_registry(tmp_path):
    """A data directory as version 0.2 wrote it, with its newest rows still in the WAL file."""
    folder = tmp_path / "old"
    conn = sqlite3.connect(tmp_path / "live.sqlite3", isolation_level=None)
    conn.executescript("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;" + OLD_SCHEMA)
    conn.execute(
        "INSERT INTO targets VALUES (3, 'T0003', 'Shop', 'https://shop.example.com/', "
        "'shop.example.com', '[\"www.example.com\"]', 'production', 'o', 'local-operator', ?, "
        "'web', 'high', '[\"/login\"]', 1, 0, 20, 0.5, 0, 0, '', ?, ?)",
        (AT, AT, AT),
    )
    conn.execute(
        "INSERT INTO schedules VALUES (2, 'S0002', 3, 'daily', ?, 'Daily', 1, 'active', "
        "'2026-12-02T07:30:00Z', NULL, NULL, 0, ?)",
        (json.dumps({"kind": "daily", "timezone": "UTC", "time_of_day": "07:30"}), AT),
    )
    conn.execute("INSERT INTO meta VALUES ('last_schedule_number', '5')")
    for row, rid, state in ((1, DONE, "completed"), (2, STUCK, "running")):
        conn.execute(
            "INSERT INTO reports(id, report_id, target_id, trigger, status, fail_on, profile, "
            "created_at, started_at, n_pass) VALUES (?, ?, 3, 'MAN', ?, 'high', 'web', ?, ?, 4)",
            (row, rid, state, AT, AT),
        )
    conn.execute(
        "INSERT INTO audit VALUES (1, ?, 'local-operator', 'target.create', 'T0003', '')", (AT,)
    )
    reports = folder / "reports" / "2026" / "12"
    reports.mkdir(parents=True)
    for suffix in ("", "-wal"):
        shutil.copyfile(tmp_path / f"live.sqlite3{suffix}", folder / f"registry.sqlite3{suffix}")
    conn.close()
    (reports / f"{DONE}.json").write_text(
        ScanResult(
            target="https://shop.example.com/",
            final_url="https://shop.example.com/",
            status_code=200,
            profile="web",
            findings=[],
            summary={"pass": 4},
            requests_made=1,
        ).model_dump_json(),
        "utf-8",
    )
    return folder
