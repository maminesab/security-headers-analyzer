"""Identifiers and file names. One place defines them so the UI, files and exports always agree.

    Target    T0007                                   stable code, never reused
    Schedule  S0012                                   stable code, never reused
    Report    RPT-20261219-093015-T0007-PER           RPT-<UTC date>-<UTC time>-<target>-<trigger>
              RPT-20261219-093015-T0007-PER-2         "-2", "-3"...: two reports in the same second
    Export    RPT-20261219-093015-T0007-PER__app.example.com.html

Trigger codes: MAN manual run now, LAT one-time run scheduled for later, PER periodic schedule.
Timestamps inside identifiers are always UTC.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime

TRIGGERS: dict[str, str] = {
    "MAN": "Manual (run now)",
    "LAT": "One-time, scheduled for later",
    "PER": "Periodic schedule",
}
EXPORT_FORMATS: dict[str, tuple[str, str]] = {  # format -> (extension, content type)
    "json": ("json", "application/json"),
    "html": ("html", "text/html; charset=utf-8"),
    "sarif": ("sarif", "application/sarif+json"),
    "csv": ("csv", "text/csv; charset=utf-8"),
    "md": ("md", "text/markdown; charset=utf-8"),
}
STATUSES = ("queued", "running", "completed", "failed", "cancelled")
VERDICTS = ("PASS", "FAIL")

# fullmatch() everywhere: with "$", Python would accept a trailing newline
TARGET_CODE_RE = re.compile(r"T\d{4,6}")
SCHEDULE_CODE_RE = re.compile(r"S\d{4,6}")
REPORT_ID_RE = re.compile(
    r"RPT-(?P<date>\d{8})-(?P<time>\d{6})-(?P<target>T\d{4,6})-(?P<trigger>MAN|LAT|PER)"
    r"(?:-(?P<suffix>\d{1,3}))?"
)


@dataclass(frozen=True)
class ParsedReportId:
    created: datetime
    target: str
    trigger: str
    suffix: int


def target_code(number: int) -> str:
    if not 0 < number < 1_000_000:
        raise ValueError("target number out of range")
    return f"T{number:04d}"


def schedule_code(number: int) -> str:
    if not 0 < number < 1_000_000:
        raise ValueError("schedule number out of range")
    return f"S{number:04d}"


def report_id(created: datetime, target: str, trigger: str, collision: int = 0) -> str:
    if trigger not in TRIGGERS:
        raise ValueError(f"unknown trigger {trigger!r}")
    if not TARGET_CODE_RE.fullmatch(target):
        raise ValueError(f"invalid target code {target!r}")
    stamp = created.astimezone(UTC).strftime("%Y%m%d-%H%M%S")
    suffix = f"-{collision + 1}" if collision > 0 else ""
    return f"RPT-{stamp}-{target}-{trigger}{suffix}"


def parse_report_id(value: str) -> ParsedReportId | None:
    """Return the parsed identifier, or None if it is not a valid report ID."""
    match = REPORT_ID_RE.fullmatch(value or "")
    if not match:
        return None
    try:
        stamp = datetime.strptime(match["date"] + match["time"], "%Y%m%d%H%M%S")
    except ValueError:
        return None
    return ParsedReportId(
        stamp.replace(tzinfo=UTC), match["target"], match["trigger"], int(match["suffix"] or 1)
    )


def is_report_id(value: str) -> bool:
    return parse_report_id(value) is not None


def host_slug(host: str) -> str:
    """Filesystem- and header-safe rendering of a host name."""
    slug = re.sub(r"[^a-z0-9.\-]+", "-", host.lower()).strip("-.")
    return slug[:60] or "target"


def export_filename(rid: str, host: str, fmt: str) -> str:
    if not is_report_id(rid):
        raise ValueError("invalid report id")
    if fmt not in EXPORT_FORMATS:
        raise ValueError(f"unknown export format {fmt!r}")
    return f"{rid}__{host_slug(host)}.{EXPORT_FORMATS[fmt][0]}"


def storage_path_parts(rid: str) -> tuple[str, str, str]:
    """(year, month, file name) under the reports directory; derived only from a valid ID."""
    parsed = parse_report_id(rid)
    if parsed is None:
        raise ValueError("invalid report id")
    return f"{parsed.created:%Y}", f"{parsed.created:%m}", f"{rid}.json"
