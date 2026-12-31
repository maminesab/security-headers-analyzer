"""Schedules: one-time, interval, daily and weekly, evaluated in an IANA time zone.

All stored instants are UTC. Local wall-clock rules (daily, weekly) are converted through the
zone's rules each time, so daylight-saving changes move the UTC instant, not the local time.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from functools import lru_cache
from zoneinfo import ZoneInfo, available_timezones

KINDS = ("once", "interval", "daily", "weekly")
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
MAX_INTERVAL_MINUTES = 60 * 24 * 30
MAX_HORIZON = timedelta(days=366)
DEFAULT_MIN_INTERVAL_MINUTES = 15


class ScheduleError(ValueError):
    """Invalid schedule input."""


@lru_cache(maxsize=1)
def timezone_names() -> tuple[str, ...]:
    return tuple(sorted(set(available_timezones()) | {"UTC"}))


def get_zone(name: str) -> ZoneInfo:
    if name not in timezone_names():
        raise ScheduleError(f"unknown time zone {name!r}")
    try:
        return ZoneInfo(name)
    except (OSError, ValueError, KeyError) as exc:  # ZoneInfoNotFoundError is a KeyError
        raise ScheduleError(f"unknown time zone {name!r}") from exc


def to_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def from_iso(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


@dataclass(frozen=True)
class ScheduleSpec:
    kind: str
    timezone: str = "UTC"
    run_at: datetime | None = None  # once
    interval_minutes: int | None = None  # interval
    anchor: datetime | None = None  # interval: first occurrence
    time_of_day: time | None = None  # daily, weekly (local time)
    weekdays: tuple[int, ...] = ()  # weekly, Monday = 0
    end_at: datetime | None = None


def parse_time_of_day(value: str) -> time:
    try:
        parts = value.strip().split(":")
        if len(parts) != 2 or not all(p.isdigit() and len(p) == 2 for p in parts):
            raise ValueError
        return time(int(parts[0]), int(parts[1]))
    except ValueError as exc:
        raise ScheduleError("time of day must look like 09:30 (24-hour clock)") from exc


def build_spec(
    kind: str,
    *,
    now: datetime,
    timezone: str = "UTC",
    run_at: datetime | None = None,
    interval_minutes: int | None = None,
    anchor: datetime | None = None,
    time_of_day: str | time | None = None,
    weekdays: list[int] | tuple[int, ...] | None = None,
    end_at: datetime | None = None,
    min_interval_minutes: int = DEFAULT_MIN_INTERVAL_MINUTES,
) -> ScheduleSpec:
    """Validate user input; return an immutable spec or raise ScheduleError (clear message)."""
    if kind not in KINDS:
        raise ScheduleError(f"unknown schedule kind {kind!r}")
    get_zone(timezone)
    if end_at is not None and end_at <= now:
        raise ScheduleError("the end date must be in the future")

    if kind == "once":
        if run_at is None:
            raise ScheduleError("choose when the scan should run")
        if run_at <= now:
            raise ScheduleError(
                "a one-time scan must be scheduled in the future (use 'run now' otherwise)"
            )
        if run_at - now > MAX_HORIZON:
            raise ScheduleError("a one-time scan cannot be scheduled more than one year ahead")
        return ScheduleSpec(kind, timezone, run_at=run_at)

    if kind == "interval":
        if interval_minutes is None:
            raise ScheduleError("choose how often the scan should repeat")
        if interval_minutes < min_interval_minutes:
            raise ScheduleError(f"the shortest allowed interval is {min_interval_minutes} minutes")
        if interval_minutes > MAX_INTERVAL_MINUTES:
            raise ScheduleError("the longest allowed interval is 30 days")
        first = anchor or now
        if first < now - timedelta(minutes=1):
            raise ScheduleError("the first run cannot be in the past")
        return ScheduleSpec(
            kind, timezone, interval_minutes=interval_minutes, anchor=first, end_at=end_at
        )

    tod = time_of_day if isinstance(time_of_day, time) else parse_time_of_day(time_of_day or "")
    if kind == "daily":
        return ScheduleSpec(kind, timezone, time_of_day=tod, end_at=end_at)

    days = tuple(sorted(set(weekdays or ())))
    if not days or any(d not in range(7) for d in days):
        raise ScheduleError("choose at least one weekday")
    return ScheduleSpec(kind, timezone, time_of_day=tod, weekdays=days, end_at=end_at)


def next_run(spec: ScheduleSpec, after: datetime) -> datetime | None:
    """The first occurrence strictly after *after* (UTC), or None when the schedule is finished."""
    after = after.astimezone(UTC)
    candidate: datetime | None = None
    if spec.kind == "once":
        candidate = spec.run_at if spec.run_at and spec.run_at > after else None
    elif spec.kind == "interval":
        assert spec.anchor is not None and spec.interval_minutes
        step = timedelta(minutes=spec.interval_minutes)
        if after < spec.anchor:
            candidate = spec.anchor
        else:
            candidate = spec.anchor + step * ((after - spec.anchor) // step + 1)
    else:
        assert spec.time_of_day is not None
        zone = get_zone(spec.timezone)
        start_day = after.astimezone(zone).date() - timedelta(days=1)  # a day of slack
        for offset in range(0, 10):
            day = start_day + timedelta(days=offset)
            if spec.kind == "weekly" and day.weekday() not in spec.weekdays:
                continue
            moment = datetime.combine(day, spec.time_of_day, tzinfo=zone).astimezone(UTC)
            if moment > after:
                candidate = moment
                break
    if candidate is None:
        return None
    if spec.end_at is not None and candidate > spec.end_at:
        return None
    return candidate


def describe(spec: ScheduleSpec) -> str:
    if spec.kind == "once":
        assert spec.run_at is not None
        return f"Once at {spec.run_at:%Y-%m-%d %H:%M} UTC"
    if spec.kind == "interval":
        minutes = spec.interval_minutes or 0
        if minutes % 1440 == 0:
            every = f"{minutes // 1440} day(s)"
        elif minutes % 60 == 0:
            every = f"{minutes // 60} hour(s)"
        else:
            every = f"{minutes} minutes"
        return f"Every {every}"
    tod = f"{spec.time_of_day:%H:%M}" if spec.time_of_day else "?"
    if spec.kind == "daily":
        return f"Daily at {tod} ({spec.timezone})"
    days = ", ".join(WEEKDAYS[d] for d in spec.weekdays)
    return f"Weekly on {days} at {tod} ({spec.timezone})"


# ---- (de)serialisation for storage --------------------------------------------------------
def spec_to_json(spec: ScheduleSpec) -> dict:
    return {
        "kind": spec.kind,
        "timezone": spec.timezone,
        "run_at": to_iso(spec.run_at) if spec.run_at else None,
        "interval_minutes": spec.interval_minutes,
        "anchor": to_iso(spec.anchor) if spec.anchor else None,
        "time_of_day": spec.time_of_day.strftime("%H:%M") if spec.time_of_day else None,
        "weekdays": list(spec.weekdays),
        "end_at": to_iso(spec.end_at) if spec.end_at else None,
    }


def spec_from_json(data: dict) -> ScheduleSpec:
    return ScheduleSpec(
        kind=data["kind"],
        timezone=data.get("timezone", "UTC"),
        run_at=from_iso(data["run_at"]) if data.get("run_at") else None,
        interval_minutes=data.get("interval_minutes"),
        anchor=from_iso(data["anchor"]) if data.get("anchor") else None,
        time_of_day=parse_time_of_day(data["time_of_day"]) if data.get("time_of_day") else None,
        weekdays=tuple(data.get("weekdays") or ()),
        end_at=from_iso(data["end_at"]) if data.get("end_at") else None,
    )
