from datetime import UTC, datetime, time, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from security_headers_analyzer.registry import nomenclature as nom
from security_headers_analyzer.registry import schedule as sched

NOW = datetime(2026, 12, 19, 9, 30, tzinfo=UTC)


def test_codes_and_report_ids():
    assert nom.target_code(7) == "T0007" and nom.schedule_code(12) == "S0012"
    assert nom.report_id(NOW, "T0007", "PER") == "RPT-20261219-093000-T0007-PER"
    assert nom.report_id(NOW, "T0007", "MAN", 1) == "RPT-20261219-093000-T0007-MAN-2"
    assert nom.report_id(NOW, "T0007", "LAT", 2).endswith("-LAT-3")


def test_report_ids_are_always_utc():
    paris = datetime(2026, 12, 19, 10, 30, tzinfo=sched.get_zone("Europe/Paris"))
    assert nom.report_id(paris, "T0001", "MAN") == "RPT-20261219-093000-T0001-MAN"


def test_parse_round_trip():
    parsed = nom.parse_report_id("RPT-20261219-093000-T0007-PER-2")
    assert (parsed.created, parsed.target, parsed.trigger, parsed.suffix) == (
        NOW,
        "T0007",
        "PER",
        2,
    )
    assert nom.parse_report_id("RPT-20261219-093000-T0007-PER").suffix == 1


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "RPT-20261219-093000-T0007-XXX",
        "RPT-20261319-093000-T0007-PER",
        "RPT-20261219-253000-T0007-PER",
        "../../etc/passwd",
        "RPT-20261219-093000-T0007-PER/../x",
        "rpt-20261219-093000-t0007-per",
        "RPT-20261219-093000-T7-PER",
        "RPT-20261219-093000-T0007-PER-1234",
        "RPT-20261219-093000-T0007-PER\n",
        "RPT-20261219-093000-T0007-PER ",
        None,
    ],
)
def test_invalid_report_ids_are_rejected(bad):
    assert nom.is_report_id(bad) is False


def test_invalid_inputs_raise():
    with pytest.raises(ValueError):
        nom.report_id(NOW, "bad", "MAN")
    with pytest.raises(ValueError):
        nom.report_id(NOW, "T0001", "ZZZ")
    with pytest.raises(ValueError):
        nom.target_code(0)


def test_export_filenames_are_safe_and_follow_the_pattern():
    rid = "RPT-20261219-093000-T0007-PER"
    assert nom.export_filename(rid, "App.Example.com", "html") == f"{rid}__app.example.com.html"
    assert nom.export_filename(rid, "App.Example.com", "sarif").endswith(".sarif")
    hostile = nom.export_filename(rid, 'a/../b"\r\nX: y', "csv")
    assert "/" not in hostile and "\n" not in hostile and '"' not in hostile
    with pytest.raises(ValueError):
        nom.export_filename(rid, "x", "exe")
    with pytest.raises(ValueError):
        nom.export_filename("not-an-id", "x", "json")


def test_storage_path_parts_only_from_valid_ids():
    assert nom.storage_path_parts("RPT-20261219-093000-T0007-PER") == (
        "2026",
        "12",
        "RPT-20261219-093000-T0007-PER.json",
    )
    with pytest.raises(ValueError):
        nom.storage_path_parts("../../etc/passwd")


def test_time_zones():
    assert "UTC" in sched.timezone_names() and "Africa/Casablanca" in sched.timezone_names()
    for bad in ("", "Nope/Zone", "../../etc/passwd", "UTC\n", "/etc/localtime"):
        with pytest.raises(sched.ScheduleError):
            sched.get_zone(bad)


def test_once_validation_and_next_run():
    spec = sched.build_spec("once", now=NOW, run_at=NOW + timedelta(hours=2))
    assert sched.next_run(spec, NOW) == NOW + timedelta(hours=2)
    assert sched.next_run(spec, NOW + timedelta(hours=2)) is None  # strictly after
    for bad in (NOW, NOW - timedelta(minutes=1), NOW + timedelta(days=400)):
        with pytest.raises(sched.ScheduleError):
            sched.build_spec("once", now=NOW, run_at=bad)
    with pytest.raises(sched.ScheduleError):
        sched.build_spec("once", now=NOW)


def test_interval_validation_and_next_run():
    spec = sched.build_spec("interval", now=NOW, interval_minutes=360)
    assert sched.next_run(spec, NOW - timedelta(seconds=1)) == NOW
    assert sched.next_run(spec, NOW) == NOW + timedelta(hours=6)
    assert sched.next_run(spec, NOW + timedelta(hours=13)) == NOW + timedelta(hours=18)
    with pytest.raises(sched.ScheduleError, match="shortest"):
        sched.build_spec("interval", now=NOW, interval_minutes=5)
    with pytest.raises(sched.ScheduleError, match="longest"):
        sched.build_spec("interval", now=NOW, interval_minutes=60 * 24 * 31)
    with pytest.raises(sched.ScheduleError):
        sched.build_spec("interval", now=NOW, interval_minutes=60, anchor=NOW - timedelta(days=1))
    custom = sched.build_spec("interval", now=NOW, interval_minutes=5, min_interval_minutes=1)
    assert custom.interval_minutes == 5


def test_end_at_stops_the_schedule():
    spec = sched.build_spec(
        "interval", now=NOW, interval_minutes=60, end_at=NOW + timedelta(hours=3)
    )
    assert sched.next_run(spec, NOW + timedelta(hours=2)) == NOW + timedelta(hours=3)
    assert sched.next_run(spec, NOW + timedelta(hours=3)) is None
    with pytest.raises(sched.ScheduleError):
        sched.build_spec("daily", now=NOW, time_of_day="09:00", end_at=NOW - timedelta(days=1))


def test_daily_in_a_time_zone():
    spec = sched.build_spec("daily", now=NOW, timezone="Europe/Paris", time_of_day="08:00")
    assert sched.next_run(spec, NOW) == datetime(2026, 12, 20, 7, 0, tzinfo=UTC)
    assert sched.next_run(spec, datetime(2026, 12, 19, 6, 0, tzinfo=UTC)) == datetime(
        2026, 12, 19, 7, 0, tzinfo=UTC
    )


def test_weekly_picks_the_right_weekdays():
    spec = sched.build_spec("weekly", now=NOW, timezone="UTC", time_of_day="09:00", weekdays=[0, 3])
    assert NOW.weekday() == 5  # Saturday
    assert sched.next_run(spec, NOW) == datetime(2026, 12, 21, 9, 0, tzinfo=UTC)
    assert sched.next_run(spec, datetime(2026, 12, 21, 9, 0, tzinfo=UTC)) == datetime(
        2026, 12, 24, 9, 0, tzinfo=UTC
    )
    with pytest.raises(sched.ScheduleError, match="weekday"):
        sched.build_spec("weekly", now=NOW, time_of_day="09:00", weekdays=[])
    with pytest.raises(sched.ScheduleError):
        sched.build_spec("weekly", now=NOW, time_of_day="09:00", weekdays=[7])


def test_daylight_saving_gap_and_overlap_in_europe_paris():
    daily = sched.build_spec("daily", now=NOW, timezone="Europe/Paris", time_of_day="02:30")
    gap_day = sched.next_run(daily, datetime(2026, 3, 28, 12, 0, tzinfo=UTC))
    assert gap_day is not None and gap_day.date() == datetime(2026, 3, 29).date()
    overlap = sched.next_run(daily, datetime(2026, 10, 24, 12, 0, tzinfo=UTC))
    assert overlap == datetime(2026, 10, 25, 0, 30, tzinfo=UTC)  # first 02:30 (summer time)
    after = sched.next_run(daily, datetime(2026, 10, 25, 12, 0, tzinfo=UTC))
    assert after == datetime(2026, 10, 26, 1, 30, tzinfo=UTC)  # CET, UTC+1


@pytest.mark.parametrize(
    "bad", ["", "9:30", "25:00", "09:60", "09-30", "0930", "ab:cd", "09:30:00"]
)
def test_time_of_day_validation(bad):
    with pytest.raises(sched.ScheduleError):
        sched.build_spec("daily", now=NOW, time_of_day=bad)


def test_unknown_kind_and_timezone_are_rejected():
    with pytest.raises(sched.ScheduleError):
        sched.build_spec("hourly", now=NOW)
    with pytest.raises(sched.ScheduleError):
        sched.build_spec("daily", now=NOW, time_of_day="09:00", timezone="Mars/Olympus")


def test_describe_is_human_readable():
    iv = sched.build_spec("interval", now=NOW, interval_minutes=360)
    assert sched.describe(iv) == "Every 6 hour(s)"
    assert (
        sched.describe(sched.build_spec("interval", now=NOW, interval_minutes=2880))
        == "Every 2 day(s)"
    )
    assert (
        sched.describe(sched.build_spec("interval", now=NOW, interval_minutes=90))
        == "Every 90 minutes"
    )
    assert (
        sched.describe(
            sched.build_spec("daily", now=NOW, timezone="Europe/Paris", time_of_day="08:00")
        )
        == "Daily at 08:00 (Europe/Paris)"
    )
    assert (
        sched.describe(sched.build_spec("weekly", now=NOW, time_of_day="09:00", weekdays=[3, 0]))
        == "Weekly on Mon, Thu at 09:00 (UTC)"
    )
    assert (
        sched.describe(sched.build_spec("once", now=NOW, run_at=NOW + timedelta(days=1)))
        == "Once at 2026-12-20 09:30 UTC"
    )


def test_serialisation_round_trip():
    for spec in (
        sched.build_spec("once", now=NOW, run_at=NOW + timedelta(days=1)),
        sched.build_spec("interval", now=NOW, interval_minutes=60, end_at=NOW + timedelta(days=3)),
        sched.build_spec("daily", now=NOW, timezone="Africa/Casablanca", time_of_day="07:15"),
        sched.build_spec("weekly", now=NOW, time_of_day=time(6, 0), weekdays=[1, 2]),
    ):
        assert sched.spec_from_json(sched.spec_to_json(spec)) == spec


@settings(max_examples=150, deadline=None)
@given(
    st.sampled_from(
        ["UTC", "Europe/Paris", "Africa/Casablanca", "America/New_York", "Asia/Kolkata"]
    ),
    st.integers(0, 23),
    st.integers(0, 59),
    st.sets(st.integers(0, 6), min_size=1),
    st.datetimes(min_value=datetime(2026, 1, 1), max_value=datetime(2028, 12, 31)).map(
        lambda d: d.replace(tzinfo=UTC)
    ),
)
def test_next_run_is_strictly_after_and_progresses(tz, hh, mm, days, after):
    for kind in ("daily", "weekly"):
        spec = sched.build_spec(
            kind,
            now=after - timedelta(days=1),
            timezone=tz,
            time_of_day=f"{hh:02d}:{mm:02d}",
            weekdays=sorted(days),
        )
        first = sched.next_run(spec, after)
        assert first is not None and first > after
        assert first - after <= timedelta(days=8)
        second = sched.next_run(spec, first)
        assert second is not None and second > first


@settings(max_examples=100, deadline=None)
@given(st.integers(15, 60 * 24 * 30), st.integers(0, 10**7))
def test_interval_next_run_is_aligned_to_the_anchor(minutes, offset_seconds):
    spec = sched.build_spec("interval", now=NOW, interval_minutes=minutes)
    after = NOW + timedelta(seconds=offset_seconds)
    nxt = sched.next_run(spec, after)
    assert nxt > after and (nxt - NOW) % timedelta(minutes=minutes) == timedelta(0)
    assert nxt - after <= timedelta(minutes=minutes)
