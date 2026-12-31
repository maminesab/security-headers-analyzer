"""Business rules for the registry: validation, authorisation records, schedules, exports."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, time, timedelta
from urllib.parse import urlsplit

from security_headers_analyzer.collector.scope import ScopeEntry
from security_headers_analyzer.collector.url_validator import UnsafeTargetError, validate_url
from security_headers_analyzer.engine.profiles import PROFILES
from security_headers_analyzer.models import Finding, ScanResult
from security_headers_analyzer.registry import nomenclature as nom
from security_headers_analyzer.registry import schedule as sched
from security_headers_analyzer.registry.store import Report, Schedule, Store, Target
from security_headers_analyzer.reporters import RENDERERS
from security_headers_analyzer.scanner import MAX_ROUTES, RouteError, normalise_route

ENVIRONMENTS = ("production", "staging", "development", "internal")
FAIL_ON_CHOICES = ("none", "info", "low", "medium", "high", "critical")
IDENTITY_KEYS = ("cookie_name", "control", "content_class", "directives", "features", "headers")


class FormError(ValueError):
    """Invalid form input; ``errors`` maps field names to messages for re-display."""

    def __init__(self, errors: dict[str, str]) -> None:
        super().__init__("; ".join(f"{k}: {v}" for k, v in errors.items()))
        self.errors = errors


@dataclass(frozen=True)
class Capabilities:
    """Operator-level switches decided at server start, never by form input."""

    allow_private_targets: bool = False
    min_interval_minutes: int = sched.DEFAULT_MIN_INTERVAL_MINUTES
    display_timezone: str = "UTC"
    workers: int = 2
    max_targets: int = 500


@dataclass
class Comparison:
    new: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)
    unchanged: list[Finding] = field(default_factory=list)


def _text(form: Mapping, name: str) -> str:
    value = form.get(name, "")
    if isinstance(value, list):
        value = value[0] if value else ""
    return str(value).strip()


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _flag(form: Mapping, name: str) -> bool:
    return _text(form, name).lower() in {"1", "on", "true", "yes"}


def _int(form: Mapping, name: str, lo: int, hi: int, errors: dict, default: int) -> int:
    raw = _text(form, name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        errors[name] = "must be a whole number"
        return default
    if not lo <= value <= hi:
        errors[name] = f"must be between {lo} and {hi}"
    return value


def _float(form: Mapping, name: str, lo: float, hi: float, errors: dict, default: float) -> float:
    raw = _text(form, name)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        errors[name] = "must be a number"
        return default
    if not lo <= value <= hi:
        errors[name] = f"must be between {lo:g} and {hi:g}"
    return value


def _valid_host(host: str) -> str | None:
    """Exact host names only: a wildcard here would silently widen a target's scope."""
    if "*" in host:
        return None
    try:
        return ScopeEntry(host=host, owner="validation").host
    except ValueError:
        return None


def parse_target_form(
    form: Mapping, caps: Capabilities, *, editing: bool = False, resolve: bool = True
) -> tuple[dict, list[str]]:
    """Validate the target form. Returns (clean fields, warnings) or raises FormError."""
    errors: dict[str, str] = {}
    warnings: list[str] = []

    name = _text(form, "name")
    if not 1 <= len(name) <= 80 or _has_control_chars(name):
        errors["name"] = "give the target a name (1-80 characters)"
    owner = _text(form, "owner")
    if not 3 <= len(owner) <= 200 or _has_control_chars(owner):
        errors["owner"] = "who owns or authorised this target? (an e-mail or a name)"
    environment = _text(form, "environment") or "production"
    if environment not in ENVIRONMENTS:
        errors["environment"] = "choose one of: " + ", ".join(ENVIRONMENTS)
    profile = _text(form, "profile") or "web"
    if profile not in PROFILES:
        errors["profile"] = "choose one of: " + ", ".join(PROFILES)
    fail_on = _text(form, "fail_on") or "high"
    if fail_on not in FAIL_ON_CHOICES:
        errors["fail_on"] = "choose one of: " + ", ".join(FAIL_ON_CHOICES)
    notes = _text(form, "notes")
    if len(notes) > 1000 or any(ord(c) < 32 and c not in "\n\r\t" for c in notes):
        errors["notes"] = "notes are limited to 1000 printable characters"

    max_requests = _int(form, "max_requests", 1, 100, errors, 20)
    delay = _float(form, "delay", 0.0, 10.0, errors, 0.5)

    raw_routes = [
        r.strip() for r in _text(form, "routes").replace(",", "\n").splitlines() if r.strip()
    ]
    routes: list[str] = []
    if len(raw_routes) > MAX_ROUTES:
        errors["routes"] = f"at most {MAX_ROUTES} routes"
    else:
        try:
            routes = list(dict.fromkeys(normalise_route(r) for r in raw_routes))
        except RouteError as exc:
            errors["routes"] = str(exc)

    allow_private = _flag(form, "allow_private")
    if allow_private and not caps.allow_private_targets:
        errors["allow_private"] = (
            "private-network targets are disabled on this server "
            "(the operator must set SHA_ALLOW_PRIVATE_TARGETS)"
        )

    extra_hosts: list[str] = []
    raw_extra = [
        h.strip() for h in _text(form, "extra_hosts").replace(",", "\n").splitlines() if h.strip()
    ]
    for raw in raw_extra:
        host = _valid_host(raw)
        if host is None:
            errors["extra_hosts"] = f"{raw!r} is not a valid host name (example: www.example.com)"
            break
        extra_hosts.append(host)
    if len(extra_hosts) > 10:
        errors["extra_hosts"] = "at most 10 additional hosts"

    url = _text(form, "url")
    host = ""
    clean_url = ""
    if not editing:
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            parts, port = None, None
            errors["url"] = "this is not a valid URL"
        if parts is not None and "url" not in errors:
            if parts.scheme not in ("http", "https"):
                errors["url"] = "the URL must start with https:// or http://"
            elif parts.username or parts.password:
                errors["url"] = "URLs with embedded credentials are not allowed"
            elif not parts.hostname or len(url) > 500 or _has_control_chars(url):
                errors["url"] = "the URL must contain a host name"
            else:
                host = _valid_host(parts.hostname) or ""
                if not host:
                    errors["url"] = (
                        "use a fully qualified host name (app.example.com) or an IPv4 address"
                    )
                else:
                    default_port = 80 if parts.scheme == "http" else 443
                    netloc = host if port in (None, default_port) else f"{host}:{port}"
                    clean_url = f"{parts.scheme}://{netloc}{parts.path or '/'}" + (
                        f"?{parts.query}" if parts.query else ""
                    )
        if not errors.get("url") and not _flag(form, "authorised"):
            errors["authorised"] = (
                "confirm that you own this target or have written permission to assess it"
            )
        if not errors.get("url") and resolve:
            try:
                validate_url(clean_url, allow_private=allow_private and caps.allow_private_targets)
            except UnsafeTargetError as exc:
                message = str(exc)
                if "could not resolve" in message or "did not resolve" in message:
                    warnings.append(f"The host name did not resolve right now ({message}).")
                else:
                    errors["url"] = message
    if errors:
        raise FormError(errors)
    return {
        "name": name,
        "url": clean_url,
        "host": host,
        "extra_hosts": extra_hosts,
        "environment": environment,
        "owner": owner,
        "profile": profile,
        "fail_on": fail_on,
        "routes": routes,
        "probe_404": _flag(form, "probe_404"),
        "check_http_redirect": _flag(form, "check_http_redirect"),
        "max_requests": max_requests,
        "delay": delay,
        "allow_private": allow_private,
        "notes": notes,
    }, warnings


def parse_schedule_form(
    form: Mapping, caps: Capabilities, now: datetime
) -> sched.ScheduleSpec | None:
    """Return a ScheduleSpec, or None when the user chose "run now"."""
    errors: dict[str, str] = {}
    when = _text(form, "when")
    if when == "now":
        return None
    tz_name = _text(form, "timezone") or caps.display_timezone
    try:
        zone = sched.get_zone(tz_name)
    except sched.ScheduleError as exc:
        raise FormError({"timezone": str(exc)}) from exc

    def local_to_utc(raw: str, field_name: str, fmt: str) -> datetime | None:
        if not raw:
            return None
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=zone).astimezone(UTC)
        except ValueError:
            errors[field_name] = "invalid date or time"
            return None

    end_at = None
    end_date = _text(form, "end_date")
    if end_date:
        try:
            day = datetime.strptime(end_date, "%Y-%m-%d").date()
            end_at = datetime.combine(day, time(23, 59), tzinfo=zone).astimezone(UTC)
        except ValueError:
            errors["end_date"] = "invalid date"
    try:
        if when == "once":
            run_at = local_to_utc(_text(form, "run_at"), "run_at", "%Y-%m-%dT%H:%M")
            if errors:
                raise FormError(errors)
            return sched.build_spec("once", now=now, timezone=tz_name, run_at=run_at)
        if when == "interval":
            value = _int(form, "interval_value", 1, 100_000, errors, 0)
            unit = _text(form, "interval_unit") or "hours"
            factor = {"minutes": 1, "hours": 60, "days": 1440}.get(unit, 0)
            if not factor:
                errors["interval_unit"] = "choose minutes, hours or days"
            start = local_to_utc(_text(form, "start_at"), "start_at", "%Y-%m-%dT%H:%M")
            if errors:
                raise FormError(errors)
            return sched.build_spec(
                "interval",
                now=now,
                timezone=tz_name,
                interval_minutes=value * factor,
                anchor=start,
                end_at=end_at,
                min_interval_minutes=caps.min_interval_minutes,
            )
        if when in ("daily", "weekly"):
            days_raw = form.get("weekdays", [])
            days_raw = days_raw if isinstance(days_raw, list) else [days_raw]
            try:
                weekdays = [int(d) for d in days_raw]
            except ValueError:
                errors["weekdays"] = "invalid weekday"
                weekdays = []
            if errors:
                raise FormError(errors)
            return sched.build_spec(
                when,
                now=now,
                timezone=tz_name,
                time_of_day=_text(form, "time_of_day"),
                weekdays=weekdays,
                end_at=end_at,
                min_interval_minutes=caps.min_interval_minutes,
            )
    except sched.ScheduleError as exc:
        raise FormError({"when": str(exc)}) from exc
    raise FormError({"when": "choose when the scan should run"})


# ---- comparing and loading reports ---------------------------------------------------------
def finding_key(finding: Finding) -> str:
    identity = {k: finding.evidence[k] for k in IDENTITY_KEYS if k in finding.evidence}
    blob = json.dumps([finding.rule_id, finding.asset, identity], sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def compare_results(previous: ScanResult, current: ScanResult) -> Comparison:
    prev = {finding_key(f): f for f in previous.failures()}
    cur = {finding_key(f): f for f in current.failures()}
    return Comparison(
        new=[f for k, f in cur.items() if k not in prev],
        resolved=[f for k, f in prev.items() if k not in cur],
        unchanged=[f for k, f in cur.items() if k in prev],
    )


class RegistryService:
    def __init__(
        self,
        store: Store,
        caps: Capabilities,
        clock: Callable[[], datetime] = sched.utcnow,
    ) -> None:
        self.store = store
        self.caps = caps
        self.clock = clock

    # ---- targets -------------------------------------------------------------------------
    def create_target(self, form: Mapping, actor: str) -> tuple[Target, list[str]]:
        if len(self.store.list_targets(include_archived=True)) >= self.caps.max_targets:
            raise FormError({"name": f"the registry is limited to {self.caps.max_targets} targets"})
        fields, warnings = parse_target_form(form, self.caps)
        now = self.clock()
        with self.store.tx():
            target = self.store.create_target(now=now, authorised_by=actor, **fields)
            self.store.audit(
                now=now,
                actor=actor,
                action="target.create",
                subject=target.code,
                detail=f"{target.url} owner={target.owner} (authorisation confirmed)",
            )
        return target, warnings

    def update_target(self, code: str, form: Mapping, actor: str) -> Target:
        fields, _ = parse_target_form(form, self.caps, editing=True)
        before = self.store.get_target(code)
        if before is None:
            raise KeyError(code)
        added = [h for h in fields["extra_hosts"] if h not in before.scope_hosts]
        if added and not _flag(form, "authorised"):  # new hosts widen what may be scanned
            raise FormError(
                {
                    "authorised": "confirm that you own the added hosts or have written permission "
                    "to assess them"
                }
            )
        now = self.clock()
        with self.store.tx():
            target = self.store.update_target(code, now=now, **fields)
            if target is None:
                raise KeyError(code)
            self.store.audit(
                now=now,
                actor=actor,
                action="target.update",
                subject=code,
                detail=f"added hosts {', '.join(added)} (authorisation confirmed)" if added else "",
            )
        return target

    def archive_target(self, code: str, archived: bool, actor: str) -> bool:
        now = self.clock()
        with self.store.tx():
            ok = self.store.set_target_archived(code, archived, now)
            if ok:
                self.store.audit(
                    now=now,
                    actor=actor,
                    action="target.archive" if archived else "target.restore",
                    subject=code,
                )
        return ok

    # ---- schedules & runs ----------------------------------------------------------------
    def create_schedule(self, target_code: str, form: Mapping, actor: str) -> Schedule | Report:
        """Create a schedule, or queue a manual run when the form says "run now"."""
        target = self.store.get_target(target_code)
        if target is None or target.archived:
            raise KeyError(target_code)
        now = self.clock()
        spec = parse_schedule_form(form, self.caps, now)
        if spec is None:
            report = self.run_unless_open(target_code, actor)
            if report is None:
                raise FormError({"target": "a scan of this target is already queued or running"})
            return report
        first = sched.next_run(spec, now - timedelta(seconds=1) if spec.kind == "interval" else now)
        if first is None:
            raise FormError({"when": "this schedule would never run"})
        with self.store.tx():
            schedule = self.store.create_schedule(
                target_id=target.id,
                kind=spec.kind,
                spec=sched.spec_to_json(spec),
                description=sched.describe(spec),
                next_run_at=first,
                now=now,
            )
            self.store.audit(
                now=now,
                actor=actor,
                action="schedule.create",
                subject=schedule.code,
                detail=f"{target.code}: {schedule.description}",
            )
        return schedule

    def run_unless_open(self, target_code: str, actor: str) -> Report | None:
        """Queue a manual run, or return None while another scan of the target is open.

        Two requests at the same moment cannot both pass the check: the second one waits for the
        lock. Otherwise repeated clicks, or a script, could fill the queue with one target.
        """
        with self.store.tx():
            target = self.store.lock_target(target_code)
            if target is None:
                raise KeyError(target_code)
            if self.store.has_open_report(target.id):
                return None
            return self.run_now(target_code, actor)

    def run_now(self, target_code: str, actor: str) -> Report:
        with self.store.tx():
            target = self.store.get_target(target_code)
            if target is None or target.archived:
                raise KeyError(target_code)
            now = self.clock()
            report = self.store.create_report(
                target=target, trigger="MAN", schedule_id=None, now=now
            )
            self.store.audit(
                now=now,
                actor=actor,
                action="report.queue",
                subject=report.report_id,
                detail="manual run",
            )
        return report

    def set_schedule_enabled(self, code: str, enabled: bool, actor: str) -> bool:
        schedule = self.store.get_schedule(code)
        if schedule is None:
            return False
        now = self.clock()
        nxt = sched.next_run(sched.spec_from_json(schedule.spec), now) if enabled else None
        if enabled and nxt is None:
            raise FormError({"schedule": "this schedule has no future runs left"})
        with self.store.tx():
            ok = self.store.set_schedule_enabled(code, enabled, next_run_at=nxt)
            if ok:
                self.store.audit(
                    now=now,
                    actor=actor,
                    subject=code,
                    action="schedule.enable" if enabled else "schedule.disable",
                )
        return ok

    def delete_schedule(self, code: str, actor: str) -> bool:
        with self.store.tx():
            ok = self.store.delete_schedule(code)
            if ok:
                self.store.audit(
                    now=self.clock(), actor=actor, action="schedule.delete", subject=code
                )
        return ok

    def cancel_report(self, report_id: str, actor: str) -> bool:
        with self.store.tx():
            ok = self.store.cancel_queued(report_id, self.clock())
            if ok:
                self.store.audit(
                    now=self.clock(), actor=actor, action="report.cancel", subject=report_id
                )
        return ok

    # ---- results -------------------------------------------------------------------------
    def load_result(self, report: Report) -> ScanResult | None:
        if report.status != "completed":
            return None
        text = self.store.get_result(report.id)
        try:
            return ScanResult.model_validate_json(text) if text else None
        except ValueError:
            return None

    def export(self, report: Report, fmt: str) -> tuple[bytes, str, str]:
        if fmt not in nom.EXPORT_FORMATS:
            raise KeyError(fmt)
        result = self.load_result(report)
        if result is None:
            raise FileNotFoundError(report.report_id)
        renderer = {"md": "markdown"}.get(fmt, fmt)
        body = RENDERERS[renderer](result).encode("utf-8")
        return (
            body,
            nom.EXPORT_FORMATS[fmt][1],
            nom.export_filename(report.report_id, report.target_host, fmt),
        )

    def compare_reports(self, before: Report, after: Report) -> Comparison | None:
        """Compare two reports of one target; None when a stored result cannot be loaded."""
        if before.target_id != after.target_id:
            raise ValueError("only reports of the same target can be compared")
        old, new = self.load_result(before), self.load_result(after)
        if old is None or new is None:
            return None
        return compare_results(old, new)

    def compare_with_previous(self, report: Report) -> tuple[Report, Comparison] | None:
        previous = self.store.previous_completed(report)
        comparison = self.compare_reports(previous, report) if previous else None
        return (previous, comparison) if previous and comparison else None
