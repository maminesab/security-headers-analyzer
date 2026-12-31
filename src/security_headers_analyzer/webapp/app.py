"""Request handling for the web interface: routing, sign-in, access checks and page data.

Works on plain ``Request``/``Response`` objects, so it can be tested without a socket. All
business rules (validation, authorisation records, schedules, exports, comparisons) stay in
``RegistryService``; the handlers here only translate between HTTP and that service.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime, time, timedelta
from pathlib import Path
from urllib.parse import urlencode

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from security_headers_analyzer import __version__
from security_headers_analyzer.engine.profiles import PROFILES
from security_headers_analyzer.models import Finding, Status
from security_headers_analyzer.registry import nomenclature as nom
from security_headers_analyzer.registry import schedule as sched
from security_headers_analyzer.registry.accounts import (
    ROLES,
    AccountService,
    LoginRefused,
    Session,
)
from security_headers_analyzer.registry.processes import WORKER_ALIVE
from security_headers_analyzer.registry.service import (
    ENVIRONMENTS,
    FAIL_ON_CHOICES,
    FormError,
    RegistryService,
)
from security_headers_analyzer.registry.store import (
    Report,
    Schedule,
    StoreUnavailable,
    Target,
)
from security_headers_analyzer.webapp import charts

log = logging.getLogger("security_headers_analyzer.webapp")

HERE = Path(__file__).parent
STATIC = {"app.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8"}
PAGE_SIZE = 25
CHART_DAYS = 14
OPEN = ("queued", "running")
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; "
        "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # not "no-referrer": browsers would then send "Origin: null" with our own forms
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}
# Messages are looked up by key: a link can never put its own text on a page.
NOTICES = {
    "target-created": "Target registered.",
    "target-unresolved": "Target registered, but its host name does not resolve right now. "
    "Scans will fail until it does.",
    "target-updated": "Changes saved.",
    "target-archived": "Target archived. Its schedules were turned off.",
    "target-restored": "Target restored. Turn its schedules back on if you need them.",
    "already-open": "A scan of this target is already queued or running.",
    "schedule-created": "Schedule created.",
    "schedule-enabled": "Schedule turned on.",
    "schedule-disabled": "Schedule turned off.",
    "schedule-deleted": "Schedule deleted. Its reports were kept.",
    "report-cancelled": "Queued scan cancelled.",
    "password-changed": "Password changed. Other devices were signed out.",
    "user-created": "User created. They must choose their own password when they first sign in.",
    "user-password": "Password reset. The user must choose a new one when they next sign in.",
    "user-role": "Role changed. The user was signed out.",
    "user-disabled": "User disabled and signed out.",
    "user-enabled": "User enabled.",
    "report-not-cancelled": "This scan has already started, so it can no longer be cancelled.",
}
EXPIRED = "This form has expired. Go back, reload the page and submit it again."
TARGET_DEFAULTS = {
    "environment": "production", "profile": "web", "fail_on": "high", "probe_404": "on",
    "check_http_redirect": "on", "max_requests": "20", "delay": "0.5",
}  # fmt: skip
SCHEDULE_DEFAULTS = {
    "when": "daily", "time_of_day": "06:00", "interval_value": "6", "interval_unit": "hours",
}  # fmt: skip


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    query: Mapping[str, list[str]] = field(default_factory=dict)
    form: Mapping[str, list[str]] = field(default_factory=dict)
    headers: Mapping[str, str] = field(default_factory=dict)  # lower-case names
    address: str = "127.0.0.1"
    id: str = "-"

    def arg(self, name: str) -> str:
        return (self.query.get(name) or [""])[0].strip()

    def value(self, name: str) -> str:
        """A form value exactly as it was sent (passwords must not be trimmed)."""
        return (self.form.get(name) or [""])[0]

    def cookie(self, name: str) -> str:
        for part in self.headers.get("cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == name:
                return value
        return ""


@dataclass
class Response:
    body: bytes = b""
    status: int = 200
    content_type: str = "text/html; charset=utf-8"
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[str] = field(default_factory=list)


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def redirect(path: str, notice: str = "") -> Response:
    location = f"{path}?{urlencode({'notice': notice})}" if notice else path
    return Response(status=303, headers={"Location": location})


Handler = Callable[..., Response]
_T, _S, _R = (r.pattern for r in (nom.TARGET_CODE_RE, nom.SCHEDULE_CODE_RE, nom.REPORT_ID_RE))
_R = re.sub(r"\?P<\w+>", "?:", _R)  # one group per URL, not one per part of the ID


PUBLIC = ""  # access level of the few pages that work without signing in
_session: ContextVar[Session | None] = ContextVar("session", default=None)


class WebApp:
    def __init__(
        self,
        service: RegistryService,
        accounts: AccountService,
        *,
        allowed_hosts: frozenset[str],
        https: bool = False,
    ) -> None:
        self.service = service
        self.accounts = accounts
        self.https = https
        # __Host-: the browser only accepts it over https, for this exact host
        self.cookie = "__Host-sha-session" if https else "sha-session"
        self.login_cookie = "__Host-sha-login" if https else "sha-login"
        self.scheme = "https" if https else "http"
        self.extra_headers = {"Strict-Transport-Security": "max-age=31536000"} if https else {}
        self.assets = {name: (HERE / "static" / name).read_bytes() for name in STATIC}
        digest = hashlib.sha256(b"".join(self.assets.values())).hexdigest()[:12]
        self.store = service.store
        self.caps = service.caps
        self.zone = sched.get_zone(self.caps.display_timezone)
        self.allowed_hosts = allowed_hosts
        self.env = Environment(
            loader=FileSystemLoader(HERE / "templates"),
            autoescape=select_autoescape(default=True, default_for_string=True),
            undefined=StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self.env.filters.update(
            when=self._when, pair=lambda value: (value, value.capitalize()),
            capfirst=lambda text: text[:1].upper() + text[1:],
        )  # fmt: skip
        self.env.globals.update(
            version=__version__, caps=self.caps, triggers=nom.TRIGGERS, assets=digest,
            export_formats=tuple(nom.EXPORT_FORMATS), open_statuses=OPEN,
        )  # fmt: skip
        # Every route names the role it needs, so a new page cannot be left open by accident.
        self.routes: list[tuple[str, str, re.Pattern[str], Handler]] = [
            (access, method, re.compile(pattern), handler)
            for access, method, pattern, handler in (
                ("viewer", "GET", r"/", self.dashboard),
                (PUBLIC, "GET", r"/login", self.login_form),
                (PUBLIC, "POST", r"/login", self.login),
                ("viewer", "POST", r"/logout", self.logout),
                ("viewer", "GET", r"/account", self.account),
                ("viewer", "POST", r"/account", self.account_password),
                ("admin", "GET", r"/users", self.users),
                ("admin", "POST", r"/users", self.user_create),
                (
                    "admin",
                    "POST",
                    r"/users/([a-z0-9._@-]{3,64})/(role|password|disable|enable)",
                    self.user_action,
                ),
                (PUBLIC, "GET", r"/static/([a-z.]+)", self.static),
                ("viewer", "GET", r"/targets", self.targets),
                ("operator", "POST", r"/targets", self.target_create),
                ("operator", "GET", r"/targets/new", self.target_new),
                ("viewer", "GET", rf"/targets/({_T})", self.target_detail),
                ("operator", "GET", rf"/targets/({_T})/edit", self.target_edit),
                ("operator", "POST", rf"/targets/({_T})/edit", self.target_update),
                ("operator", "POST", rf"/targets/({_T})/(archive|restore)", self.target_archive),
                ("operator", "POST", rf"/targets/({_T})/run", self.target_run),
                ("viewer", "GET", r"/schedules", self.schedules),
                ("operator", "POST", r"/schedules", self.schedule_create),
                ("operator", "GET", r"/schedules/new", self.schedule_new),
                (
                    "operator",
                    "POST",
                    rf"/schedules/({_S})/(enable|disable|delete)",
                    self.schedule_action,
                ),
                ("viewer", "GET", r"/reports", self.reports),
                ("viewer", "GET", rf"/reports/({_R})", self.report_detail),
                ("operator", "POST", rf"/reports/({_R})/cancel", self.report_cancel),
                ("viewer", "GET", rf"/reports/({_R})/export/([a-z]+)", self.report_export),
                ("viewer", "GET", r"/compare", self.compare),
                ("admin", "GET", r"/audit", self.audit),
            )
        ]

    # ---- request pipeline ----------------------------------------------------------------
    def handle(self, request: Request) -> Response:
        _session.set(None)
        try:
            self._check_request(request)
            response = self._dispatch(request)
        except HttpError as exc:
            response = self._error(exc.status, exc.message)
        except StoreUnavailable as exc:
            log.error("request failed: %s", exc, extra={"request_id": request.id})
            response = self._error(
                503, "The database is not available right now. Please try again in a moment."
            )
            response.headers["Retry-After"] = "10"
        except Exception:
            log.exception("unexpected error", extra={"request_id": request.id})
            response = self._error(
                500, f"Something went wrong. The server log has the details under {request.id}."
            )
        response.headers = {**SECURITY_HEADERS, **self.extra_headers, **response.headers}
        return response

    @staticmethod
    def user_name() -> str:
        """Who made the request that this thread has just handled (for the access log)."""
        session = _session.get()
        return session.user.username if session else "-"

    def _check_request(self, request: Request) -> None:
        # A foreign Host header means DNS rebinding: another site's name pointing at this server.
        host = request.headers.get("host", "").lower()
        if host not in self.allowed_hosts:
            raise HttpError(421, "This server does not answer under this address.")
        origin = request.headers.get("origin")
        if request.method == "POST" and origin is not None:
            if origin.lower() != f"{self.scheme}://{host}":
                raise HttpError(403, EXPIRED)

    def _check_token(self, request: Request, expected: str) -> None:
        given = request.value("csrf_token")
        if not expected or not hmac.compare_digest(given.encode(), expected.encode()):
            raise HttpError(403, EXPIRED)

    def _dispatch(self, request: Request) -> Response:
        path_exists = False
        for access, method, pattern, handler in self.routes:
            match = pattern.fullmatch(request.path)
            if match is None:
                continue
            path_exists = True
            if method == request.method:
                if access != PUBLIC:
                    refused = self._authorise(request, access)
                    if refused:
                        return refused
                return handler(request, *match.groups())
        if path_exists:
            raise HttpError(405, "This address does not support that action.")
        raise HttpError(404, "There is no page at this address.")

    def _authorise(self, request: Request, access: str) -> Response | None:
        """None when the request may go on, otherwise where to send the visitor instead."""
        session = self.accounts.resolve(
            request.cookie(self.cookie), active="x-refresh" not in request.headers
        )
        if session is None:
            if request.method == "POST":
                raise HttpError(403, "You are signed out. Sign in and submit the form again.")
            query = urlencode(request.query, doseq=True)
            here = request.path + (f"?{query}" if query else "")
            return redirect("/login" + (f"?{urlencode({'next': here})}" if here != "/" else ""))
        _session.set(session)
        if request.method == "POST":
            self._check_token(request, session.csrf_token)
        if not session.user.may(access):
            raise HttpError(403, f"Your role ({session.user.role}) does not allow this.")
        if session.user.must_change_password and request.path not in ("/account", "/logout"):
            return redirect("/account")
        return None

    def _actor(self) -> str:
        session = _session.get()
        assert session is not None  # every route that changes something requires a role
        return session.user.username

    def _page(self, template: str, *, status: int = 200, notice: str = "", **data) -> Response:  # noqa: ANN003
        session = _session.get()
        user = session.user if session else None
        data.setdefault("csrf_token", session.csrf_token if session else "")
        html = self.env.get_template(template).render(
            nav=data.pop("nav", ""), notice=NOTICES.get(notice, ""), user=user,
            can_operate=bool(user and user.may("operator")),
            can_admin=bool(user and user.may("admin")), **data,
        )  # fmt: skip
        return Response(html.encode("utf-8"), status)

    def _error(self, status: int, message: str) -> Response:
        return self._page("error.html", status=status, code=status, message=message)

    # ---- helpers -------------------------------------------------------------------------
    def _when(self, value: datetime | None, fmt: str = "%Y-%m-%d %H:%M") -> str:
        return value.astimezone(self.zone).strftime(fmt) if value else "–"

    def _target(self, code: str) -> Target:
        target = self.store.get_target(code)
        if target is None:
            raise HttpError(404, f"There is no target {code}.")
        return target

    def _report(self, report_id: str) -> Report:
        report = self.store.get_report(report_id)
        if report is None:
            raise HttpError(404, f"There is no report {report_id}.")
        return report

    def _worker_alive(self) -> bool:
        return bool(self.store.live_workers(self.service.clock() - WORKER_ALIVE))

    def _page_number(self, request: Request) -> int:
        raw = request.arg("page")
        return min(max(int(raw), 1), 1_000_000) if re.fullmatch(r"[0-9]{1,7}", raw) else 1

    # ---- dashboard -----------------------------------------------------------------------
    def dashboard(self, request: Request) -> Response:
        now = self.service.clock()
        first_day = now.astimezone(UTC).date() - timedelta(days=CHART_DAYS - 1)
        daily = self.store.daily_verdicts(datetime.combine(first_day, time(), tzinfo=UTC))
        days = [
            (day, *daily.get(day.isoformat(), (0, 0)))
            for day in (first_day + timedelta(days=i) for i in range(CHART_DAYS))
        ]
        targets = self.store.list_targets()
        latest = self.store.latest_completed_by_target()
        verdicts = [latest[t.code].verdict for t in targets if t.code in latest]
        upcoming = sorted(
            (s for s in self.store.list_schedules(include_finished=False) if s.next_run_at),
            key=lambda s: s.next_run_at or now,
        )
        # failing targets first: that is what the reader has to act on
        order = {"FAIL": 0, None: 1, "PASS": 2}
        rows = [(t, latest.get(t.code)) for t in targets]
        rows.sort(key=lambda r: (order[r[1].verdict if r[1] else None], r[0].id))
        return self._page(
            "dashboard.html", nav="dashboard", notice=request.arg("notice"),
            counts=self.store.counts(now - timedelta(days=7)),
            passing=verdicts.count("PASS"), failing=verdicts.count("FAIL"),
            unscanned=len(targets) - len(verdicts), rows=rows[:10], n_targets=len(targets),
            days=days, has_history=any(p or f for _, p, f in days),
            chart=charts.verdict_chart(days), upcoming=upcoming[:5],
            no_worker=not self._worker_alive(),
            recent=self.store.list_reports(limit=8)[0],
        )  # fmt: skip

    def static(self, request: Request, name: str) -> Response:
        if name not in self.assets:  # an allow-list: no path is ever built from other input
            raise HttpError(404, "There is no page at this address.")
        # pages link to these files with a hash of their content, so they can be kept for good
        forever = {"Cache-Control": "public, max-age=31536000, immutable"}
        return Response(self.assets[name], content_type=STATIC[name], headers=forever)

    # ---- signing in ----------------------------------------------------------------------
    def _set_cookie(self, name: str, value: str) -> str:
        secure = "; Secure" if self.https else ""
        expired = "" if value else "; Max-Age=0"
        return f"{name}={value}; Path=/; HttpOnly; SameSite=Lax{secure}{expired}"

    def _login_page(
        self, request: Request, *, error: str = "", username: str = "", status: int = 200
    ) -> Response:
        # There is no session yet, so this form is protected by a cookie that another site can
        # neither read nor set, and that has to match the hidden field.
        token = secrets.token_urlsafe(24)
        response = self._page(
            "login.html", status=status, error=error, username=username, csrf_token=token,
            next=_local_path(request.arg("next") or request.value("next")),
        )  # fmt: skip
        response.cookies.append(self._set_cookie(self.login_cookie, token))
        return response

    def login_form(self, request: Request) -> Response:
        if self.accounts.resolve(request.cookie(self.cookie)):
            return redirect("/")
        return self._login_page(request)

    def login(self, request: Request) -> Response:
        self._check_token(request, request.cookie(self.login_cookie))
        username = request.value("username")
        try:
            session = self.accounts.login(username, request.value("password"), request.address)
        except LoginRefused as exc:
            status = 429 if exc.throttled else 401
            return self._login_page(request, error=str(exc), username=username, status=status)
        _session.set(session)
        response = redirect(_local_path(request.value("next")))
        response.cookies = [
            self._set_cookie(self.cookie, session.token),
            self._set_cookie(self.login_cookie, ""),
        ]
        return response

    def logout(self, request: Request) -> Response:
        session = _session.get()
        assert session is not None
        self.accounts.logout(session)
        response = redirect("/login")
        response.cookies.append(self._set_cookie(self.cookie, ""))
        return response

    # ---- users ---------------------------------------------------------------------------
    def account(self, request: Request) -> Response:
        return self._page("account.html", notice=request.arg("notice"), errors={})

    def account_password(self, request: Request) -> Response:
        session = _session.get()
        assert session is not None
        values = (request.value(n) for n in ("current", "new", "repeat"))
        try:
            self.accounts.change_own_password(session, *values)
        except FormError as exc:
            return self._page("account.html", status=422, errors=exc.errors)
        return redirect("/account", "password-changed")

    def _users_page(
        self, request: Request, *, errors: dict | None = None, values: Mapping | None = None
    ) -> Response:
        return self._page(
            "users.html", nav="users", status=422 if errors else 200, errors=errors or {},
            notice=request.arg("notice"), users=self.accounts.list_users(), roles=ROLES,
            v={"username": "", "role": "viewer", **_first_values(values or {}), "password": ""},
        )  # fmt: skip

    def users(self, request: Request) -> Response:
        return self._users_page(request)

    def user_create(self, request: Request) -> Response:
        try:
            self.accounts.create_user(
                request.value("username"), request.value("password"), request.value("role"),
                actor=self._actor(),
            )  # fmt: skip
        except FormError as exc:
            return self._users_page(request, errors=exc.errors, values=request.form)
        return redirect("/users", "user-created")

    def user_action(self, request: Request, username: str, action: str) -> Response:
        actor = self._actor()
        try:
            if action == "role":
                self.accounts.set_role(username, request.value("role"), actor=actor)
            elif action == "password":
                self.accounts.reset_password(username, request.value("password"), actor=actor)
            else:
                self.accounts.set_disabled(username, action == "disable", actor=actor)
        except KeyError as exc:
            raise HttpError(404, "There is no such user.") from exc
        except FormError as exc:
            return self._users_page(request, errors={"user": f"{username}: {exc}"})
        suffix = {"disable": "disabled", "enable": "enabled"}.get(action, action)
        return redirect("/users", f"user-{suffix}")

    # ---- targets -------------------------------------------------------------------------
    def targets(self, request: Request) -> Response:
        archived = request.arg("archived") == "1"
        return self._page(
            "targets.html", nav="targets", notice=request.arg("notice"), archived=archived,
            targets=self.store.list_targets(include_archived=archived),
            latest=self.store.latest_completed_by_target(),
        )  # fmt: skip

    def _target_form(
        self, values: Mapping, *, target: Target | None = None, errors: dict | None = None
    ) -> Response:
        return self._page(
            "target_form.html", nav="targets", status=422 if errors else 200, target=target,
            v=_first_values(values), errors=errors or {}, environments=ENVIRONMENTS,
            profiles=PROFILES.values(), fail_on_choices=FAIL_ON_CHOICES,
        )  # fmt: skip

    def target_new(self, request: Request) -> Response:
        return self._target_form(TARGET_DEFAULTS)

    def target_create(self, request: Request) -> Response:
        try:
            target, warnings = self.service.create_target(request.form, self._actor())
        except FormError as exc:
            return self._target_form(request.form, errors=exc.errors)
        return redirect(
            f"/targets/{target.code}", "target-unresolved" if warnings else "target-created"
        )

    def target_detail(self, request: Request, code: str) -> Response:
        target = self._target(code)
        history = self.store.target_history(code, limit=20)
        points = [
            (self._when(r.created_at, "%d %b"), self._when(r.created_at), r.n_fail,
             f"/reports/{r.report_id}")
            for r in history
        ]  # fmt: skip
        reports, total = self.store.list_reports(target=code, limit=10)
        return self._page(
            "target_detail.html", nav="targets", notice=request.arg("notice"), target=target,
            latest=history[-1] if history else None, history=history,
            chart=charts.findings_chart(points), reports=reports, total=total,
            schedules=self.store.list_schedules(target_code=code),
            busy=self.store.has_open_report(target.id),
        )  # fmt: skip

    def target_edit(self, request: Request, code: str) -> Response:
        t = self._target(code)
        values = {
            "name": t.name, "owner": t.owner, "environment": t.environment, "profile": t.profile,
            "fail_on": t.fail_on, "routes": "\n".join(t.routes), "notes": t.notes,
            "extra_hosts": "\n".join(t.extra_hosts), "max_requests": str(t.max_requests),
            "delay": f"{t.delay:g}", "probe_404": "on" if t.probe_404 else "",
            "check_http_redirect": "on" if t.check_http_redirect else "",
        }  # fmt: skip
        return self._target_form(values, target=t)

    def target_update(self, request: Request, code: str) -> Response:
        target = self._target(code)
        try:
            self.service.update_target(code, request.form, self._actor())
        except FormError as exc:
            return self._target_form(request.form, target=target, errors=exc.errors)
        return redirect(f"/targets/{code}", "target-updated")

    def target_archive(self, request: Request, code: str, action: str) -> Response:
        self._target(code)
        self.service.archive_target(code, action == "archive", self._actor())
        return redirect(f"/targets/{code}", f"target-{action}d")

    def target_run(self, request: Request, code: str) -> Response:
        target = self._target(code)
        if target.archived:
            raise HttpError(409, "This target is archived. Restore it before scanning.")
        report = self.service.run_unless_open(code, self._actor())
        if report is None:  # a double click must not scan twice
            return redirect(f"/targets/{code}", "already-open")
        return redirect(f"/reports/{report.report_id}")

    # ---- schedules -----------------------------------------------------------------------
    def schedules(self, request: Request) -> Response:
        return self._page(
            "schedules.html", nav="schedules", notice=request.arg("notice"),
            schedules=self.store.list_schedules(),
            targets={t.code: t for t in self.store.list_targets(include_archived=True)},
        )  # fmt: skip

    def _schedule_form(self, values: Mapping, *, errors: dict | None = None) -> Response:
        return self._page(
            "schedule_form.html", nav="schedules", status=422 if errors else 200,
            v={"timezone": self.caps.display_timezone, **_first_values(values)},
            weekdays_on=set(values.get("weekdays", ())), errors=errors or {},
            targets=self.store.list_targets(), weekdays=tuple(enumerate(sched.WEEKDAYS)),
            timezones=sched.timezone_names(),
        )  # fmt: skip

    def schedule_new(self, request: Request) -> Response:
        return self._schedule_form({**SCHEDULE_DEFAULTS, "target": request.arg("target")})

    def schedule_create(self, request: Request) -> Response:
        code = (request.form.get("target") or [""])[0]
        try:
            created = self.service.create_schedule(code, request.form, self._actor())
        except KeyError:
            return self._schedule_form(request.form, errors={"target": "choose a target"})
        except FormError as exc:
            return self._schedule_form(request.form, errors=exc.errors)
        if isinstance(created, Schedule):
            return redirect("/schedules", "schedule-created")
        return redirect(f"/reports/{created.report_id}")

    def schedule_action(self, request: Request, code: str, action: str) -> Response:
        actor = self._actor()
        if self.store.get_schedule(code) is None:
            raise HttpError(404, f"There is no schedule {code}.")
        if action == "delete":
            self.service.delete_schedule(code, actor)
            return redirect("/schedules", "schedule-deleted")
        try:
            changed = self.service.set_schedule_enabled(code, action == "enable", actor)
        except FormError as exc:
            raise HttpError(409, f"{code}: {exc.errors['schedule']}.") from exc
        if not changed:
            raise HttpError(409, f"{code} has finished and can no longer be changed.")
        return redirect("/schedules", f"schedule-{action}d")

    # ---- reports -------------------------------------------------------------------------
    def reports(self, request: Request) -> Response:
        names = ("q", "target", "verdict", "status", "trigger", "since", "until")
        chosen = {name: request.arg(name)[:200] for name in names}
        errors = []
        dates: dict[str, datetime | None] = {"since": None, "until": None}
        for name, clock in (("since", time()), ("until", time(23, 59, 59))):
            if chosen[name]:
                try:
                    day = datetime.strptime(chosen[name], "%Y-%m-%d").date()
                    dates[name] = datetime.combine(day, clock, tzinfo=self.zone).astimezone(UTC)
                except (ValueError, OverflowError):
                    errors.append(f"“{chosen[name]}” is not a valid date, so it was ignored.")
        page = self._page_number(request)
        reports, total = self.store.list_reports(
            target=chosen["target"], trigger=chosen["trigger"], status=chosen["status"],
            verdict=chosen["verdict"], query=chosen["q"], since=dates["since"],
            until=dates["until"], limit=PAGE_SIZE, offset=(page - 1) * PAGE_SIZE,
        )  # fmt: skip
        active = {k: v for k, v in chosen.items() if v}
        return self._page(
            "reports.html", nav="reports", notice=request.arg("notice"), reports=reports,
            total=total, chosen=chosen, filtered=bool(active), errors=errors,
            statuses=nom.STATUSES, verdicts=nom.VERDICTS,
            targets=self.store.list_targets(include_archived=True),
            pager=_pager("/reports", active, page, total),
        )  # fmt: skip

    def report_detail(self, request: Request, report_id: str) -> Response:
        report = self._report(report_id)
        result = self.service.load_result(report)
        findings: dict[str, list[Finding]] = {s.value: [] for s in Status}
        for finding in result.findings if result else ():
            findings[finding.status.value].append(finding)
        findings["fail"].sort(key=lambda f: (-f.severity.rank, f.rule_id))
        return self._page(
            "report_detail.html", nav="reports", notice=request.arg("notice"), report=report,
            result=result, findings=findings,
            target=self.store.get_target_by_id(report.target_id),
            previous=self.service.compare_with_previous(report) if result else None,
            no_worker=report.status == "queued" and not self._worker_alive(),
        )  # fmt: skip

    def report_cancel(self, request: Request, report_id: str) -> Response:
        self._report(report_id)
        done = self.service.cancel_report(report_id, self._actor())
        return redirect(
            f"/reports/{report_id}", "report-cancelled" if done else "report-not-cancelled"
        )

    def report_export(self, request: Request, report_id: str, fmt: str) -> Response:
        report = self._report(report_id)
        try:
            body, content_type, filename = self.service.export(report, fmt)
        except KeyError as exc:
            raise HttpError(404, "Unknown export format.") from exc
        except FileNotFoundError as exc:
            raise HttpError(404, "This report has no stored result to export.") from exc
        # always a download: an exported HTML report must not run in this origin
        return Response(
            body,
            content_type=content_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    # ---- comparison ----------------------------------------------------------------------
    def compare(self, request: Request) -> Response:
        before_id, after_id = request.arg("before"), request.arg("after")
        code = request.arg("target")
        before = after = comparison = None
        error = ""
        status = 200
        if after_id and not code:
            code = self._report(after_id).target_code
        target = self._target(code) if code else None
        options = list(reversed(self.store.target_history(code, limit=200))) if target else []
        if before_id and after_id:
            before, after = self._report(before_id), self._report(after_id)
            if (before.created_at, before.id) > (after.created_at, after.id):
                before, after = after, before  # "new" and "resolved" only make sense forwards
            if before.id == after.id:
                error = "Choose two different reports."
            else:
                try:
                    comparison = self.service.compare_reports(before, after)
                    if comparison is None:
                        error = "At least one of these reports has no stored result."
                except ValueError as exc:
                    error = f"{str(exc).capitalize()}."
            status = 422 if error else 200
        elif len(options) >= 2:
            after, before = options[0], options[1]
        return self._page(
            "compare.html", nav="compare", status=status, target=target, options=options,
            targets=self.store.list_targets(include_archived=True), before=before, after=after,
            comparison=comparison, error=error,
        )  # fmt: skip

    # ---- audit ---------------------------------------------------------------------------
    def audit(self, request: Request) -> Response:
        page = self._page_number(request)
        entries, total = self.store.list_audit(PAGE_SIZE, (page - 1) * PAGE_SIZE)
        return self._page(
            "audit.html", nav="audit", entries=entries, total=total,
            pager=_pager("/audit", {}, page, total),
        )  # fmt: skip


def _local_path(target: str) -> str:
    """Only paths on this site: a login link must not send people to another one afterwards."""
    if re.fullmatch(r"/(?![/\\])[\x21-\x7e]*", target) and "\\" not in target:
        return target
    return "/"


def _first_values(form: Mapping) -> dict[str, str]:
    """Form values for re-display (parsed forms hold lists, defaults hold plain strings)."""
    return {k: (v[0] if v else "") if isinstance(v, list) else v for k, v in form.items()}


def _pager(path: str, query: dict[str, str], page: int, total: int) -> dict:
    pages = max(1, -(-total // PAGE_SIZE))

    def link(number: int) -> str:
        return f"{path}?{urlencode({**query, 'page': number})}"

    return {
        "page": page,
        "pages": pages,
        "previous": link(min(page - 1, pages)) if page > 1 else "",
        "next": link(page + 1) if page < pages else "",
    }
