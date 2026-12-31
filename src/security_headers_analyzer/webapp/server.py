"""Serves the web interface through WSGI with waitress, a production web server.

TLS belongs in a reverse proxy in front of this server (see docs/DEPLOYMENT.md).
"""

from __future__ import annotations

import logging
import secrets
import time
from collections.abc import Callable, Iterable
from urllib.parse import parse_qs

from waitress.server import create_server

from security_headers_analyzer.registry.migrate import SchemaError
from security_headers_analyzer.registry.processes import (
    capabilities,
    make_accounts,
    on_termination,
    open_listener,
)
from security_headers_analyzer.registry.service import RegistryService
from security_headers_analyzer.registry.store import Store, StoreUnavailable
from security_headers_analyzer.settings import Settings
from security_headers_analyzer.webapp.app import (
    SECURITY_HEADERS,
    HttpError,
    Request,
    Response,
    WebApp,
)

log = logging.getLogger("security_headers_analyzer.access")

MAX_BODY = 64 * 1024
MAX_FIELDS = 100
FORM_TYPE = "application/x-www-form-urlencoded"
REASONS = {
    200: "OK", 303: "See Other", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
    404: "Not Found", 405: "Method Not Allowed", 409: "Conflict", 415: "Unsupported Media Type",
    421: "Misdirected Request", 422: "Unprocessable Content", 429: "Too Many Requests",
    500: "Internal Server Error", 503: "Service Unavailable",
}  # fmt: skip
OPTIONAL_HEADERS = (("origin", "HTTP_ORIGIN"), ("x-refresh", "HTTP_X_REFRESH"))
Wsgi = Callable[[dict, Callable], Iterable[bytes]]


def _plain(status: int, text: str) -> Response:
    return Response(text.encode(), status, "text/plain; charset=utf-8", dict(SECURITY_HEADERS))


def _parse(raw: str) -> dict[str, list[str]]:
    try:
        values = parse_qs(raw, keep_blank_values=True, max_num_fields=MAX_FIELDS)
    except ValueError as exc:
        raise HttpError(400, "Too many fields.") from exc
    if any("\x00" in v for vs in values.values() for v in vs):
        raise HttpError(400, "Unexpected characters.")
    return values


def _read_form(environ: dict) -> dict[str, list[str]]:
    if environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower() != FORM_TYPE:
        raise HttpError(415, "Only HTML form data is accepted.")
    # waitress has already refused bodies above MAX_BODY and worked out the real length
    body = environ["wsgi.input"].read(min(int(environ.get("CONTENT_LENGTH") or 0), MAX_BODY))
    try:
        return _parse(body.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise HttpError(400, "The form is not UTF-8 text.") from exc


def _health(store: Store, path: str) -> Response:
    """/healthz: this process answers. /readyz: it can also use the database."""
    if path == "/readyz":
        try:
            store.check_schema()
        except (StoreUnavailable, SchemaError) as exc:
            log.warning("not ready: %s", exc)
            return _plain(503, "not ready")
    return _plain(200, "ok")


def make_wsgi(app: WebApp, store: Store) -> Wsgi:
    def application(environ: dict, start_response: Callable) -> Iterable[bytes]:
        started = time.perf_counter()
        method, path = environ["REQUEST_METHOD"], environ.get("PATH_INFO", "") or "/"
        request_id = secrets.token_hex(8)
        user = "-"
        if path in ("/healthz", "/readyz"):  # before the Host check: probes use an IP address
            response = _health(store, path)
        elif method not in ("GET", "HEAD", "POST"):
            response = _plain(405, "Method not allowed.")
        else:
            try:
                request = Request(
                    method="GET" if method == "HEAD" else method,
                    path=path,
                    query=_parse(environ.get("QUERY_STRING", "")),
                    form=_read_form(environ) if method == "POST" else {},
                    headers={
                        "host": environ.get("HTTP_HOST", ""),
                        "cookie": environ.get("HTTP_COOKIE", ""),
                        **{name: environ[key] for name, key in OPTIONAL_HEADERS if key in environ},
                    },
                    address=environ.get("REMOTE_ADDR", "-"),
                    id=request_id,
                )
                response = app.handle(request)
                user = app.user_name()
            except HttpError as exc:
                response = _plain(exc.status, exc.message)
        headers = [
            ("Content-Type", response.content_type),
            ("Content-Length", str(len(response.body))),
            ("X-Request-ID", request_id),
            *response.headers.items(),
            *(("Set-Cookie", c) for c in response.cookies),
        ]
        start_response(f"{response.status} {REASONS.get(response.status, 'Unknown')}", headers)
        quiet = path in ("/healthz", "/readyz") or path.startswith("/static/")
        log.log(
            logging.DEBUG if quiet else logging.INFO,
            "request",
            extra={
                "request_id": request_id, "method": method, "path": path[:300],
                "status": response.status, "user": user, "client": environ.get("REMOTE_ADDR", "-"),
                "ms": round((time.perf_counter() - started) * 1000, 1),
            },  # the query string is left out: it can hold search terms
        )  # fmt: skip
        return [] if method == "HEAD" else [response.body]

    return application


def build_app(settings: Settings, store: Store) -> WebApp:
    return WebApp(
        RegistryService(store, capabilities(settings)),
        make_accounts(settings, store),
        allowed_hosts=settings.allowed_hosts,
        https=settings.https,
    )


def build_server(settings: Settings, store: Store):  # noqa: ANN201  (waitress has no types)
    options: dict[str, object] = {}
    if settings.trusted_proxy:  # otherwise anyone could invent the address used for throttling
        options = {
            "trusted_proxy": settings.trusted_proxy,
            "trusted_proxy_count": 1,
            "trusted_proxy_headers": {"x-forwarded-for"},
        }
    return create_server(
        make_wsgi(build_app(settings, store), store),
        sockets=[open_listener(settings.listen_host, settings.port)],
        threads=settings.web_threads,
        ident="sha-registry",
        max_request_body_size=MAX_BODY,
        max_request_header_size=32 * 1024,
        channel_timeout=30,
        connection_limit=200,
        clear_untrusted_proxy_headers=True,
        expose_tracebacks=False,
        **options,
    )


def serve(settings: Settings, store: Store) -> None:
    """Answer requests until SIGTERM or Ctrl+C."""
    server = build_server(settings, store)

    def stop() -> None:
        raise SystemExit  # waitress ends its loop on this and lets running requests finish

    on_termination(stop)
    try:
        log.info("web interface ready at %s", settings.public_url)
        server.run()
    finally:
        server.close()
    log.info("web interface stopped")
