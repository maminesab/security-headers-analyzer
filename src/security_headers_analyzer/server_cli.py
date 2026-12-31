"""Commands for the registry: web server, workers, database and users.

Configuration comes from SHA_* environment variables (see .env.example). The database driver and
the web server are an optional extra, so they are imported only when one of these commands runs.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer

if TYPE_CHECKING:
    from security_headers_analyzer.registry.accounts import AccountService
    from security_headers_analyzer.settings import Settings

EXIT_USAGE = 2
EXIT_UNAVAILABLE = 3

db = typer.Typer(help="Database schema and data.", no_args_is_help=True)
users = typer.Typer(help="Accounts for the web interface.", no_args_is_help=True)


def register(app: typer.Typer) -> None:
    app.command()(serve)
    app.command()(web)
    app.command()(worker)
    app.command()(healthcheck)
    app.add_typer(db, name="db")
    app.add_typer(users, name="users")


def _die(message: str, code: int = EXIT_USAGE) -> typer.Exit:
    typer.secho(message, fg=typer.colors.RED, err=True)
    return typer.Exit(code)


def _settings(**overrides: object) -> Settings:
    if any(importlib.util.find_spec(m) is None for m in ("psycopg", "psycopg_pool", "waitress")):
        raise _die(
            'this command needs the server extra: pip install "security-headers-analyzer[server]"'
        )
    from security_headers_analyzer.logs import setup_logging
    from security_headers_analyzer.settings import Settings, SettingsError

    try:
        settings = Settings.from_env(os.environ, **overrides)
    except SettingsError as exc:
        raise _die(f"configuration error: {exc}") from exc
    setup_logging(settings.log_level, settings.log_format)
    if settings.allow_private_targets:
        typer.secho(
            "WARNING: private-network targets are allowed.", fg=typer.colors.YELLOW, err=True
        )
    return settings


@contextmanager
def _errors() -> Iterator[None]:
    """Turn expected failures into one clear line and an exit code."""
    import psycopg

    from security_headers_analyzer.registry.legacy import ImportRefused
    from security_headers_analyzer.registry.migrate import SchemaError
    from security_headers_analyzer.registry.service import FormError
    from security_headers_analyzer.registry.store import StoreUnavailable

    try:
        yield
    except (SchemaError, FormError, ImportRefused) as exc:
        raise _die(str(exc)) from exc
    except (StoreUnavailable, psycopg.Error) as exc:
        raise _die(f"database error: {str(exc).strip()}", EXIT_UNAVAILABLE) from exc
    except OSError as exc:
        raise _die(f"cannot start: {exc}") from exc


# ---- processes -------------------------------------------------------------------------------
def web() -> None:
    """Run the web interface only (scans need at least one worker process)."""
    settings = _settings()
    with _errors():
        from security_headers_analyzer.registry.processes import open_store
        from security_headers_analyzer.webapp.server import serve as run

        with open_store(settings) as store:
            run(settings, store)


def worker() -> None:
    """Run scheduled and queued scans. Start as many of these as you need."""
    settings = _settings()
    with _errors():
        from security_headers_analyzer.registry.processes import run_worker

        run_worker(settings)


def serve(
    port: Annotated[int | None, typer.Option(min=1, max=65535, help="Port [SHA_PORT]")] = None,
    timezone: Annotated[
        str | None, typer.Option(help="Time zone for the pages [SHA_TIMEZONE]")
    ] = None,
    workers: Annotated[
        int | None, typer.Option(min=1, max=32, help="Scans at once [SHA_WORKER_CONCURRENCY]")
    ] = None,
    min_interval: Annotated[
        int | None,
        typer.Option(min=1, max=1440, help="Shortest schedule interval [SHA_MIN_INTERVAL_MINUTES]"),
    ] = None,
    allow_private_targets: Annotated[
        bool | None,
        typer.Option(help="Let targets opt in to private addresses [SHA_ALLOW_PRIVATE_TARGETS]"),
    ] = None,
) -> None:
    """Run the web interface and one worker together in this process (small installations)."""
    # a changed port on this computer is part of the address that people open
    url = f"http://127.0.0.1:{port}" if port and not os.environ.get("SHA_PUBLIC_URL") else None
    settings = _settings(
        port=port, timezone=timezone, worker_concurrency=workers,
        min_interval_minutes=min_interval, allow_private_targets=allow_private_targets,
        public_url=url,
    )  # fmt: skip
    with _errors():
        from security_headers_analyzer.registry.processes import make_scheduler, open_store
        from security_headers_analyzer.webapp.server import serve as run

        with open_store(settings) as store:
            scheduler = make_scheduler(settings, store)
            scheduler.start()
            typer.echo(f"Security Headers Registry: {settings.public_url}  (press Ctrl+C to stop)")
            try:
                run(settings, store)
            finally:
                scheduler.stop(settings.worker_shutdown_seconds)


def healthcheck(role: Annotated[str, typer.Argument(help="web or worker")]) -> None:
    """Exit 0 if the process on this machine works (for container health checks)."""
    settings = _settings()
    if role == "worker":
        with _errors():
            from security_headers_analyzer.registry.processes import worker_is_healthy

            if not worker_is_healthy(settings):
                raise _die("no recent heartbeat from a worker on this host", EXIT_UNAVAILABLE)
    elif role == "web":
        from http.client import HTTPConnection, HTTPException

        host = "127.0.0.1" if settings.listen_host in ("0.0.0.0", "::") else settings.listen_host  # noqa: S104
        try:
            connection = HTTPConnection(host, settings.port, timeout=4)
            connection.request("GET", "/readyz")
            status = connection.getresponse().status
        except (OSError, HTTPException) as exc:
            raise _die(f"no answer: {exc}", EXIT_UNAVAILABLE) from exc
        if status != 200:
            raise _die(f"not ready (HTTP {status})", EXIT_UNAVAILABLE)
    else:
        raise _die("choose web or worker")
    typer.echo("ok")


# ---- database --------------------------------------------------------------------------------
@db.command("migrate")
def db_migrate() -> None:
    """Create or upgrade the schema. Safe to run again; back up before an upgrade."""
    settings = _settings()
    with _errors():
        from security_headers_analyzer.registry.migrate import migrate

        done = migrate(settings.conninfo, app_role=settings.db_app_role or None)
    typer.echo(f"applied: {', '.join(done)}" if done else "the database is up to date")


@db.command("check")
def db_check() -> None:
    """Exit 0 if the schema fits this version."""
    settings = _settings()
    with _errors():
        from security_headers_analyzer.registry.processes import open_store

        open_store(settings, wait_seconds=0).close()
    typer.echo("the database is up to date")


@db.command("import-sqlite")
def db_import_sqlite(
    data_dir: Annotated[Path, typer.Argument(help="Old data directory (with registry.sqlite3)")],
) -> None:
    """Copy an old SQLite registry into this empty one. The old files are only read."""
    settings = _settings()
    with _errors():
        from security_headers_analyzer.registry.legacy import import_sqlite
        from security_headers_analyzer.registry.processes import open_store

        with open_store(settings, wait_seconds=0) as store:
            counts = import_sqlite(store, data_dir)
    typer.echo("imported " + ", ".join(f"{n} {name}" for name, n in counts.items()))


# ---- users -----------------------------------------------------------------------------------
def _password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    return typer.prompt("Password", hide_input=True, confirmation_prompt=True)


@contextmanager
def _accounts() -> Iterator[AccountService]:
    settings = _settings()
    with _errors():
        from security_headers_analyzer.registry.processes import make_accounts, open_store

        with open_store(settings, wait_seconds=0) as store:
            try:
                yield make_accounts(settings, store)
            except KeyError as exc:
                raise _die(f"there is no user {exc}") from exc


Username = Annotated[str, typer.Argument()]
Stdin = Annotated[bool, typer.Option("--password-stdin", help="Read the password from stdin")]


@users.command("add")
def users_add(
    username: Username,
    role: Annotated[str, typer.Option(help="viewer, operator or admin")] = "viewer",
    password_stdin: Stdin = False,
) -> None:
    """Create a user. The password is asked for and never taken from the command line."""
    with _accounts() as accounts:
        user = accounts.create_user(
            username, _password(password_stdin), role, actor="cli", must_change=False
        )
    typer.echo(f"created {user.username} ({user.role})")


@users.command("list")
def users_list() -> None:
    """List all users."""
    with _accounts() as accounts:
        for user in accounts.list_users():
            state = "disabled" if user.disabled else "active"
            typer.echo(f"{user.username:32} {user.role:9} {state}")


@users.command("set-password")
def users_set_password(username: Username, password_stdin: Stdin = False) -> None:
    """Set a new password and sign the user out everywhere."""
    with _accounts() as accounts:
        accounts.reset_password(
            username.lower(), _password(password_stdin), actor="cli", must_change=False
        )
    typer.echo("password changed")


@users.command("set-role")
def users_set_role(username: Username, role: Annotated[str, typer.Argument()]) -> None:
    """Change the role: viewer, operator or admin."""
    with _accounts() as accounts:
        accounts.set_role(username.lower(), role, actor="cli")
    typer.echo("role changed")


@users.command("disable")
def users_disable(username: Username) -> None:
    """Block a user and sign them out."""
    with _accounts() as accounts:
        accounts.set_disabled(username.lower(), True, actor="cli")
    typer.echo("disabled")


@users.command("enable")
def users_enable(username: Username) -> None:
    """Allow a disabled user to sign in again."""
    with _accounts() as accounts:
        accounts.set_disabled(username.lower(), False, actor="cli")
    typer.echo("enabled")
