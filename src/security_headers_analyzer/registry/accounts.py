"""Users, passwords, sessions and login throttling."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import re
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import NoReturn

from psycopg.errors import UniqueViolation

from security_headers_analyzer.registry import schedule as sched
from security_headers_analyzer.registry.service import FormError
from security_headers_analyzer.registry.store import Store, _build, one

ROLES = ("viewer", "operator", "admin")  # each role includes the ones before it
USERNAME_RE = re.compile(r"[a-z0-9][a-z0-9._@-]{2,63}")
MIN_PASSWORD, MAX_PASSWORD = 12, 200

# scrypt with 32 MiB per hash. The semaphore bounds the memory that a login flood can use.
_N, _R, _P = 2**15, 8, 1
_hashing = threading.BoundedSemaphore(4)

THROTTLE_WINDOW = timedelta(minutes=15)
MAX_PER_USER_AND_ADDRESS = 5
MAX_PER_ADDRESS = 30
MAX_PER_USER = 50  # high, so that a stranger cannot easily lock somebody out
_THROTTLE_LOCK = 7_350_022  # any fixed number that nothing else uses


class LoginRefused(Exception):
    """Wrong credentials or too many attempts. The message is safe to show."""

    def __init__(self, message: str, *, throttled: bool = False) -> None:
        super().__init__(message)
        self.throttled = throttled


@dataclass(frozen=True)
class User:
    id: int
    username: str
    role: str
    disabled: bool
    must_change_password: bool
    created_at: datetime
    last_login_at: datetime | None

    def may(self, role: str) -> bool:
        return ROLES.index(self.role) >= ROLES.index(role)


@dataclass(frozen=True)
class Session:
    user: User
    token: str

    @property
    def csrf_token(self) -> str:
        """Bound to the session, so nothing extra has to be stored."""
        return hashlib.sha256(b"csrf:" + self.token.encode()).hexdigest()


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    with _hashing:
        return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=2**27, dklen=32)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, _N, _R, _P)
    encoded = (base64.b64encode(b).decode() for b in (salt, digest))
    return "$".join(("scrypt", str(_N), str(_R), str(_P), *encoded))


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt" or len(password) > MAX_PASSWORD:
            return False
        actual = _scrypt(password, base64.b64decode(salt), int(n), int(r), int(p))
        return hmac.compare_digest(actual, base64.b64decode(digest))
    except (ValueError, binascii.Error):
        return False


_UNKNOWN_USER_HASH = hash_password(secrets.token_urlsafe(16))


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _network(address: str) -> str:
    """What counts as one visitor. An IPv6 customer owns at least a /64 and can change addresses
    in it at will, so a limit for each single address would be no limit."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return address
    if ip.version == 4:
        return str(ip)
    return str(ip.ipv4_mapped or ipaddress.ip_network((ip, 64), strict=False))


def check_username(username: str) -> str:
    name = username.strip().lower()
    if not USERNAME_RE.fullmatch(name):
        raise FormError(
            {"username": "use 3-64 letters, digits or . _ @ - (starting with a letter or digit)"}
        )
    return name


def check_password(password: str, username: str, *, field: str = "password") -> str:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise FormError({field: f"use {MIN_PASSWORD} to {MAX_PASSWORD} characters"})
    if len(set(password)) < 5 or username in password.lower():
        raise FormError({field: "too easy to guess: avoid repeated characters and the user name"})
    return password


class AccountService:
    def __init__(
        self,
        store: Store,
        *,
        idle: timedelta = timedelta(minutes=60),
        max_age: timedelta = timedelta(hours=12),
        clock: Callable[[], datetime] = sched.utcnow,
    ) -> None:
        self.store = store
        self.idle = idle
        self.max_age = max_age
        self.clock = clock

    def _audit(self, actor: str, action: str, subject: str, detail: str = "") -> None:
        self.store.audit(
            now=self.clock(), actor=actor, action=action, subject=subject, detail=detail
        )

    # ---- signing in ----------------------------------------------------------------------
    def login(self, username: str, password: str, address: str) -> Session:
        name = username.strip().lower()[:200]
        now = self.clock()
        network = _network(address)
        self._start_attempt(name, network, now)
        with self.store.tx() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = %s", (name,)).fetchone()
        # the same work for unknown names, so that timing does not reveal who has an account
        correct = verify_password(password, row["password_hash"] if row else _UNKNOWN_USER_HASH)
        if row is None or not correct or row["disabled"]:
            self._refuse(name if row else "(unknown user)", address)
        token = secrets.token_urlsafe(32)
        with self.store.tx() as conn:
            # Checking the password took a while. If it was reset or the user was disabled since,
            # no session may start: the one who did that expects all sessions to be gone.
            row = conn.execute(
                "UPDATE users SET last_login_at = %s "
                "WHERE id = %s AND password_hash = %s AND NOT disabled RETURNING *",
                (now, row["id"], row["password_hash"]),
            ).fetchone()
            if row:
                conn.execute(
                    "INSERT INTO sessions(token_hash, user_id, created_at, last_seen) "
                    "VALUES (%s, %s, %s, %s)",
                    (_digest(token), row["id"], now, now),
                )
                self._forget_attempts(name, network)
                self._audit(name, "login", name, f"from {address}")
        if row is None:
            self._refuse(name, address)
        return Session(_build(User, row), token)

    def _refuse(self, subject: str, address: str) -> NoReturn:
        self._audit("anonymous", "login.failed", subject, f"from {address}")
        raise LoginRefused("The user name or password is not correct.")

    def _start_attempt(self, name: str, address: str, now: datetime) -> None:
        """Count the attempt as failed before the password is checked; a correct one is removed.

        Counting afterwards would let any number of parallel guesses through. The lock makes
        looking and counting one step.
        """
        with self.store.tx() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (_THROTTLE_LOCK,))
            found = conn.execute(
                "SELECT (SELECT COUNT(*) FROM login_failures WHERE username_hash = %(u)s "
                "AND at > %(since)s AND address = %(a)s) AS both_match, "
                "(SELECT COUNT(*) FROM login_failures WHERE address = %(a)s AND at > %(since)s) "
                "AS by_address, (SELECT COUNT(*) FROM login_failures WHERE username_hash = %(u)s "
                "AND at > %(since)s) AS by_user",
                {"u": _digest(name), "a": address, "since": now - THROTTLE_WINDOW},
            ).fetchone()
            row = one(found)
            if (
                row["both_match"] >= MAX_PER_USER_AND_ADDRESS
                or row["by_address"] >= MAX_PER_ADDRESS
                or row["by_user"] >= MAX_PER_USER
            ):
                minutes = int(THROTTLE_WINDOW.total_seconds() // 60)
                raise LoginRefused(
                    f"Too many failed attempts. Try again in {minutes} minutes.", throttled=True
                )
            conn.execute(
                "INSERT INTO login_failures(at, username_hash, address) VALUES (%s, %s, %s)",
                (now, _digest(name), address),
            )

    def _forget_attempts(self, name: str, address: str) -> None:
        with self.store.tx() as conn:
            conn.execute(
                "DELETE FROM login_failures WHERE username_hash = %s AND address = %s",
                (_digest(name), address),
            )

    def resolve(self, token: str, *, active: bool = True) -> Session | None:
        """The session for a cookie value, or None when it is unknown, expired or disabled.

        Pass active=False for requests that a page makes by itself: an open tab must not keep a
        session alive that nobody uses.
        """
        if not 20 <= len(token) <= 100:
            return None
        now = self.clock()
        with self.store.tx() as conn:
            row = conn.execute(
                "SELECT u.*, s.last_seen FROM sessions s JOIN users u ON u.id = s.user_id "
                "WHERE s.token_hash = %s AND NOT u.disabled AND s.last_seen > %s "
                "AND s.created_at > %s",
                (_digest(token), now - self.idle, now - self.max_age),
            ).fetchone()
            stale = row and now - row["last_seen"] > timedelta(minutes=1)  # not on every request
            if active and stale:
                conn.execute(
                    "UPDATE sessions SET last_seen = %s WHERE token_hash = %s",
                    (now, _digest(token)),
                )
        return Session(_build(User, row), token) if row else None

    def logout(self, session: Session) -> None:
        with self.store.tx() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = %s", (_digest(session.token),))
            self._audit(session.user.username, "logout", session.user.username)

    # ---- managing users ------------------------------------------------------------------
    def list_users(self) -> list[User]:
        with self.store.tx() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY username").fetchall()
        return [_build(User, r) for r in rows]

    def get_user(self, username: str) -> User | None:
        with self.store.tx() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = %s", (username,)).fetchone()
        return _build(User, row) if row else None

    def create_user(
        self, username: str, password: str, role: str, *, actor: str, must_change: bool = True
    ) -> User:
        errors: dict[str, str] = {}
        name = ""
        try:
            name = check_username(username)
        except FormError as exc:
            errors |= exc.errors
        try:
            check_password(password, name or "\0")
        except FormError as exc:
            errors |= exc.errors
        if role not in ROLES:
            errors["role"] = "choose one of: " + ", ".join(ROLES)
        if errors:
            raise FormError(errors)
        hashed = hash_password(password)  # slow, so outside the transaction
        try:
            with self.store.tx() as conn:
                row = conn.execute(
                    "INSERT INTO users(username, password_hash, role, must_change_password, "
                    "created_at) VALUES (%s, %s, %s, %s, %s) RETURNING *",
                    (name, hashed, role, must_change, self.clock()),
                ).fetchone()
                self._audit(actor, "user.create", name, f"role={role}")
        except UniqueViolation as exc:
            raise FormError({"username": "this user name is already taken"}) from exc
        return _build(User, one(row))

    def change_own_password(self, session: Session, current: str, new: str, repeat: str) -> None:
        user = session.user
        # Limited like sign-in: a stolen session must not become a way to find the password.
        origin = f"account:{user.id}"
        try:
            self._start_attempt(user.username, origin, self.clock())
        except LoginRefused as exc:
            raise FormError({"current": str(exc)}) from exc
        with self.store.tx() as conn:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE id = %s", (user.id,)
            ).fetchone()
        if row is None or not verify_password(current, row["password_hash"]):
            raise FormError({"current": "this is not your current password"})
        self._forget_attempts(user.username, origin)
        check_password(new, user.username, field="new")
        if new == current:
            raise FormError({"new": "choose a password that differs from the current one"})
        if new != repeat:
            raise FormError({"repeat": "the two passwords are not the same"})
        hashed = hash_password(new)
        with self.store.tx() as conn:
            changed = conn.execute(  # not if an administrator has reset it in the meantime
                "UPDATE users SET password_hash = %s, must_change_password = false "
                "WHERE id = %s AND password_hash = %s RETURNING id",
                (hashed, user.id, row["password_hash"]),
            ).fetchone()
            if changed is None:
                raise FormError({"current": "this is not your current password"})
            conn.execute(
                "DELETE FROM sessions WHERE user_id = %s AND token_hash <> %s",
                (user.id, _digest(session.token)),
            )
            self._audit(user.username, "user.password", user.username, "changed by the user")

    def reset_password(
        self, username: str, password: str, *, actor: str, must_change: bool = True
    ) -> None:
        check_password(password, username)
        hashed = hash_password(password)
        with self.store.tx() as conn:
            row = conn.execute(
                "UPDATE users SET password_hash = %s, must_change_password = %s "
                "WHERE username = %s RETURNING id",
                (hashed, must_change, username),
            ).fetchone()
            if row is None:
                raise KeyError(username)
            # whoever knew the old password must not stay signed in
            conn.execute("DELETE FROM sessions WHERE user_id = %s", (row["id"],))
            self._audit(actor, "user.password", username, "reset")

    def set_role(self, username: str, role: str, *, actor: str) -> None:
        if role not in ROLES:
            raise FormError({"role": "choose one of: " + ", ".join(ROLES)})
        with self.store.tx():
            self._change(username, role=role, disabled=None)
            self._audit(actor, "user.role", username, f"role={role}")

    def set_disabled(self, username: str, disabled: bool, *, actor: str) -> None:
        with self.store.tx():
            self._change(username, role=None, disabled=disabled)
            self._audit(actor, "user.disable" if disabled else "user.enable", username)

    def _change(self, username: str, *, role: str | None, disabled: bool | None) -> None:
        with self.store.tx() as conn:
            # lock all administrators first: two of them must not remove each other at once
            admins = conn.execute(
                "SELECT username FROM users WHERE role = 'admin' AND NOT disabled "
                "ORDER BY id FOR UPDATE"
            ).fetchall()
            loses_admin = disabled is True or (role is not None and role != "admin")
            if loses_admin and [a["username"] for a in admins] == [username]:
                raise FormError({"user": "the last active administrator must stay one"})
            row = conn.execute(
                "UPDATE users SET role = COALESCE(%s::text, role), "
                "disabled = COALESCE(%s::boolean, disabled) WHERE username = %s RETURNING id",
                (role, disabled, username),
            ).fetchone()
            if row is None:
                raise KeyError(username)
            conn.execute("DELETE FROM sessions WHERE user_id = %s", (row["id"],))

    def housekeeping(self) -> None:
        now = self.clock()
        with self.store.tx() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE last_seen < %s OR created_at < %s",
                (now - self.idle, now - self.max_age),
            )
            conn.execute("DELETE FROM login_failures WHERE at < %s", (now - timedelta(days=1),))
