"""Configuration of the web, worker and database processes, read from environment variables.

Every value is checked at startup, so a mistake stops the process with a clear message instead of
surfacing later. Any variable can also be given as ``NAME_FILE`` with the path of a file that holds
the value, which is how Docker and Kubernetes hand over secrets.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)

from security_headers_analyzer.registry.schedule import ScheduleError, get_zone

PREFIX = "SHA_"


class SettingsError(ValueError):
    """The configuration is incomplete or invalid. The message never contains a secret."""


def is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    # database
    db_host: str = "127.0.0.1"
    db_port: int = Field(5432, ge=1, le=65535)
    db_name: str = "sha"
    db_user: str = "sha_app"
    db_password: SecretStr = SecretStr("")
    db_sslmode: str = Field(
        "prefer", pattern="^(disable|allow|prefer|require|verify-ca|verify-full)$"
    )
    db_sslrootcert: str = ""
    db_pool_size: int = Field(10, ge=2, le=100)
    db_app_role: str = ""  # only "db migrate" uses it: the role that gets data access
    # web
    public_url: str = "http://127.0.0.1:8765"
    listen_host: str = "127.0.0.1"
    port: int = Field(8765, ge=0, le=65535)
    web_threads: int = Field(8, ge=1, le=64)
    trusted_proxy: str = ""
    allow_insecure_http: bool = False
    session_idle_minutes: int = Field(60, ge=5, le=1440)
    session_max_hours: int = Field(12, ge=1, le=168)
    # scanning
    timezone: str = "UTC"
    min_interval_minutes: int = Field(15, ge=1, le=1440)
    max_targets: int = Field(500, ge=1, le=100_000)
    allow_private_targets: bool = False
    worker_concurrency: int = Field(2, ge=1, le=32)
    worker_lease_seconds: int = Field(120, ge=30, le=3600)
    worker_max_attempts: int = Field(3, ge=1, le=10)
    worker_shutdown_seconds: int = Field(45, ge=1, le=600)
    report_retention_days: int = Field(0, ge=0, le=3650)
    # logging
    log_level: str = Field("INFO", pattern="^(DEBUG|INFO|WARNING|ERROR)$")
    log_format: str = Field("text", pattern="^(text|json)$")

    @field_validator("timezone")
    @classmethod
    def _known_zone(cls, value: str) -> str:
        try:
            get_zone(value)
        except ScheduleError as exc:
            raise ValueError(str(exc)) from exc
        return value

    @field_validator("public_url")
    @classmethod
    def _plain_origin(cls, value: str) -> str:
        parts = urlsplit(value.rstrip("/"))
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
            raise ValueError("must look like https://headers.example.com")
        if parts.path or parts.query or parts.fragment:
            raise ValueError("must not contain a path")
        return f"{parts.scheme}://{parts.netloc.lower()}"

    @model_validator(mode="after")
    def _no_passwords_in_clear_text(self) -> Settings:
        host = urlsplit(self.public_url).hostname or ""
        if not self.https and not is_loopback(host) and not self.allow_insecure_http:
            raise ValueError(
                "SHA_PUBLIC_URL must use https:// unless it is a loopback address: passwords "
                "would cross the network unencrypted (SHA_ALLOW_INSECURE_HTTP=true overrides this)"
            )
        return self

    @property
    def https(self) -> bool:
        return self.public_url.startswith("https://")

    @property
    def allowed_hosts(self) -> frozenset[str]:
        """Host header values that belong to this server."""
        parts = urlsplit(self.public_url)
        host, default = parts.hostname or "", 443 if self.https else 80
        port = parts.port or default
        names = {host} if not is_loopback(host) else {host, "localhost", "127.0.0.1"}
        names = {f"[{n}]" if ":" in n else n for n in names}
        return frozenset({f"{n}:{port}" for n in names} | (names if port == default else set()))

    @property
    def session_idle(self) -> timedelta:
        return timedelta(minutes=self.session_idle_minutes)

    @property
    def session_max(self) -> timedelta:
        return timedelta(hours=self.session_max_hours)

    @property
    def conninfo(self) -> str:
        from psycopg.conninfo import make_conninfo

        values: dict[str, Any] = {
            "host": self.db_host, "port": self.db_port, "dbname": self.db_name,
            "user": self.db_user, "sslmode": self.db_sslmode,
            "application_name": "security-headers-analyzer",
        }  # fmt: skip
        if self.db_password.get_secret_value():
            values["password"] = self.db_password.get_secret_value()
        if self.db_sslrootcert:
            values["sslrootcert"] = self.db_sslrootcert
        return make_conninfo(**values)

    @classmethod
    def from_env(cls, env: Mapping[str, str], **overrides: object) -> Settings:
        """Read ``SHA_*`` variables. Empty ones count as unset, as Compose passes them that way."""
        values: dict[str, Any] = {}
        for name in cls.model_fields:
            variable = PREFIX + name.upper()
            direct, path = env.get(variable, ""), env.get(f"{variable}_FILE", "")
            if direct and path:
                raise SettingsError(f"set either {variable} or {variable}_FILE, not both")
            if path:
                try:
                    direct = Path(path).read_text("utf-8").strip()
                except (OSError, UnicodeDecodeError) as exc:
                    reason = getattr(exc, "strerror", None) or "not UTF-8 text"
                    raise SettingsError(f"cannot read {variable}_FILE: {reason}") from exc
                if not direct:
                    raise SettingsError(f"the file named by {variable}_FILE is empty")
            if direct:
                values[name] = direct
        values |= {k: v for k, v in overrides.items() if v is not None}
        try:
            return cls(**values)
        except ValidationError as exc:
            problems = [
                f"{PREFIX + str(e['loc'][0]).upper()}: {e['msg']}" if e["loc"] else e["msg"]
                for e in exc.errors(include_input=False, include_url=False)
            ]
            raise SettingsError("; ".join(problems).replace("Value error, ", "")) from exc
