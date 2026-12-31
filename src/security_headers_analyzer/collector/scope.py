"""Scope file: an auditable record of who authorised which hosts, enforced on every request."""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

MAX_SCOPE_BYTES = 64 * 1024
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(rf"^(?:\*\.)?{_LABEL}(?:\.{_LABEL})+$")


class ScopeFileError(ValueError):
    """The scope file is missing, too large, unreadable or invalid."""


def normalise_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


class ScopeEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=3, max_length=253)
    owner: str = Field(min_length=3, max_length=200)
    profile: str | None = None
    note: str | None = Field(default=None, max_length=500)

    @field_validator("host")
    @classmethod
    def _valid_host(cls, value: str) -> str:
        host = normalise_host(value)
        if host.startswith("*.") and host.count(".") < 2:
            raise ValueError("wildcard needs a registrable domain, e.g. *.example.com")
        if not _HOST_RE.fullmatch(host):
            raise ValueError(
                f"{value!r} is not a valid host (use app.example.com or *.example.com; "
                "no scheme, port or path)"
            )
        return host

    @field_validator("owner")
    @classmethod
    def _owner_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("owner is required: who authorised this target?")
        return value.strip()

    def matches(self, host: str) -> bool:
        host = normalise_host(host)
        if self.host.startswith("*."):
            suffix = self.host[1:]  # ".example.com": the dot boundary prevents evilexample.com
            return host.endswith(suffix) and len(host) > len(suffix)
        return host == self.host


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    targets: list[ScopeEntry] = Field(min_length=1, max_length=200)

    def match(self, host: str) -> ScopeEntry | None:
        for entry in self.targets:
            if entry.matches(host):
                return entry
        return None

    def hosts(self) -> list[str]:
        return [e.host for e in self.targets]


def load_scope(path: Path | str) -> Scope:
    path = Path(path)
    try:
        if path.stat().st_size > MAX_SCOPE_BYTES:
            raise ScopeFileError(f"scope file is larger than {MAX_SCOPE_BYTES} bytes")
        raw = path.read_bytes().decode("utf-8")
    except OSError as exc:
        raise ScopeFileError(f"cannot read scope file {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ScopeFileError("scope file must be UTF-8 text") from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ScopeFileError(f"scope file is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ScopeFileError("scope file must be a mapping with a 'targets' list")
    try:
        scope = Scope.model_validate(data)
    except ValidationError as exc:
        details = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        raise ScopeFileError(f"invalid scope file: {details}") from exc
    for entry in scope.targets:
        if entry.profile is not None:
            from security_headers_analyzer.engine.profiles import PROFILES

            if entry.profile not in PROFILES:
                raise ScopeFileError(
                    f"scope entry {entry.host!r}: unknown profile {entry.profile!r}"
                )
    return scope
