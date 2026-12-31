"""User-defined profiles from YAML. Profiles only affect analysis, never the collector."""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from security_headers_analyzer.analyzers.common import Profile
from security_headers_analyzer.engine.rules import load_rules
from security_headers_analyzer.models import Severity

MAX_PROFILE_BYTES = 64 * 1024
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$")


class ProfileFileError(ValueError):
    """The profile file is missing, too large, unreadable or invalid."""


class ProfileFileModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = Field(default="", max_length=300)
    hsts_min_max_age: int = Field(default=15_552_000, ge=0, le=63_072_000)
    not_applicable: list[str] = Field(default_factory=list, max_length=200)
    severity_overrides: dict[str, str] = Field(default_factory=dict)
    cookie_checks: bool = True


def load_profile_file(path: Path | str) -> Profile:
    path = Path(path)
    try:
        if path.stat().st_size > MAX_PROFILE_BYTES:
            raise ProfileFileError(f"profile file is larger than {MAX_PROFILE_BYTES} bytes")
        raw = path.read_bytes().decode("utf-8")
    except OSError as exc:
        raise ProfileFileError(f"cannot read profile file {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ProfileFileError("profile file must be UTF-8 text") from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ProfileFileError(f"profile file is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ProfileFileError("profile file must be a YAML mapping (see examples/)")
    try:
        model = ProfileFileModel.model_validate(data)
    except ValidationError as exc:
        details = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        raise ProfileFileError(f"invalid profile file: {details}") from exc

    if not _NAME_RE.fullmatch(model.name):
        raise ProfileFileError("name must be 1-40 characters: letters, digits, '-' and '_'")
    known = set(load_rules())
    unknown = sorted((set(model.not_applicable) | set(model.severity_overrides)) - known)
    if unknown:
        raise ProfileFileError(f"unknown rule id(s): {', '.join(unknown)}")
    overrides: dict[str, Severity] = {}
    for rule_id, sev in model.severity_overrides.items():
        try:
            overrides[rule_id] = Severity(sev.lower())
        except ValueError as exc:
            valid = ", ".join(s.value for s in Severity)
            raise ProfileFileError(
                f"severity_overrides[{rule_id}]: {sev!r} is not one of {valid}"
            ) from exc
    return Profile(
        name=model.name,
        description=model.description,
        hsts_min_max_age=model.hsts_min_max_age,
        not_applicable=frozenset(model.not_applicable),
        cookie_checks=model.cookie_checks,
        severity_overrides=overrides,
    )
