"""Cookie analysis from Set-Cookie headers, weighed by the likely purpose of each cookie."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from security_headers_analyzer.analyzers.common import fail, na, ok
from security_headers_analyzer.models import CheckResult, Confidence, ResponseSnapshot, Severity

SESSION_RE = re.compile(r"(sess|sid$|^sid|auth|token|jwt|login|sso|csrf|xsrf)", re.IGNORECASE)
CSRF_RE = re.compile(r"(csrf|xsrf)", re.IGNORECASE)
COOKIE_RULES = [
    "COOKIE_MISSING_SECURE", "COOKIE_MISSING_HTTPONLY", "COOKIE_SAMESITE_MISSING",
    "COOKIE_SAMESITE_NONE_INSECURE", "COOKIE_PREFIX_VIOLATION",
]  # fmt: skip


@dataclass
class Cookie:
    name: str
    value_present: bool
    secure: bool = False
    http_only: bool = False
    same_site: str | None = None
    path: str | None = None
    domain: str | None = None
    max_age: str | None = None
    expires: str | None = None

    @property
    def session_like(self) -> bool:
        return bool(SESSION_RE.search(self.name))

    @property
    def csrf_like(self) -> bool:
        return bool(CSRF_RE.search(self.name))


def parse_set_cookie(header: str) -> Cookie | None:
    parts = [p.strip() for p in header.split(";")]
    name, eq, value = parts[0].partition("=")
    name = name.strip()
    if not eq or not name:
        return None
    cookie = Cookie(name=name, value_present=bool(value.strip()))
    for attr in parts[1:]:
        key, _, val = attr.partition("=")
        key, val = key.strip().lower(), val.strip()
        if key == "secure":
            cookie.secure = True
        elif key == "httponly":
            cookie.http_only = True
        elif key == "samesite":
            cookie.same_site = val.lower() or None
        elif key == "path":
            cookie.path = val
        elif key == "domain":
            cookie.domain = val
        elif key == "max-age":
            cookie.max_age = val
        elif key == "expires":
            cookie.expires = val
    return cookie


def _weigh(cookie: Cookie) -> tuple[Severity, Confidence]:
    if cookie.session_like:
        return Severity.MEDIUM, Confidence.MEDIUM
    return Severity.LOW, Confidence.LOW


def analyze_cookies(snap: ResponseSnapshot) -> list[CheckResult]:
    cookies = [c for h in snap.get_all("set-cookie") if (c := parse_set_cookie(h))]
    if not cookies:
        return [na(r, "no Set-Cookie headers on this response") for r in COOKIE_RULES]

    failures: dict[str, list[CheckResult]] = {r: [] for r in COOKIE_RULES}
    for c in cookies:
        sev, conf = _weigh(c)
        base: dict[str, Any] = {"cookie_name": c.name, "likely_session_cookie": c.session_like}
        if snap.is_https and not c.secure:
            failures["COOKIE_MISSING_SECURE"].append(
                fail("COOKIE_MISSING_SECURE", severity=sev, confidence=conf, **base)
            )
        if not c.http_only and not c.csrf_like:  # CSRF cookies are often read by scripts on purpose
            failures["COOKIE_MISSING_HTTPONLY"].append(
                fail("COOKIE_MISSING_HTTPONLY", severity=sev, confidence=conf, **base)
            )
        if c.same_site is None:
            failures["COOKIE_SAMESITE_MISSING"].append(
                fail(
                    "COOKIE_SAMESITE_MISSING",
                    severity=Severity.LOW if c.session_like else Severity.INFO,
                    **base,
                )
            )
        if c.same_site == "none" and not c.secure:
            failures["COOKIE_SAMESITE_NONE_INSECURE"].append(
                fail("COOKIE_SAMESITE_NONE_INSECURE", **base)
            )
        lowered = c.name.lower()
        problems = []
        if lowered.startswith("__secure-") and not c.secure:
            problems.append("__Secure- requires Secure")
        if lowered.startswith("__host-"):
            if not c.secure:
                problems.append("__Host- requires Secure")
            if c.path != "/":
                problems.append("__Host- requires Path=/")
            if c.domain:
                problems.append("__Host- forbids Domain")
        if problems:
            failures["COOKIE_PREFIX_VIOLATION"].append(
                fail("COOKIE_PREFIX_VIOLATION", problems=problems, **base)
            )

    results: list[CheckResult] = []
    for rule_id in COOKIE_RULES:
        results.extend(failures[rule_id] or [ok(rule_id, cookies_checked=len(cookies))])
    return results
