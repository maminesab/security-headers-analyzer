"""Header analyzers: HSTS, nosniff, framing, referrer, permissions, isolation, legacy."""

from __future__ import annotations

import re

from security_headers_analyzer.analyzers.common import (
    Profile,
    fail,
    na,
    not_assessed,
    ok,
    split_tokens,
)
from security_headers_analyzer.analyzers.csp import csp_policies
from security_headers_analyzer.models import CheckResult, ResponseSnapshot, Severity

PRELOAD_MIN_AGE = 31_536_000
MAX_AGE_DIGITS = 12


# ----------------------------------------------------------------------------- HSTS
def parse_hsts(value: str) -> dict[str, object]:
    directives: dict[str, str | None] = {}
    errors: list[str] = []
    for raw in value.split(";"):
        part = raw.strip()
        if not part:
            continue
        name, _, val = part.partition("=")
        name = name.strip().lower()
        if name in directives:
            errors.append(f"duplicate directive {name}")
            continue
        directives[name] = val.strip().strip('"') if _ else None
    max_age: int | None = None
    if "max-age" not in directives:
        errors.append("max-age is missing")
    else:
        raw_age = directives["max-age"] or ""
        # isascii() matters: str.isdigit() is True for digits like "\u00b2" that int() rejects.
        if raw_age.isascii() and raw_age.isdigit():
            stripped = raw_age.lstrip("0") or "0"
            # Python refuses to convert thousands of digits (DoS by a hostile header), and
            # browsers clamp absurd values anyway: anything beyond 12 digits is "very large".
            max_age = int(stripped) if len(stripped) <= MAX_AGE_DIGITS else 10**MAX_AGE_DIGITS
        else:
            errors.append(f"max-age is not a number: {raw_age!r}")
    return {
        "max_age": max_age,
        "include_subdomains": "includesubdomains" in directives,
        "preload": "preload" in directives,
        "errors": errors,
    }


def analyze_hsts(snap: ResponseSnapshot, profile: Profile) -> list[CheckResult]:
    ids = ["HSTS_MISSING", "HSTS_INVALID", "HSTS_MAX_AGE_LOW", "HSTS_NO_INCLUDE_SUBDOMAINS",
           "HSTS_PRELOAD_INVALID"]  # fmt: skip
    if not snap.is_https:
        return [na(r, "HSTS is only honoured on HTTPS responses") for r in ids]
    values = snap.get_all("strict-transport-security")
    if not values:
        return [fail("HSTS_MISSING")] + [na(r, "no HSTS header") for r in ids[1:]]

    results = [ok("HSTS_MISSING")]
    parsed = parse_hsts(values[0])
    errors = list(parsed["errors"])  # type: ignore[call-overload]
    if len(values) > 1:
        errors.append("header sent more than once")
    if errors:
        results.append(fail("HSTS_INVALID", value=values[0], problems=errors))
        return results + [na(r, "HSTS header is malformed") for r in ids[2:]]
    results.append(ok("HSTS_INVALID"))

    max_age = parsed["max_age"]
    assert isinstance(max_age, int)
    if max_age == 0:
        results.append(fail("HSTS_MAX_AGE_LOW", severity=Severity.MEDIUM, max_age=0,
                            note="max-age=0 removes HSTS for returning visitors"))  # fmt: skip
    elif max_age < profile.hsts_min_max_age:
        results.append(fail("HSTS_MAX_AGE_LOW", max_age=max_age, minimum=profile.hsts_min_max_age))
    else:
        results.append(ok("HSTS_MAX_AGE_LOW", max_age=max_age))

    results.append(
        ok("HSTS_NO_INCLUDE_SUBDOMAINS")
        if parsed["include_subdomains"]
        else fail("HSTS_NO_INCLUDE_SUBDOMAINS", value=values[0])  # fmt: skip
    )
    if parsed["preload"]:
        problems = []
        if max_age < PRELOAD_MIN_AGE:
            problems.append(f"max-age {max_age} < {PRELOAD_MIN_AGE}")
        if not parsed["include_subdomains"]:
            problems.append("includeSubDomains missing")
        results.append(fail("HSTS_PRELOAD_INVALID", problems=problems) if problems
                       else ok("HSTS_PRELOAD_INVALID"))  # fmt: skip
    else:
        results.append(na("HSTS_PRELOAD_INVALID", "preload directive not used"))
    return results


# --------------------------------------------------------------------------- nosniff
def analyze_nosniff(snap: ResponseSnapshot) -> list[CheckResult]:
    values = snap.get_all("x-content-type-options")
    if not values:
        return [fail("XCTO_MISSING"), na("XCTO_INVALID", "no header")]
    first = values[0].split(",")[0].strip().lower()
    if first == "nosniff":
        return [ok("XCTO_MISSING"), ok("XCTO_INVALID")]
    return [ok("XCTO_MISSING"), fail("XCTO_INVALID", value=values[0])]


# --------------------------------------------------------------------------- framing
def analyze_framing(snap: ResponseSnapshot) -> list[CheckResult]:
    if not snap.is_document:
        reason = f"not an HTML document ({snap.content_type or 'no content-type'})"
        return [na("FRAME_PROTECTION_MISSING", reason), na("XFO_INVALID", reason)]
    policies = csp_policies(snap)
    has_frame_ancestors = bool(policies) and all("frame-ancestors" in p.directives
                                                 for p in policies)  # fmt: skip
    xfo_values = snap.get_all("x-frame-options")
    xfo_valid = bool(xfo_values) and xfo_values[0].strip().upper() in {"DENY", "SAMEORIGIN"}
    results: list[CheckResult] = []
    if has_frame_ancestors or xfo_valid:
        results.append(ok("FRAME_PROTECTION_MISSING", csp_frame_ancestors=has_frame_ancestors,
                          x_frame_options=xfo_values[0] if xfo_values else None))  # fmt: skip
    else:
        results.append(fail("FRAME_PROTECTION_MISSING"))
    if not xfo_values:
        results.append(na("XFO_INVALID", "no X-Frame-Options header"))
    elif xfo_valid:
        results.append(ok("XFO_INVALID"))
    else:
        note = "ALLOW-FROM is obsolete" if xfo_values[0].upper().startswith("ALLOW-FROM") else None
        results.append(fail("XFO_INVALID", value=xfo_values[0], note=note))
    return results


# ------------------------------------------------------------------------- referrer
REFERRER_TOKENS = {
    "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
    "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url",
}  # fmt: skip
REFERRER_UNSAFE = {"unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin"}


def analyze_referrer(snap: ResponseSnapshot) -> list[CheckResult]:
    ids = ["REFERRER_POLICY_MISSING", "REFERRER_POLICY_INVALID", "REFERRER_POLICY_UNSAFE"]
    if not snap.is_document:
        return [na(r, "not an HTML document") for r in ids]
    values = snap.get_all("referrer-policy")
    if not values:
        return [fail("REFERRER_POLICY_MISSING")] + [na(r, "no header") for r in ids[1:]]
    tokens = [t.lower() for t in split_tokens(",".join(values))]
    recognised = [t for t in tokens if t in REFERRER_TOKENS]
    results = [ok("REFERRER_POLICY_MISSING")]
    if not recognised:
        return results + [fail("REFERRER_POLICY_INVALID", value=values[0]),
                          na("REFERRER_POLICY_UNSAFE", "no recognised policy")]  # fmt: skip
    effective = recognised[-1]  # browsers use the last value they recognise
    results.append(ok("REFERRER_POLICY_INVALID"))
    results.append(fail("REFERRER_POLICY_UNSAFE", effective_policy=effective)
                   if effective in REFERRER_UNSAFE else ok("REFERRER_POLICY_UNSAFE",
                                                           effective_policy=effective))  # fmt: skip
    return results


# --------------------------------------------------------------------- permissions
SENSITIVE_FEATURES = {"camera", "microphone", "geolocation", "payment", "usb", "display-capture",
                      "clipboard-read", "clipboard-write", "bluetooth", "serial",
                      "hid"}  # fmt: skip
# Bounded quantifiers keep matching linear; unbounded ones back off quadratically on hostile input.
_PP_ITEM = re.compile(
    r"([a-z0-9\-]{1,64})\s{0,8}=\s{0,8}(\*|\([^)]{0,1024}\)|[^,\s]{1,1024})", re.IGNORECASE
)


def analyze_permissions(snap: ResponseSnapshot) -> list[CheckResult]:
    ids = ["PERMISSIONS_POLICY_MISSING", "PERMISSIONS_POLICY_INVALID", "PERMISSIONS_POLICY_BROAD"]
    if not snap.is_document:
        return [na(r, "not an HTML document") for r in ids]
    values = snap.get_all("permissions-policy")
    if not values:
        return [fail("PERMISSIONS_POLICY_MISSING")] + [na(r, "no header") for r in ids[1:]]
    results = [ok("PERMISSIONS_POLICY_MISSING")]
    items = _PP_ITEM.findall(",".join(values))
    if not items:
        return results + [fail("PERMISSIONS_POLICY_INVALID", value=values[0]),
                          na("PERMISSIONS_POLICY_BROAD", "header could not be parsed")]  # fmt: skip
    results.append(ok("PERMISSIONS_POLICY_INVALID"))
    broad = sorted({f.lower() for f, allow in items
                    if f.lower() in SENSITIVE_FEATURES and "*" in allow})  # fmt: skip
    results.append(fail("PERMISSIONS_POLICY_BROAD", features=broad) if broad
                   else ok("PERMISSIONS_POLICY_BROAD"))  # fmt: skip
    return results


# ------------------------------------------------------------- cross-origin isolation
_ISOLATION = {
    "COOP_INVALID": (
        "cross-origin-opener-policy",
        {"unsafe-none", "same-origin-allow-popups", "same-origin", "noopener-allow-popups"},
    ),  # fmt: skip
    "COEP_INVALID": (
        "cross-origin-embedder-policy",
        {"unsafe-none", "require-corp", "credentialless"},
    ),  # fmt: skip
    "CORP_INVALID": ("cross-origin-resource-policy", {"same-site", "same-origin", "cross-origin"}),
}


def analyze_isolation(snap: ResponseSnapshot) -> list[CheckResult]:
    results: list[CheckResult] = []
    for rule_id, (header, allowed) in _ISOLATION.items():
        values = snap.get_all(header)
        if not values:
            results.append(not_assessed(rule_id, f"{header} is optional and was not sent"))
            continue
        token = values[0].split(";")[0].strip().lower()
        results.append(ok(rule_id, value=values[0]) if token in allowed
                       else fail(rule_id, value=values[0]))  # fmt: skip
    return results


# ------------------------------------------------------------------ legacy/disclosure
# (?<!\d) restricts matching to the start of each digit run, which keeps it linear.
_VERSION_RE = re.compile(r"(?<!\d)\d{1,9}(?:\.\d{1,9})+|/\d")
_DISCLOSING = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")


def analyze_legacy(snap: ResponseSnapshot) -> list[CheckResult]:
    results: list[CheckResult] = []
    xss = snap.get("x-xss-protection")
    results.append(fail("LEGACY_XSS_PROTECTION", value=xss) if xss and xss.strip() != "0"
                   else ok("LEGACY_XSS_PROTECTION"))  # fmt: skip
    ect = snap.get("expect-ct")
    results.append(fail("LEGACY_EXPECT_CT", value=ect) if ect else ok("LEGACY_EXPECT_CT"))
    pins = [h for h in ("public-key-pins", "public-key-pins-report-only") if snap.get(h)]
    results.append(fail("LEGACY_PUBLIC_KEY_PINS", headers=pins) if pins
                   else ok("LEGACY_PUBLIC_KEY_PINS"))  # fmt: skip
    leaked = {h: snap.get(h) for h in _DISCLOSING
              if snap.get(h)
              and (_VERSION_RE.search(snap.get(h) or "") or h != "server")}  # fmt: skip
    results.append(fail("INFO_DISCLOSURE", headers=leaked) if leaked else ok("INFO_DISCLOSURE"))
    return results


def analyze_headers(snap: ResponseSnapshot, profile: Profile) -> list[CheckResult]:
    return [
        *analyze_hsts(snap, profile),
        *analyze_nosniff(snap),
        *analyze_framing(snap),
        *analyze_referrer(snap),
        *analyze_permissions(snap),
        *analyze_isolation(snap),
        *analyze_legacy(snap),
    ]
