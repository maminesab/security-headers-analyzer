"""Built-in policy profiles. Different applications deserve different expectations."""

from __future__ import annotations

from security_headers_analyzer.analyzers.common import Profile

_DOCUMENT_ONLY = frozenset({
    "FRAME_PROTECTION_MISSING", "XFO_INVALID", "REFERRER_POLICY_MISSING",
    "REFERRER_POLICY_INVALID", "REFERRER_POLICY_UNSAFE", "PERMISSIONS_POLICY_MISSING",
    "PERMISSIONS_POLICY_INVALID", "PERMISSIONS_POLICY_BROAD", "CSP_MISSING",
    "CSP_UNSAFE_INLINE", "CSP_UNSAFE_INLINE_STYLE", "CSP_UNSAFE_EVAL", "CSP_WILDCARD_SOURCE",
    "CSP_MISSING_OBJECT_SRC", "CSP_MISSING_BASE_URI", "CSP_INSECURE_SCHEME",
    "CSP_UNKNOWN_DIRECTIVE", "CSP_NONCE_REUSE",
})  # fmt: skip

PROFILES: dict[str, Profile] = {
    "web": Profile(
        name="web",
        description="Public HTML web application (default): all checks apply to HTML documents.",
    ),
    "api": Profile(
        name="api",
        description="JSON/API service: browser document controls (CSP, framing) do not apply.",
        not_applicable=_DOCUMENT_ONLY,
    ),
    "static": Profile(
        name="static",
        description="Static site without sessions: cookie checks are not applicable.",
        cookie_checks=False,
    ),
    "internal": Profile(
        name="internal",
        description="Internal application: shorter HSTS and no advisory-only checks.",
        hsts_min_max_age=2_592_000,
        not_applicable=frozenset(
            {"HSTS_NO_INCLUDE_SUBDOMAINS", "PERMISSIONS_POLICY_MISSING", "REFERRER_POLICY_MISSING"}
        ),  # fmt: skip
    ),
}


def get_profile(name: str) -> Profile:
    try:
        return PROFILES[name]
    except KeyError as exc:
        raise KeyError(f"unknown profile {name!r}; choose from {', '.join(PROFILES)}") from exc
