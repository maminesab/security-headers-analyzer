"""Content-Security-Policy parsing and analysis.

Browsers enforce *every* policy they receive (multiple headers, or comma-separated policies in
one header), so a weakness only exists when **all** enforced policies allow it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from security_headers_analyzer.analyzers.common import fail, na, not_assessed, ok
from security_headers_analyzer.models import CheckResult, ResponseSnapshot, Severity

KNOWN_DIRECTIVES = {
    "default-src", "script-src", "script-src-elem", "script-src-attr", "style-src",
    "style-src-elem", "style-src-attr", "img-src", "font-src", "connect-src", "media-src",
    "object-src", "child-src", "frame-src", "worker-src", "manifest-src", "prefetch-src",
    "base-uri", "form-action", "frame-ancestors", "sandbox", "report-uri", "report-to",
    "upgrade-insecure-requests", "block-all-mixed-content", "require-trusted-types-for",
    "trusted-types", "plugin-types", "navigate-to", "webrtc", "fenced-frame-src",
}  # fmt: skip
BROAD_SCRIPT_SOURCES = {"*", "https:", "http:", "data:"}
NONCE_RE = re.compile(r"^'nonce-([A-Za-z0-9+/_\-=]+)'$")


@dataclass
class Policy:
    directives: dict[str, list[str]]
    unknown: list[str]

    def effective(self, name: str, *fallbacks: str) -> list[str] | None:
        for key in (name, *fallbacks):
            if key in self.directives:
                return self.directives[key]
        return None

    @property
    def script_sources(self) -> list[str] | None:
        return self.effective("script-src", "default-src")

    @property
    def style_sources(self) -> list[str] | None:
        return self.effective("style-src", "default-src")

    def nonces(self) -> list[str]:
        out: list[str] = []
        for tokens in self.directives.values():
            for tok in tokens:
                match = NONCE_RE.fullmatch(tok)
                if match:
                    out.append(match.group(1))
        return out


def parse_policy(text: str) -> Policy:
    directives: dict[str, list[str]] = {}
    unknown: list[str] = []
    for chunk in text.split(";"):
        parts = chunk.strip().split()
        if not parts:
            continue
        name, values = parts[0].lower(), parts[1:]
        if name in directives:  # per spec, the first occurrence wins
            continue
        directives[name] = values
        if name not in KNOWN_DIRECTIVES:
            unknown.append(name)
    return Policy(directives=directives, unknown=unknown)


def parse_header(values: list[str]) -> list[Policy]:
    policies: list[Policy] = []
    for value in values:
        for piece in value.split(","):
            if piece.strip():
                policies.append(parse_policy(piece))
    return policies


def _lower(tokens: list[str]) -> list[str]:
    return [t.lower() for t in tokens]


def _neutralises_unsafe_inline(tokens: list[str]) -> bool:
    low = _lower(tokens)
    return (
        "'strict-dynamic'" in low
        or any(NONCE_RE.fullmatch(t) for t in tokens)
        or any(t.lower().startswith(("'sha256-", "'sha384-", "'sha512-")) for t in tokens)
    )


def _allows_inline_script(p: Policy) -> bool:
    tokens = p.script_sources
    return (
        tokens is not None
        and "'unsafe-inline'" in _lower(tokens)
        and not _neutralises_unsafe_inline(tokens)
    )


def _allows_inline_style(p: Policy) -> bool:
    tokens = p.style_sources
    return (
        tokens is not None
        and "'unsafe-inline'" in _lower(tokens)
        and not _neutralises_unsafe_inline(tokens)
    )


def _allows_eval(p: Policy) -> bool:
    tokens = p.script_sources
    return tokens is not None and "'unsafe-eval'" in _lower(tokens)


def _broad_script_sources(p: Policy) -> list[str]:
    tokens = p.script_sources
    if tokens is None:
        return []
    low = _lower(tokens)
    if "'strict-dynamic'" in low and _neutralises_unsafe_inline(tokens):
        return []  # host/scheme sources are ignored when strict-dynamic is combined with a nonce
    return [t for t in tokens if t.lower() in BROAD_SCRIPT_SOURCES]


def _weak_object_src(p: Policy) -> bool:
    tokens = p.effective("object-src", "default-src")
    if tokens is None:
        return True
    return bool({t.lower() for t in tokens} & BROAD_SCRIPT_SOURCES)


def _insecure_sources(p: Policy) -> list[str]:
    bad: list[str] = []
    for name, tokens in p.directives.items():
        if name in {"report-uri", "report-to", "sandbox", "plugin-types", "trusted-types"}:
            continue
        bad.extend(t for t in tokens if t.lower().startswith("http://"))
    return bad


def csp_policies(snap: ResponseSnapshot) -> list[Policy]:
    return parse_header(snap.get_all("content-security-policy"))


def analyze_csp(snap: ResponseSnapshot) -> list[CheckResult]:
    rule_ids = [
        "CSP_MISSING", "CSP_UNSAFE_INLINE", "CSP_UNSAFE_INLINE_STYLE", "CSP_UNSAFE_EVAL",
        "CSP_WILDCARD_SOURCE", "CSP_MISSING_OBJECT_SRC", "CSP_MISSING_BASE_URI",
        "CSP_INSECURE_SCHEME", "CSP_UNKNOWN_DIRECTIVE",
    ]  # fmt: skip
    if not snap.is_document:
        return [na(r, f"not an HTML document ({snap.content_type or 'no content-type'})")
                for r in rule_ids]  # fmt: skip

    policies = csp_policies(snap)
    if not policies:
        report_only = bool(snap.get_all("content-security-policy-report-only"))
        results = [fail("CSP_MISSING", report_only_present=report_only)]
        results += [na(r, "no enforced CSP to analyse") for r in rule_ids[1:]]
        return results

    results = [ok("CSP_MISSING", policies=len(policies))]

    def all_policies(predicate) -> bool:  # noqa: ANN001
        return all(predicate(p) for p in policies)

    if all_policies(_allows_inline_script):
        results.append(fail("CSP_UNSAFE_INLINE", script_src=policies[0].script_sources))
    else:
        results.append(ok("CSP_UNSAFE_INLINE"))

    if all_policies(_allows_inline_style):
        results.append(fail("CSP_UNSAFE_INLINE_STYLE", style_src=policies[0].style_sources))
    else:
        results.append(ok("CSP_UNSAFE_INLINE_STYLE"))

    if all_policies(_allows_eval):
        results.append(fail("CSP_UNSAFE_EVAL", script_src=policies[0].script_sources))
    else:
        results.append(ok("CSP_UNSAFE_EVAL"))

    broad = [_broad_script_sources(p) for p in policies]
    if all(broad):
        results.append(fail("CSP_WILDCARD_SOURCE", broad_sources=sorted(set(broad[0]))))
    else:
        results.append(ok("CSP_WILDCARD_SOURCE"))

    if all_policies(_weak_object_src):
        results.append(fail("CSP_MISSING_OBJECT_SRC"))
    else:
        results.append(ok("CSP_MISSING_OBJECT_SRC"))

    if all("base-uri" not in p.directives for p in policies):
        strict = any(p.nonces() or _neutralises_unsafe_inline(p.script_sources or [])
                     for p in policies)  # fmt: skip
        results.append(
            fail(
                "CSP_MISSING_BASE_URI",
                severity=Severity.MEDIUM if strict else None,
                nonce_based_policy=strict,
            )  # fmt: skip
        )
    else:
        results.append(ok("CSP_MISSING_BASE_URI"))

    insecure = sorted({s for p in policies for s in _insecure_sources(p)})
    results.append(fail("CSP_INSECURE_SCHEME", sources=insecure) if insecure
                   else ok("CSP_INSECURE_SCHEME"))  # fmt: skip

    unknown = sorted({u for p in policies for u in p.unknown})
    results.append(fail("CSP_UNKNOWN_DIRECTIVE", directives=unknown) if unknown
                   else ok("CSP_UNKNOWN_DIRECTIVE"))  # fmt: skip
    return results


def analyze_nonce_reuse(first: ResponseSnapshot, second: ResponseSnapshot | None) -> CheckResult:
    """Compare nonces across two independent fetches of the same URL."""
    nonces_a = {n for p in csp_policies(first) for n in p.nonces()}
    if not nonces_a:
        return na("CSP_NONCE_REUSE", "policy does not use nonces")
    if second is None:
        return not_assessed("CSP_NONCE_REUSE", "second response not collected")
    nonces_b = {n for p in csp_policies(second) for n in p.nonces()}
    repeated = nonces_a & nonces_b
    if repeated:
        return fail("CSP_NONCE_REUSE", repeated_nonce_count=len(repeated),
                    example=sorted(repeated)[0][:6] + "...")  # fmt: skip
    return ok("CSP_NONCE_REUSE", nonces_compared=len(nonces_a | nonces_b))
