"""Property-based tests: the parsers and the safety layer must hold for ARBITRARY input."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from security_headers_analyzer.analyzers.cookies import parse_set_cookie
from security_headers_analyzer.analyzers.csp import parse_header, parse_policy
from security_headers_analyzer.analyzers.headers import parse_hsts
from security_headers_analyzer.collector.raw_headers import parse_raw_headers
from security_headers_analyzer.collector.scope import ScopeEntry
from security_headers_analyzer.collector.url_validator import (
    UnsafeTargetError,
    blocked_reason,
    effective_address,
    validate_url,
)
from security_headers_analyzer.engine.analysis import run_analysis
from security_headers_analyzer.engine.profiles import PROFILES
from security_headers_analyzer.engine.rules import load_rules
from security_headers_analyzer.models import ResponseSnapshot, Status
from security_headers_analyzer.reporters import RENDERERS

SIXTOFOUR = ipaddress.ip_network("2002::/16")
SET = settings(max_examples=200, deadline=None)
TEXT = st.text(max_size=300)
KNOWN_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "Content-Security-Policy-Report-Only",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Resource-Policy",
    "Set-Cookie",
    "Server",
    "X-Powered-By",
    "X-XSS-Protection",
    "Expect-CT",
    "Content-Type",
    "Public-Key-Pins",
    "X-AspNet-Version",
]
header_name = st.one_of(st.sampled_from(KNOWN_HEADERS), st.text(min_size=1, max_size=40))
header_value = st.one_of(
    st.text(max_size=400),
    st.sampled_from(
        [
            "max-age=31536000; includeSubDomains; preload",
            "default-src 'self'",
            "nosniff",
            "DENY",
            "strict-origin-when-cross-origin",
            "camera=*, microphone=()",
            "text/html",
            "sid=1; Secure; HttpOnly; SameSite=None",
            "max-age=" + "9" * 5000,
            "max-age=\u00b2\u00b3",
            "script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'",
            ";;;;",
            ",,,,",
            "(((((",
        ]
    ),
)
headers_strategy = st.lists(st.tuples(header_name, header_value), max_size=25)
urls = st.sampled_from(["https://example.test/", "http://example.test/", "https://a.test/x?y=1"])


def snapshot(headers, url="https://example.test/", status=200) -> ResponseSnapshot:
    return ResponseSnapshot(url=url, status_code=status, headers=headers)


# 1. parsers never raise on arbitrary text --------------------------------------------------
@SET
@given(TEXT)
def test_parsers_never_raise(text):
    parse_policy(text)
    parse_header([text, text])
    parse_hsts(text)
    parse_set_cookie(text)
    parse_raw_headers(text, "https://example.test/")


@SET
@given(st.text(min_size=0, max_size=20_000))
def test_parsers_handle_large_inputs(text):
    parse_policy(text)
    parse_hsts(text)
    parse_raw_headers(text, "https://example.test/")


# 2. the whole analysis never raises and only emits known rules ------------------------------
@SET
@given(headers_strategy, urls, st.sampled_from(sorted(PROFILES)), st.integers(100, 599))
def test_run_analysis_never_raises_and_emits_only_known_rules(headers, url, profile, status):
    result = run_analysis(snapshot(headers, url, status), profile=profile)
    known = set(load_rules())
    for finding in result.findings:
        assert finding.rule_id in known
        assert finding.status in set(Status)
        if finding.status is Status.FAIL:
            assert finding.recommendation and finding.priority.startswith("P")
    assert sum(result.summary[s.value] for s in Status) == len(result.findings)


# 3. SSRF layer: never returns a forbidden address ------------------------------------------
ips = st.one_of(st.ip_addresses(v=4), st.ip_addresses(v=6)).map(str)
resolver_output = st.lists(ips, min_size=1, max_size=5)


@SET
@given(resolver_output)
def test_validate_url_never_accepts_non_global_addresses_by_default(addresses):
    try:
        target = validate_url("https://rebind.test/", resolver=lambda h, p: addresses)
    except UnsafeTargetError:
        return
    for ip in target.ips:
        addr = ipaddress.ip_address(ip)
        assert blocked_reason(addr, allow_private=False) is None
        inner = effective_address(addr)  # IPv4-mapped and NAT64 are judged by their IPv4
        assert inner.is_global and not inner.is_multicast and not inner.is_link_local
        assert not (addr.version == 6 and addr in SIXTOFOUR)


@SET
@given(resolver_output)
def test_allow_private_never_unblocks_dangerous_ranges(addresses):
    try:
        target = validate_url(
            "http://lab.test/", allow_private=True, resolver=lambda h, p: addresses
        )
    except UnsafeTargetError:
        return
    for ip in target.ips:
        inner = effective_address(ipaddress.ip_address(ip))
        assert not (inner.is_link_local or inner.is_multicast or inner.is_unspecified)


@SET
@given(st.text(max_size=200))
def test_validate_url_only_raises_unsafe_target_error(url):
    try:
        validate_url(url, resolver=lambda h, p: ["93.184.216.34"])
    except UnsafeTargetError:
        pass  # any other exception type would fail the test


# 4. reporters: robust on arbitrary values, output stays well-formed and escaped -------------
@SET
@given(headers_strategy)
def test_reporters_handle_arbitrary_header_values(headers):
    result = run_analysis(snapshot(headers))
    for name, render in RENDERERS.items():
        assert isinstance(render(result), str), name
    json.loads(RENDERERS["json"](result))
    json.loads(RENDERERS["sarif"](result))
    rows = list(csv.reader(io.StringIO(RENDERERS["csv"](result))))
    assert rows and all(len(r) == len(rows[0]) for r in rows)
    assert "<script" not in RENDERERS["html"](result).lower()


@SET
@given(st.text(max_size=200))
def test_html_never_contains_raw_markup_from_headers(value):
    payload = f"<script>alert(1)</script><img src=x onerror=alert(1)>{value}"
    result = run_analysis(
        snapshot([("Server", "nginx/1.2.3 " + payload), ("Content-Type", "text/html")])
    )
    html = RENDERERS["html"](result)
    assert "<script" not in html.lower() and "<img" not in html.lower()


# 5. scope matcher: dot boundary ------------------------------------------------------------
label = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=1, max_size=20).filter(
    lambda s: not s.startswith("-") and not s.endswith("-")
)


@SET
@given(label)
def test_wildcard_never_matches_lookalike_domains(prefix):
    entry = ScopeEntry(host="*.example.com", owner="sec@example.com")
    assert not entry.matches(prefix + "example.com")  # no dot boundary
    assert not entry.matches("example.com")
    assert not entry.matches("example.com." + prefix + ".test")
    assert entry.matches(prefix + ".example.com")


@SET
@given(st.text(max_size=60))
def test_wildcard_match_implies_dot_boundary(host):
    entry = ScopeEntry(host="*.example.com", owner="sec@example.com")
    if entry.matches(host):
        assert host.lower().rstrip(".").endswith(".example.com")


# 6. adversarial inputs must not cause catastrophic slowdowns -------------------------------
ADVERSARIAL = [
    "a" * 65_536,
    "a=" * 30_000,
    "(" * 65_536,
    "'" * 65_536,
    ";" * 65_536,
    "," * 65_536,
    "script-src " + "'self' " * 9_000,
    "default-src " + "https://a.test " * 4_000,
    "max-age=" + "9" * 65_000,
    "camera=(" * 8_000,
    "a=" + "(" * 30_000,
    " " * 65_536,
]


@pytest.mark.parametrize("value", ADVERSARIAL, ids=lambda v: f"{v[:12]!r}x{len(v)}")
def test_adversarial_header_values_are_fast(value):
    start = time.perf_counter()
    for header in (
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "Permissions-Policy",
        "Set-Cookie",
        "Referrer-Policy",
        "Server",
    ):
        run_analysis(snapshot([(header, value), ("Content-Type", "text/html")]))
    assert time.perf_counter() - start < 3.0
