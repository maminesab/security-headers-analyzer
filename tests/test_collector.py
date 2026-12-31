import pytest

from security_headers_analyzer.analyzers.csp import analyze_nonce_reuse
from security_headers_analyzer.collector.http_client import FetchOptions, ScanError, fetch
from security_headers_analyzer.collector.raw_headers import parse_raw_headers
from security_headers_analyzer.models import Status


def test_fetch_follows_redirect_and_records_chain(local_server):
    base, _ = local_server
    snap = fetch(f"{base}/redir", FetchOptions(allow_private=True))
    assert snap.url.endswith("/final") and snap.status_code == 200
    assert len(snap.redirect_chain) == 1 and snap.redirect_chain[0].startswith("302 ")


def test_private_target_refused_by_default(local_server):
    base, _ = local_server
    with pytest.raises(ScanError, match="target refused"):
        fetch(base + "/")


def test_redirect_to_metadata_address_is_refused_even_with_allow_private(local_server):
    base, _ = local_server
    with pytest.raises(ScanError, match="redirect refused"):
        fetch(f"{base}/to-metadata", FetchOptions(allow_private=True))


def test_redirect_loop_is_bounded(local_server):
    base, _ = local_server
    with pytest.raises(ScanError, match="too many redirects"):
        fetch(f"{base}/loop", FetchOptions(allow_private=True, max_redirects=3))


def test_connection_is_pinned_to_validated_ip_and_host_header_is_preserved(local_server):
    _, port = local_server
    resolver = lambda host, p: ["127.0.0.1"]  # noqa: E731
    snap = fetch(f"http://good.test:{port}/", FetchOptions(allow_private=True, resolver=resolver))
    assert snap.get("x-seen-host") == f"good.test:{port}"


def test_identifiable_user_agent_is_sent(local_server):
    base, _ = local_server
    snap = fetch(base + "/", FetchOptions(allow_private=True))
    assert "security-headers-analyzer/" in (snap.get("x-seen-ua") or "")


def test_cookies_are_never_replayed(local_server):
    base, _ = local_server
    opts = FetchOptions(allow_private=True)
    first = fetch(base + "/cookie", opts)
    assert first.get("set-cookie")
    second = fetch(base + "/", opts)
    assert second.get("x-saw-cookie") is None


def test_nonce_reuse_is_detected_over_real_requests(local_server):
    base, _ = local_server
    opts = FetchOptions(allow_private=True)
    same = analyze_nonce_reuse(
        fetch(base + "/nonce-static", opts), fetch(base + "/nonce-static", opts)
    )
    assert same.status is Status.FAIL
    varied = analyze_nonce_reuse(
        fetch(base + "/nonce-dynamic", opts), fetch(base + "/nonce-dynamic", opts)
    )
    assert varied.status is Status.PASS


def test_raw_header_parser_handles_status_line_and_folding():
    snap = parse_raw_headers(
        "HTTP/2 404 Not Found\nA: 1\n  continued\nB: 2\n\nbody: ignored", "https://x.test/"
    )
    assert snap.status_code == 404
    assert snap.get("a") == "1 continued" and snap.get("b") == "2" and snap.get("body") is None
