import ipaddress

import pytest

from security_headers_analyzer.collector.url_validator import (
    UnsafeTargetError,
    blocked_reason,
    validate_url,
)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://localhost/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://172.16.0.1/",
        "http://100.64.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[fd00::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:10.0.0.1]/",
        "http://[64:ff9b::7f00:1]/",
        "http://224.0.0.1/",
        "http://0.0.0.0/",
        "http://2130706433/",  # decimal form of 127.0.0.1
        "http://0x7f.1/",
    ],
)
def test_non_public_targets_are_refused(url):
    with pytest.raises(UnsafeTargetError):
        validate_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/",
        "file:///etc/passwd",
        "gopher://x/",
        "javascript:alert(1)",
        "http://user:pass@example.com/",
        "http:///nohost",
        "http://example.com:99999/",
    ],
)
def test_malformed_or_dangerous_urls_are_refused(url):
    with pytest.raises(UnsafeTargetError):
        validate_url(url, resolver=lambda h, p: ["93.184.216.34"])


def test_public_ip_literal_is_accepted():
    target = validate_url("https://93.184.216.34:8443/a?b=1")
    assert target.ips == ("93.184.216.34",)
    assert target.port == 8443 and target.path == "/a?b=1"
    assert target.host_header == "93.184.216.34:8443"
    assert target.pinned_url("93.184.216.34") == "https://93.184.216.34:8443/a?b=1"


def test_every_resolved_address_must_be_public():
    """A hostname that resolves to a public AND a private address is refused."""
    mixed = lambda host, port: ["93.184.216.34", "10.0.0.1"]  # noqa: E731
    with pytest.raises(UnsafeTargetError, match="10.0.0.1"):
        validate_url("https://rebind.test/", resolver=mixed)


def test_hostname_is_pinned_to_validated_addresses():
    target = validate_url("https://example.test/x", resolver=lambda h, p: ["93.184.216.34"])
    assert target.ips == ("93.184.216.34",)
    assert target.host == "example.test"


def test_resolver_failure_is_a_clean_error():
    def boom(host, port):
        raise OSError("name not known")

    with pytest.raises(UnsafeTargetError, match="could not resolve"):
        validate_url("https://nope.test/", resolver=boom)


def test_allow_private_permits_rfc1918_and_loopback_only():
    assert validate_url("http://10.0.0.5/", allow_private=True).ips == ("10.0.0.5",)
    assert validate_url("http://127.0.0.1/", allow_private=True).ips == ("127.0.0.1",)
    assert validate_url("http://[::1]/", allow_private=True).ips == ("::1",)
    for url in ("http://169.254.169.254/", "http://224.0.0.1/", "http://0.0.0.0/"):
        with pytest.raises(UnsafeTargetError):
            validate_url(url, allow_private=True)


def test_blocked_reason_unwraps_embedded_ipv4():
    assert blocked_reason(ipaddress.ip_address("::ffff:169.254.169.254"), allow_private=True)


# --- regressions found by the property-based tests -------------------------------------
def test_6to4_tunnel_addresses_are_refused_by_default_even_with_a_public_embedded_ipv4():
    with pytest.raises(UnsafeTargetError, match="6to4"):
        validate_url("http://[2002:100::]/")  # embeds 1.0.0.0
    assert blocked_reason(ipaddress.ip_address("2002:100::"), allow_private=False)


def test_nat64_with_a_public_embedded_ipv4_is_accepted_for_ipv6_only_networks():
    # 64:ff9b::5db8:d822 carries 93.184.216.34; DNS64 returns such addresses on IPv6-only networks
    assert blocked_reason(ipaddress.ip_address("64:ff9b::5db8:d822"), allow_private=False) is None
    assert blocked_reason(ipaddress.ip_address("64:ff9b::a00:1"), allow_private=False)  # 10.0.0.1
