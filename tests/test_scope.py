import pytest

from security_headers_analyzer.collector.scope import (
    Scope,
    ScopeEntry,
    ScopeFileError,
    load_scope,
)


def entry(host):
    return ScopeEntry(host=host, owner="sec@example.com")


@pytest.mark.parametrize("host", ["app.example.com", "APP.Example.COM", "app.example.com."])
def test_exact_matches_are_normalised(host):
    assert entry("app.example.com").matches(host)


@pytest.mark.parametrize(
    "host",
    ["a.example.com", "a.b.example.com", "A.EXAMPLE.COM", "a.example.com."],
)
def test_wildcard_matches_subdomains(host):
    assert entry("*.example.com").matches(host)


@pytest.mark.parametrize(
    "host",
    [
        "example.com",
        "evilexample.com",
        "example.com.evil.test",
        "xexample.com",
        "example.org",
        "a.example.com.evil.test",
        "",
        ".example.com",
    ],
)
def test_wildcard_does_not_match_lookalikes(host):
    assert not entry("*.example.com").matches(host)


def test_exact_entry_does_not_match_subdomains():
    assert not entry("app.example.com").matches("x.app.example.com")


@pytest.mark.parametrize(
    "host",
    [
        "*",
        "*.com",
        "http://app.example.com",
        "app.example.com:8443",
        "app.example.com/path",
        "app example.com",
        "-bad.example.com",
        "a",
        "*.*.example.com",
        "user@app.example.com",
    ],
)
def test_invalid_hosts_are_rejected(host):
    with pytest.raises(ValueError):
        entry(host)


def test_owner_is_required():
    with pytest.raises(ValueError):
        ScopeEntry(host="app.example.com", owner="   ")
    with pytest.raises(ValueError):
        ScopeEntry(host="app.example.com")  # type: ignore[call-arg]


def test_extra_keys_are_rejected_so_scope_cannot_enable_dangerous_options():
    with pytest.raises(ValueError):
        ScopeEntry(host="app.example.com", owner="a@b.co", allow_private=True)  # type: ignore[call-arg]


def test_scope_match_returns_entry_and_lists_hosts():
    scope = Scope(targets=[entry("a.example.com"), entry("*.example.org")])
    assert scope.match("x.example.org").host == "*.example.org"
    assert scope.match("nope.test") is None
    assert scope.hosts() == ["a.example.com", "*.example.org"]


def write(tmp_path, text):
    p = tmp_path / "scope.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_load_valid_scope(tmp_path):
    p = write(
        tmp_path,
        "targets:\n  - host: app.example.com\n    owner: sec@example.com\n"
        "    profile: api\n    note: staging\n",
    )
    scope = load_scope(p)
    assert scope.targets[0].profile == "api"


@pytest.mark.parametrize(
    "text",
    [
        "",  # empty
        "- just\n- a list\n",
        "targets: []\n",
        "targets:\n  - host: app.example.com\n",  # no owner
        "targets:\n  - host: app.example.com\n    owner: a@b.co\n    profile: nope\n",
        "targets:\n  - host: app.example.com\n    owner: a@b.co\nextra: 1\n",
        "targets: [unclosed\n",
        "targets:\n  - host: !!python/object/apply:os.system ['echo hi']\n    owner: a@b.co\n",
    ],
)
def test_invalid_scope_files_are_rejected_cleanly(tmp_path, text):
    with pytest.raises(ScopeFileError):
        load_scope(write(tmp_path, text))


def test_oversized_and_binary_and_missing_files(tmp_path):
    with pytest.raises(ScopeFileError, match="larger"):
        load_scope(write(tmp_path, "targets: []\n" + "#" * 70_000))
    bad = tmp_path / "b.yaml"
    bad.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(ScopeFileError, match="UTF-8"):
        load_scope(bad)
    with pytest.raises(ScopeFileError, match="cannot read"):
        load_scope(tmp_path / "missing.yaml")


def test_surrounding_whitespace_is_stripped_but_embedded_control_characters_are_rejected():
    assert entry("app.example.com\n").host == "app.example.com"
    assert entry("  *.example.com\r\n").host == "*.example.com"
    for host in ("app.example.com\x00", "app\n.example.com", "app.exa\tmple.com"):
        with pytest.raises(ValueError):
            entry(host)
