"""Signing in, sessions, roles and user management."""

from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from security_headers_analyzer.registry import accounts as acc
from security_headers_analyzer.registry.accounts import LoginRefused, hash_password, verify_password
from security_headers_analyzer.registry.service import FormError
from security_headers_analyzer.registry.store import StoreUnavailable
from security_headers_analyzer.webapp.app import PUBLIC, Request, WebApp, _local_path

HOST = "127.0.0.1:8765"
PW = "correct horse battery"


class Browser:
    """Keeps cookies like a browser, for one visitor."""

    def __init__(self, env, *, https=False):
        self.env, self.scheme = env, "https" if https else "http"
        self.app = WebApp(env.service, env.accounts, allowed_hosts=frozenset({HOST}), https=https)
        self.jar = {}

    def send(self, method, url, form=None, *, address="192.0.2.1", **headers):
        parts = urlsplit(url)
        cookie = "; ".join(f"{k}={v}" for k, v in self.jar.items())
        response = self.app.handle(
            Request(
                method,
                parts.path,
                parse_qs(parts.query),
                {k: [v] for k, v in (form or {}).items()},
                {"host": HOST, "cookie": cookie, **headers},
                address,
            )
        )
        for line in response.cookies:
            name, _, value = line.split(";")[0].partition("=")
            self.jar[name] = value
        return response

    def login(self, name, password=PW, **kwargs):
        self.send("GET", "/login")
        token = self.jar[self.app.login_cookie]
        return self.send(
            "POST",
            "/login",
            {"username": name, "password": password, "csrf_token": token},
            **kwargs,
        )

    def token(self):
        return self.env.accounts.resolve(self.jar[self.app.cookie]).csrf_token


@pytest.fixture
def env(make_env):
    env = make_env()
    for name, role in (("vera", "viewer"), ("otto", "operator"), ("anna", "admin")):
        env.accounts.create_user(name, PW, role, actor="test", must_change=False)
    return env


# --------------------------------------------------------------------------------------- passwords
def test_password_hashes_are_salted_and_verified():
    first, second = hash_password(PW), hash_password(PW)
    assert first != second and PW not in first
    assert verify_password(PW, first) and not verify_password(PW + "x", first)
    for broken in ("", "x", "scrypt$1$2$3$a$b", "md5$1$1$1$YQ==$YQ=="):
        assert not verify_password(PW, broken)


def test_the_real_hash_is_expensive(monkeypatch):
    monkeypatch.setattr(acc, "_N", 2**15)
    stored = hash_password(PW)
    assert stored.startswith("scrypt$32768$8$1$") and verify_password(PW, stored)


@pytest.mark.parametrize("name,password,role,field", [
    ("ab", PW, "viewer", "username"), ("a b c", PW, "viewer", "username"),
    ("bob", "short", "viewer", "password"), ("bob", "a" * 20, "viewer", "password"),
    ("bob", "xx-bob-xx-bob", "viewer", "password"), ("bob", "x" * 201, "viewer", "password"),
    ("bob", PW, "root", "role"), ("vera", PW, "viewer", "username"),
])  # fmt: skip
def test_bad_new_users_are_refused(env, name, password, role, field):
    with pytest.raises(FormError) as caught:
        env.accounts.create_user(name, password, role, actor="test")
    assert set(caught.value.errors) == {field}


# ------------------------------------------------------------------------------------------ access
def _example(pattern):
    return (
        pattern.replace("(archive|restore)", "archive")
        .replace("(enable|disable|delete)", "delete")
        .replace("(role|password|disable|enable)", "disable")
        .replace("([a-z0-9._@-]{3,64})", "vera")
        .replace("([a-z]+)", "json")
    )


def test_every_page_needs_its_role(env):
    """Goes through the real route table, so a new page is covered without a new test."""
    ranks = {"vera": 0, "otto": 1, "anna": 2}
    browsers = {name: Browser(env) for name in ranks}
    for name, browser in browsers.items():
        assert browser.login(name).status == 303
    stranger, checked = Browser(env), 0
    for access, method, pattern, _ in stranger.app.routes:
        if access == PUBLIC:
            assert pattern.pattern in ("/login", "/static/([a-z.]+)")
            continue
        path = _example(pattern.pattern)
        for code, sample in (
            (r"T\d", "T0001"),
            (r"S\d", "S0001"),
            ("RPT", "RPT-20261219-093000-T0001-MAN"),
        ):
            start = path.find("(" + code)
            if start >= 0:
                depth, end = 0, start
                while True:
                    depth += {"(": 1, ")": -1}.get(path[end], 0)
                    end += 1
                    if depth == 0:
                        break
                path = path[:start] + sample + path[end:]
        assert pattern.fullmatch(path), path
        refused = stranger.send(method, path)
        assert refused.status == (303 if method == "GET" else 403), path
        for name, browser in browsers.items():
            if ranks[name] >= acc.ROLES.index(access):
                continue
            response = browser.send(method, path, {"csrf_token": browser.token()})
            assert response.status == 403 and b"does not allow" in response.body, (name, path)
            checked += 1
    assert checked >= 18


def test_pages_only_offer_what_the_role_may_do(env, target_form):
    env.service.create_target(target_form, "otto")
    viewer, admin = Browser(env), Browser(env)
    viewer.login("vera")
    admin.login("anna")
    for url, words in (
        ("/", (b"Add target", b"/users", b"/audit")),
        ("/targets", (b"Scan now",)),
        ("/targets/T0001", (b"Scan now", b"/archive", b"/edit")),
        ("/schedules", (b"New schedule",)),
    ):
        for word in words:
            assert word in admin.send("GET", url).body, (url, word)
            assert word not in viewer.send("GET", url).body, (url, word)


def test_forms_need_the_token_of_the_same_session(env, target_form):
    otto, anna = Browser(env), Browser(env)
    otto.login("otto")
    anna.login("anna")
    for token in ("", "x", anna.token()):
        assert otto.send("POST", "/targets", {**target_form, "csrf_token": token}).status == 403
    good = {**target_form, "csrf_token": otto.token()}
    assert otto.send("POST", "/targets", good, origin="https://evil.example").status == 403
    assert otto.send("POST", "/targets", good, origin=f"http://{HOST}").status == 303
    assert env.store.get_target("T0001").authorised_by == "otto"


# ------------------------------------------------------------------------------------- signing in
def test_login_returns_to_the_page_and_logout_ends_the_session(env):
    browser = Browser(env)
    asked = browser.send("GET", "/reports?q=a+b")
    assert asked.headers["Location"] == "/login?next=%2Freports%3Fq%3Da%2Bb"
    page = browser.send("GET", asked.headers["Location"])
    assert b'value="/reports?q=a+b"' in page.body
    done = browser.send(
        "POST",
        "/login",
        {
            "username": " VERA ",
            "password": PW,
            "next": "/reports?q=a+b",
            "csrf_token": browser.jar["sha-login"],
        },
    )
    assert (done.status, done.headers["Location"]) == (303, "/reports?q=a+b")
    cookie = next(c for c in done.cookies if c.startswith("sha-session="))
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Secure" not in cookie
    old = dict(browser.jar)
    assert browser.send("POST", "/logout", {"csrf_token": browser.token()}).status == 303
    browser.jar = old  # a copied cookie is worthless after signing out
    assert browser.send("GET", "/").headers["Location"] == "/login"


def test_https_uses_protected_cookies_and_hsts(env):
    browser = Browser(env, https=True)
    response = browser.login("vera", origin=f"https://{HOST}")
    assert response.status == 303 and "Strict-Transport-Security" in response.headers
    assert all(c.startswith("__Host-") and "; Secure" in c for c in response.cookies)
    assert browser.login("vera", origin=f"http://{HOST}").status == 403


@pytest.mark.parametrize("target,expected", [
    ("/reports?a=1", "/reports?a=1"), ("//evil.example", "/"), ("/\\evil.example", "/"),
    ("https://evil.example", "/"), ("", "/"), ("/a\r\nSet-Cookie: x=1", "/"), ("/a\\b", "/"),
    ("javascript:alert(1)", "/"),
])  # fmt: skip
def test_login_never_redirects_to_another_site(target, expected):
    assert _local_path(target) == expected


def test_login_form_is_protected_against_other_sites(env):
    browser = Browser(env)
    form = {"username": "vera", "password": PW}
    assert browser.send("POST", "/login", form).status == 403  # no cookie, no token
    assert browser.send("POST", "/login", {**form, "csrf_token": "x"}).status == 403


def test_failures_do_not_reveal_which_names_exist(env):
    env.accounts.set_disabled("otto", True, actor="anna")
    pages = []
    for name in ("vera", "nobody", "otto"):
        browser = Browser(env)
        response = browser.login(name, PW if name == "otto" else "wrong password")
        assert response.status == 401 and "sha-session" not in browser.jar
        pages.append(
            response.body.replace(name.encode(), b"").replace(
                browser.jar["sha-login"].encode(), b""
            )
        )
    assert len(set(pages)) == 1
    entries, _ = env.store.list_audit()
    assert "nobody" not in " ".join(e.subject for e in entries)  # may be a mistyped password


def test_repeated_failures_are_slowed_down(env):
    for _ in range(acc.MAX_PER_USER_AND_ADDRESS):
        with pytest.raises(LoginRefused) as caught:
            env.accounts.login("vera", "wrong", "192.0.2.1")
        assert not caught.value.throttled
    assert Browser(env).login("vera").status == 429  # even with the right password
    assert env.accounts.login("vera", PW, "192.0.2.2")  # the real user elsewhere is not locked out
    env.clock.advance(minutes=16)
    assert env.accounts.login("vera", PW, "192.0.2.1")


def test_one_address_cannot_try_many_names(env):
    for i in range(acc.MAX_PER_ADDRESS):
        with pytest.raises(LoginRefused):
            env.accounts.login(f"user{i}", "wrong", "192.0.2.1")
    with pytest.raises(LoginRefused) as caught:
        env.accounts.login("vera", PW, "192.0.2.1")
    assert caught.value.throttled


def test_sessions_expire(env):
    browser = Browser(env)
    browser.login("vera")
    for _ in range(4):  # used all the time: only the absolute limit counts
        env.clock.advance(minutes=50)
        assert browser.send("GET", "/").status == 200
    env.clock.advance(minutes=50)
    assert browser.send("GET", "/", **{"x-refresh": "1"}).status == 200  # a page updating itself
    env.clock.advance(minutes=20)
    assert browser.send("GET", "/").status == 303  # ... did not count as activity
    session = env.accounts.login("vera", PW, "192.0.2.1")
    for _ in range(14):
        env.clock.advance(minutes=50)
        env.accounts.resolve(session.token)
    env.clock.advance(minutes=25)
    assert env.accounts.resolve(session.token) is None  # over 12 hours
    env.accounts.housekeeping()
    with env.store.tx() as conn:
        assert conn.execute("SELECT count(*) AS n FROM sessions").fetchone()["n"] == 0


def test_the_database_holds_no_usable_session_or_password(env):
    token = env.accounts.login("vera", PW, "192.0.2.1").token
    with env.store.tx() as conn:
        dump = str(
            conn.execute("SELECT * FROM sessions").fetchall()
            + conn.execute("SELECT * FROM users").fetchall()
        )
    assert token not in dump and PW not in dump


# ------------------------------------------------------------------------------------------ users
def test_new_users_must_choose_their_own_password(env):
    anna, browser = Browser(env), Browser(env)
    anna.login("anna")
    form = {"username": "newbie", "password": "temporary words", "role": "viewer"}
    assert anna.send("POST", "/users", {**form, "csrf_token": anna.token()}).status == 303
    assert browser.login("newbie", "temporary words").status == 303
    assert browser.send("GET", "/reports").headers["Location"] == "/account"

    def change(current, new, repeat):
        return browser.send(
            "POST",
            "/account",
            {"current": current, "new": new, "repeat": repeat, "csrf_token": browser.token()},
        )

    good = "my very own secret"
    assert change("wrong", good, good).status == 422
    assert change("temporary words", good, "other").status == 422
    assert change("temporary words", "temporary words", "temporary words").status == 422
    second = env.accounts.login("newbie", "temporary words", "192.0.2.9")
    assert change("temporary words", good, good).status == 303
    assert browser.send("GET", "/reports").status == 200
    assert env.accounts.resolve(second.token) is None  # other devices are signed out


def test_changes_to_a_user_take_effect_at_once(env):
    anna, vera = Browser(env), Browser(env)
    anna.login("anna")

    def act(path, **form):
        return anna.send("POST", path, {**form, "csrf_token": anna.token()})

    for path, form in (
        ("/users/vera/role", {"role": "operator"}),
        ("/users/vera/disable", {}),
        ("/users/vera/password", {"password": "another long one"}),
    ):
        env.accounts.set_disabled("vera", False, actor="test")
        env.accounts.reset_password("vera", PW, actor="test", must_change=False)
        vera.login("vera")
        assert vera.send("GET", "/").status == 200
        assert act(path, **form).status == 303
        assert vera.send("GET", "/").status == 303
    assert env.accounts.get_user("vera").role == "operator"
    assert act("/users/nobody/disable").status == 404
    assert act("/users/vera/password", password="short").status == 422
    actions = {e.action for e in env.store.list_audit()[0]}
    assert {"user.create", "user.role", "user.disable", "user.password", "login"} <= actions


def test_the_last_administrator_cannot_be_removed(env):
    for change in (
        lambda: env.accounts.set_disabled("anna", True, actor="anna"),
        lambda: env.accounts.set_role("anna", "viewer", actor="anna"),
    ):
        with pytest.raises(FormError):
            change()
    env.accounts.set_role("otto", "admin", actor="anna")
    env.accounts.set_disabled("anna", True, actor="otto")
    assert not env.accounts.get_user("otto").disabled


# ------------------------------------------------------------------------------------- operations
def test_missing_worker_is_pointed_out(env, target_form):
    env.service.create_target(target_form, "otto")
    report = env.service.run_now("T0001", "otto").report_id
    browser = Browser(env)
    browser.login("otto")
    assert b"No scan worker is running" in browser.send("GET", "/").body
    assert b"No scan worker is running" in browser.send("GET", f"/reports/{report}").body
    env.store.heartbeat("w1", host="h", version="1", concurrency=1, now=env.clock())
    assert b"No scan worker is running" not in browser.send("GET", "/").body
    env.clock.advance(minutes=3)
    assert b"No scan worker is running" in browser.send("GET", "/").body


def test_a_database_failure_is_a_503_without_details(env, monkeypatch):
    def down(*args, **kwargs):
        raise StoreUnavailable("connection to 10.0.0.5 failed")

    browser = Browser(env)
    browser.login("vera")
    monkeypatch.setattr(env.store, "counts", down)
    response = browser.send("GET", "/")
    assert response.status == 503 and response.headers["Retry-After"]
    assert b"10.0.0.5" not in response.body


def test_idle_and_maximum_age_are_configurable(env):
    service = acc.AccountService(env.store, idle=timedelta(minutes=5), clock=env.clock)
    token = service.login("vera", PW, "192.0.2.1").token
    env.clock.advance(minutes=6)
    assert service.resolve(token) is None
