"""Runs the real web server and a worker inside the test process (loopback only)."""

import http.client
import re
import threading
from urllib.parse import urlencode

from psycopg.conninfo import conninfo_to_dict

from security_headers_analyzer.registry.accounts import AccountService
from security_headers_analyzer.registry.processes import make_scheduler
from security_headers_analyzer.settings import Settings
from security_headers_analyzer.webapp.server import build_server

PASSWORD = "correct horse battery"


def set_database(monkeypatch, conninfo):
    """Point the SHA_DB_* environment variables at the test database."""
    values = conninfo_to_dict(conninfo)
    for variable, key in (
        ("HOST", "host"),
        ("PORT", "port"),
        ("NAME", "dbname"),
        ("USER", "user"),
        ("PASSWORD", "password"),
    ):
        if values.get(key):
            monkeypatch.setenv(f"SHA_DB_{variable}", str(values[key]))


def free_port():
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LiveServer:
    def __init__(self, store, *, scan_fn, **settings):
        self.store, self.scan_fn = store, scan_fn
        self.port = free_port()
        self.settings = Settings(
            port=self.port, public_url=f"http://127.0.0.1:{self.port}", **settings
        )
        self.cookies = {}

    def __enter__(self):
        AccountService(self.store).create_user(
            "admin", PASSWORD, "admin", actor="test", must_change=False
        )
        self.server = build_server(self.settings, self.store)
        self.scheduler = make_scheduler(self.settings, self.store, scan_fn=self.scan_fn)
        self.scheduler.poll_seconds = 0.05
        self.scheduler.start()
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.trigger.pull_trigger(self.server._map.clear)  # ends the server's loop
        self.thread.join(5)
        self.server.task_dispatcher.shutdown()
        self.server.close()
        self.scheduler.stop()

    def send(self, method, path, body=None, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            sent = {k.replace("_", "-"): v for k, v in headers.items()}
            if self.cookies:
                sent.setdefault("Cookie", "; ".join(f"{k}={v}" for k, v in self.cookies.items()))
            conn.request(method, path, body, sent)
            response = conn.getresponse()
            for cookie in response.headers.get_all("Set-Cookie") or []:
                name, _, value = cookie.split(";")[0].partition("=")
                self.cookies[name] = value
            return response, response.read()
        finally:
            conn.close()

    def sign_in(self, password=PASSWORD):
        _, page = self.send("GET", "/login")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', page)[1].decode()
        body = urlencode({"username": "admin", "password": password, "csrf_token": token})
        return self.send("POST", "/login", body, Content_Type="application/x-www-form-urlencoded")[
            0
        ]
