"""The real container stack: compose.yaml with PostgreSQL, web, workers, backup and Caddy.

Needs Docker and several minutes, so it only runs with SHA_DOCKER_TESTS=1. It uses its own
project name, passwords, ports and volumes, and removes exactly those at the end.
"""

import http.client
import json
import os
import re
import secrets
import ssl
import subprocess
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(os.environ.get("SHA_DOCKER_TESTS") != "1", reason="set SHA_DOCKER_TESTS=1"),
]
ROOT = Path(__file__).resolve().parents[1]
PASSWORD = secrets.token_urlsafe(16)
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
SITE = "site.sha-test.internal"
# A website to scan, so that the test needs no internet: same image, other command.
OVERRIDE = f"""
services:
  site:
    image: security-headers-analyzer:it
    entrypoint: [/opt/app/bin/python, -m, http.server, "8000", -d, /opt/app/bin]
    init: true
    stop_grace_period: 1s
    networks: {{outside: {{aliases: [{SITE}]}}}}
"""


def free_port():
    from live import free_port

    return free_port()


class Stack:
    def __init__(self, tmp):
        self.name = f"sha-it-{secrets.token_hex(4)}"
        self.tmp, self.port, self.https = tmp, free_port(), free_port()
        self.cookies, self.tls = {}, False
        (tmp / "secrets").mkdir()
        for role in ("owner", "app"):
            file = tmp / "secrets" / f"{role}_db_password"
            file.write_text(f"it's-{role}-" + secrets.token_hex(8))  # a quote must not break it
            file.chmod(0o644)
        (tmp / "override.yaml").write_text(OVERRIDE)
        (tmp / "empty.env").write_text("")
        self.env = {
            **{k: v for k, v in os.environ.items() if not k.startswith("SHA_")},
            "SHA_IMAGE": "security-headers-analyzer:it", "SHA_WEB_PORT": str(self.port),
            "SHA_PUBLIC_URL": f"http://127.0.0.1:{self.port}", "SHA_WORKER_REPLICAS": "2",
            "SHA_WORKER_LEASE_SECONDS": "30", "SHA_ALLOW_PRIVATE_TARGETS": "true",
            "SHA_SECRETS_DIR": (tmp / "secrets").as_posix(), "SHA_DOMAIN": "headers.localhost",
            "SHA_TLS": "tls internal", "SHA_HTTP_PORT": str(free_port()),
            "SHA_HTTPS_PORT": str(self.https),
        }  # fmt: skip

    def run(self, *args, check=True, stdin=None, timeout=240):
        done = subprocess.run(
            args,
            cwd=ROOT,
            env=self.env,
            input=stdin,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
            check=False,
        )
        assert not check or done.returncode == 0, f"{args}\n{done.stdout}\n{done.stderr}"
        return done

    def compose(self, *args, **kwargs):
        files = [
            "compose.yaml",
            *(["compose.tls.yaml"] if self.tls else []),
            str(self.tmp / "override.yaml"),
        ]
        return self.run(
            "docker",
            "compose",
            "-p",
            self.name,
            "--env-file",
            str(self.tmp / "empty.env"),
            *(p for f in files for p in ("-f", f)),
            *args,
            **kwargs,
        )

    def up(self):
        self.compose("up", "-d", "--no-build", "--wait", "--wait-timeout", "180")

    def containers(self, service):
        return self.compose("ps", "-aq", service).stdout.split()

    def inspect(self, container):
        return json.loads(self.run("docker", "inspect", container).stdout)[0]

    def sql(self, query, user="sha_owner"):
        return self.compose(
            "exec", "-T", "db", "psql", "-XAtU", user, "-d", "sha", "-c", query, check=False
        )

    def send(self, method, path, form=None, *, conn=None, host=None):
        conn = conn or http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        headers = {"Cookie": "; ".join(f"{k}={v}" for k, v in self.cookies.items())}
        if host:
            headers["Host"] = host
        if form is not None:
            headers |= FORM
        try:
            conn.request(method, path, urlencode(form) if form is not None else None, headers)
            response = conn.getresponse()
            for line in response.headers.get_all("Set-Cookie") or []:
                name, _, value = line.split(";")[0].partition("=")
                self.cookies[name] = value
            return response, response.read().decode()
        finally:
            conn.close()

    def token(self, path):
        _, page = self.send("GET", path)
        return re.search(r'name="csrf_token" value="([^"]+)"', page)[1]

    def post(self, path, page, **form):
        return self.send("POST", path, {**form, "csrf_token": self.token(page)})

    def sign_in(self):
        self.cookies = {}
        response, _ = self.post("/login", "/login", username="admin", password=PASSWORD)
        assert response.status == 303

    def scan(self, target):
        response, _ = self.post(f"/targets/{target}/run", f"/targets/{target}")
        return response.getheader("Location")

    def wait_for_page(self, path, text, seconds=60):
        wait(lambda: text in self.send("GET", path)[1], seconds, f"{text!r} on {path}")


def wait(condition, seconds, what):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, f"timed out: {what}"
        time.sleep(0.5)


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    stack = Stack(tmp_path_factory.mktemp("stack"))
    stack.run("docker", "build", "-q", "-t", "security-headers-analyzer:it", ".", timeout=600)
    try:
        stack.up()
        stack.compose(
            "exec",
            "-T",
            "web",
            "security-headers-analyzer",
            "users",
            "add",
            "admin",
            "--role",
            "admin",
            "--password-stdin",
            stdin=PASSWORD + "\n",
        )
        stack.sign_in()
        target = {
            "name": "Test site",
            "url": f"http://{SITE}:8000/",
            "owner": "qa@example.com",
            "environment": "internal",
            "profile": "web",
            "fail_on": "high",
            "authorised": "on",
            "allow_private": "on",
            "max_requests": "20",
            "delay": "0",
        }
        for extra in ({}, {"name": "Slow", "delay": "10", "probe_404": "on", "routes": "/a\n/b"}):
            response, page = stack.post("/targets", "/targets/new", **{**target, **extra})
            assert response.status == 303, page
        yield stack
    finally:
        logs = stack.compose("logs", "--no-color", "--tail", "150", check=False)
        (stack.tmp / "stack.log").write_text(logs.stdout + logs.stderr, "utf-8")
        stack.compose("down", "--volumes", "--timeout", "5", check=False)


def test_scan_from_the_browser_to_the_report(stack):
    report = stack.scan("T0001")
    stack.wait_for_page(report, "CSP_MISSING")
    response, body = stack.send("GET", f"{report}/export/json")
    assert response.status == 200 and json.loads(body)["registry"]["target_code"] == "T0001"


def test_containers_are_locked_down(stack):
    for service in ("web", "worker", "migrate", "backup", "db"):
        for container in stack.containers(service):
            info = stack.inspect(container)
            host = info["HostConfig"]
            assert host["ReadonlyRootfs"] and host["CapDrop"] == ["ALL"], service
            assert "no-new-privileges:true" in host["SecurityOpt"], service
            assert host["Memory"] and host["PidsLimit"] and not host["Privileged"], service
            for role in ("owner", "app"):  # passwords must not show up in the configuration
                secret = (stack.tmp / "secrets" / f"{role}_db_password").read_text()
                assert secret not in json.dumps(info), service
            published = {k: v for k, v in (info["NetworkSettings"]["Ports"] or {}).items() if v}
            if service == "web":
                assert [p["HostIp"] for v in published.values() for p in v] == ["127.0.0.1"]
            else:
                assert not published, service
    for service in ("web", "worker"):
        assert stack.compose("exec", "-T", service, "id", "-u").stdout.strip() == "10001"
        written = stack.compose("exec", "-T", service, "touch", "/opt/app/x", check=False)
        assert written.returncode != 0
    mounted = stack.compose("exec", "-T", "web", "ls", "/run/secrets").stdout.split()
    assert mounted == ["app_db_password"]  # the owner's password never reaches the web process


def test_the_application_role_is_restricted(stack):
    for statement in ("DELETE FROM audit", "UPDATE audit SET actor = 'x'", "DROP TABLE users"):
        done = stack.sql(f"SET ROLE sha_app; {statement}")
        assert done.returncode != 0 and "ERROR" in done.stderr, statement


def test_the_guides_import_command_works(stack, old_registry):
    """Needs the owner role, which only the migrate service has; tried on an empty database."""
    stack.sql("CREATE DATABASE imported")
    run = ("run", "--rm", "--no-deps", "-T", "-e", "SHA_DB_NAME=imported")
    stack.compose(*run, "migrate", "db", "migrate")
    done = stack.compose(
        *run, "-v", f"{old_registry.as_posix()}:/old:ro", "migrate", "db", "import-sqlite", "/old"
    )
    assert "imported 1 targets" in done.stdout


def test_time_zones_are_available_in_the_image(stack):
    code = "from zoneinfo import ZoneInfo; print(ZoneInfo('Africa/Casablanca'))"
    assert "Casablanca" in stack.compose("exec", "-T", "worker", "python", "-c", code).stdout


def test_another_worker_takes_over_after_a_crash(stack):
    report = stack.scan("T0002").removeprefix("/reports/")
    query = f"SELECT worker_id FROM reports WHERE report_id = '{report}' AND status = 'running'"
    wait(lambda: stack.sql(query).stdout.strip(), 30, "scan started")
    owner = stack.sql(query).stdout.strip().split(":")[0]
    stack.run("docker", "kill", owner)  # the container's host name is its ID
    wait(
        lambda: (
            stack.sql(f"SELECT status FROM reports WHERE report_id = '{report}'").stdout.strip()
            == "completed"
        ),
        120,
        "scan finished by the other worker",
    )
    attempts = stack.sql(f"SELECT attempts FROM reports WHERE report_id = '{report}'").stdout
    assert int(attempts) == 2
    stack.up()  # Docker does not restart a container that was killed by hand


def test_the_stack_recovers_from_a_database_outage(stack):
    stack.compose("stop", "db")
    assert stack.send("GET", "/healthz")[0].status == 200
    assert stack.send("GET", "/readyz")[0].status == 503
    assert stack.send("GET", "/")[0].status == 503
    stack.compose("start", "db")
    wait(lambda: stack.send("GET", "/readyz")[0].status == 200, 60, "web is ready again")
    stack.wait_for_page(stack.scan("T0001"), "CSP_MISSING", 90)


def test_backup_and_restore(stack):
    stack.compose(
        "exec", "-T", "backup", "/deploy/backup.sh", "check"
    )  # the first one was automatic
    before = stack.sql("SELECT count(*) FROM reports").stdout
    done = stack.compose("exec", "-T", "backup", "/bin/sh", "/deploy/backup.sh", "once").stdout
    name = re.search(r"sha-\S+\.dump", done)[0]
    stack.sql("DELETE FROM report_results; DELETE FROM reports; CREATE TABLE newer (id int)")
    restore = (
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "--entrypoint",
        "/bin/sh",
        "backup",
        "/deploy/restore.sh",
        name,
    )
    refused = stack.compose(*restore, "--yes", check=False)
    assert refused.returncode != 0 and "still connected" in refused.stderr
    stack.compose("stop", "web", "worker")
    assert "--yes" in stack.compose(*restore, check=False).stderr

    # a damaged file is refused and changes nothing
    damage = f"cd /backups && head -c 20000 {name} >sha-bad.dump"
    stack.compose("exec", "-T", "backup", "/bin/sh", "-c", damage)
    assert stack.compose(*restore[:-1], "sha-bad.dump", "--yes", check=False).returncode != 0
    assert stack.sql("SELECT count(*) FROM newer").stdout.strip() == "0"

    stack.compose(*restore, "--yes")
    stack.up()
    assert stack.sql("SELECT count(*) FROM reports").stdout == before
    assert stack.sql("SELECT to_regclass('newer') IS NULL").stdout.strip() == "t"
    stack.sign_in()
    stack.wait_for_page(stack.scan("T0001"), "CSP_MISSING")


def test_a_damaged_dump_does_not_count_as_a_backup(stack):
    """The table of contents stays intact here, so only reading all the data can notice it."""
    script = """
    pg_dump() {
      command pg_dump "$@" || return 1
      for f in /backups/sha-*.partial; do
        size=$(wc -c <"$f")
        dd if=/dev/urandom of="$f" bs=1 seek=$((size * 3 / 4)) count=1500 conv=notrunc 2>/dev/null
      done
    }
    set -- once
    . /deploy/backup.sh"""
    files = ("exec", "-T", "backup", "/bin/sh", "-c", "ls /backups/*.dump")
    before = stack.compose(*files).stdout
    done = stack.compose("exec", "-T", "backup", "/bin/sh", "-c", script, check=False)
    assert done.returncode != 0 and "backup written" not in done.stdout
    assert stack.compose(*files).stdout == before


def test_a_restore_does_not_bring_sessions_back(stack):
    stack.sign_in()
    done = stack.compose("exec", "-T", "backup", "/bin/sh", "/deploy/backup.sh", "once").stdout
    stack.post("/logout", "/")
    stolen = dict(stack.cookies)
    stack.compose("stop", "web", "worker")
    stack.compose(
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "--entrypoint",
        "/bin/sh",
        "backup",
        "/deploy/restore.sh",
        re.search(r"sha-\S+\.dump", done)[0],
        "--yes",
    )
    assert stack.sql("SELECT count(*) FROM sessions").stdout.strip() == "0"
    stack.up()
    stack.cookies = stolen
    assert stack.send("GET", "/")[0].status == 303
    stack.sign_in()


def test_the_image_has_no_package_installer(stack):
    code = "import importlib.util as u; print(u.find_spec('pip'), u.find_spec('ensurepip'))"
    for python in ("python", "/usr/local/bin/python3"):
        found = stack.compose("exec", "-T", "web", python, "-c", code).stdout.split()
        assert found == ["None", "None"]


def test_data_survives_new_containers_and_stops_are_clean(stack):
    before = stack.sql("SELECT count(*) FROM reports").stdout
    containers = stack.containers("web") + stack.containers("worker")
    stack.compose("stop", "web", "worker")
    for container in containers:
        assert stack.inspect(container)["State"]["ExitCode"] == 0
        assert "stopped" in stack.run("docker", "logs", "--tail", "5", container).stderr
    stack.compose("down")  # without --volumes
    stack.up()
    assert stack.sql("SELECT count(*) FROM reports").stdout == before


def test_https_through_the_proxy(stack):
    stack.compose("down")
    stack.tls = True
    stack.up()
    ca = stack.tmp / "ca.crt"
    path = "/data/caddy/pki/authorities/local/root.crt"
    wait(lambda: stack.compose("exec", "-T", "proxy", "cat", path, check=False).stdout, 30, "CA")
    ca.write_text(stack.compose("exec", "-T", "proxy", "cat", path).stdout)
    context = ssl.create_default_context(cafile=str(ca))

    class Connection(http.client.HTTPSConnection):
        def connect(self):  # *.localhost does not resolve everywhere
            http.client.HTTPConnection.connect(self)
            self.sock = context.wrap_socket(self.sock, server_hostname="headers.localhost")

    def send(method, target, form=None):
        conn = Connection("127.0.0.1", stack.https, timeout=20, context=context)
        return stack.send(method, target, form, conn=conn, host="headers.localhost")

    stack.cookies = {}
    _, page = send("GET", "/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page)[1]
    response, _ = send(
        "POST", "/login", {"username": "admin", "password": PASSWORD, "csrf_token": token}
    )
    assert response.status == 303 and response.getheader("Strict-Transport-Security")
    assert any(name.startswith("__Host-") for name in stack.cookies)
    assert send("GET", "/")[0].status == 200
    assert send("GET", "/readyz")[0].status == 404
    detail = stack.sql("SELECT detail FROM audit WHERE action = 'login' ORDER BY id DESC LIMIT 1")
    assert detail.stdout.startswith("from ") and "10.89.200.2" not in detail.stdout.split()
    info = stack.inspect(stack.containers("web")[0])
    assert not any((info["NetworkSettings"]["Ports"] or {}).values())
