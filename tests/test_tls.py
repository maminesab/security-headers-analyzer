"""Real TLS test: certificate must be verified against the hostname, not the pinned IP."""

import http.server
import shutil
import ssl
import subprocess
import threading

import pytest

from security_headers_analyzer.collector.http_client import FetchOptions, ScanError, fetch

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not available")


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(d / "k.pem"),
            "-out",
            str(d / "c.pem"),
            "-days",
            "2",
            "-subj",
            "/CN=good.test",
            "-addext",
            "subjectAltName=DNS:good.test",
        ],
        check=True,
        capture_output=True,
    )
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "c.pem", d / "k.pem")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield str(d / "c.pem"), server.server_port
    server.shutdown()


def _opts(ca, **kw):
    return FetchOptions(allow_private=True, ca_bundle=ca, resolver=lambda h, p: ["127.0.0.1"], **kw)


def test_trusted_cert_matching_hostname_succeeds(tls_server):
    ca, port = tls_server
    snap = fetch(f"https://good.test:{port}/", _opts(ca))
    assert snap.status_code == 200 and snap.is_https


def test_hostname_mismatch_is_rejected_even_though_the_ip_connects(tls_server):
    ca, port = tls_server
    with pytest.raises(ScanError, match="CERTIFICATE_VERIFY_FAILED|hostname"):
        fetch(f"https://other.test:{port}/", _opts(ca))


def test_untrusted_self_signed_cert_is_rejected_by_default(tls_server):
    _, port = tls_server
    with pytest.raises(ScanError, match="CERTIFICATE_VERIFY_FAILED"):
        fetch(f"https://good.test:{port}/", _opts(None))
