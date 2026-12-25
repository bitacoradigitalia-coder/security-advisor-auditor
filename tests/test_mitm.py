"""Tests del proxy MITM con CA propia (Fase 7 ARTEX)."""

import http.client
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.graph.db import GraphDB
from scripts.graph.exploration import ExplorationGraph
from scripts.traffic.mitm.ca import MitmCA
from scripts.traffic.mitm.cli import main as cli_main
from scripts.traffic.mitm.proxy import MitmProxy
from scripts.traffic.store import TrafficStore

HAS_OPENSSL = shutil.which("openssl") is not None


class OriginHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"hello origin"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@unittest.skipUnless(HAS_OPENSSL, "openssl no disponible")
class MitmTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.db_path = str(base / "graph.db")
        with GraphDB(self.db_path) as db:
            graph = ExplorationGraph(db)
            company = graph.assets.add_company("Acme", handle="acme")
            self.task = graph.create_task("MITM", company_id=company.id, goal="G")
            self.task_id = self.task.id
        self.ca = MitmCA(base / "ca")
        self.ca.ensure()
        self.origin = ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
        self.origin_port = self.origin.server_address[1]
        threading.Thread(target=self.origin.serve_forever, daemon=True).start()
        self.proxy = MitmProxy(self.db_path, base / "ca", port=0, task_id=self.task_id)
        self.proxy.start()

    def tearDown(self):
        self.proxy.stop()
        self.origin.shutdown()
        self.origin.server_close()
        self.tmp.cleanup()

    def exchanges(self):
        with GraphDB(self.db_path) as db:
            return TrafficStore(db).list(task_id=self.task_id)


class TestCA(MitmTestBase):
    def test_ca_permissions(self):
        self.assertEqual(self.ca.key_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.ca.directory.stat().st_mode & 0o777, 0o700)
        self.assertTrue(self.ca.cert_path.exists())

    def test_issue_and_verify_cert(self):
        self.assertTrue(self.ca.verify_cert("example.com"))
        self.assertTrue(self.ca.verify_cert("127.0.0.1"))
        cert_path, key_path = self.ca.issue_cert("example.com")
        self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
        self.assertTrue(cert_path.exists())

    def test_cli_ca_init(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = cli_main(["ca-init", "--dir", tmp])
            self.assertEqual(code, 0)
            self.assertTrue((Path(tmp) / "ca.cert").exists())


class TestProxySafety(MitmTestBase):
    def test_non_loopback_rejected(self):
        with self.assertRaises(ValueError):
            MitmProxy(self.db_path, Path(self.tmp.name) / "ca2", host="0.0.0.0")


class TestHttpProxy(MitmTestBase):
    def test_http_exchange_recorded(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy.actual_port, timeout=10)
        conn.request("GET", f"http://127.0.0.1:{self.origin_port}/path?x=1")
        response = conn.getresponse()
        data = response.read()
        conn.close()
        self.assertEqual(response.status, 200)
        self.assertIn(b"hello origin", data)
        exchanges = self.exchanges()
        self.assertEqual(len(exchanges), 1)
        exchange = exchanges[0]
        self.assertEqual(exchange.method, "GET")
        self.assertTrue(exchange.url.endswith("/path?x=1"))
        self.assertEqual(exchange.status_code, 200)
        self.assertIn("hello origin", exchange.response_body)
        self.assertEqual(exchange.task_id, self.task_id)


class TestHttpsMitm(MitmTestBase):
    def test_connect_mitm_records_exchange(self):
        cert_path, key_path = self.ca.issue_cert("127.0.0.1")
        origin_tls = ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(str(cert_path), str(key_path))
        origin_tls.socket = server_context.wrap_socket(origin_tls.socket, server_side=True)
        origin_port = origin_tls.server_address[1]
        threading.Thread(target=origin_tls.serve_forever, daemon=True).start()
        try:
            raw = socket.create_connection(("127.0.0.1", self.proxy.actual_port), timeout=10)
            raw.sendall(f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n".encode())
            buffer = b""
            while b"\r\n\r\n" not in buffer:
                chunk = raw.recv(4096)
                if not chunk:
                    break
                buffer += chunk
            self.assertIn(b"200", buffer.split(b"\r\n")[0])
            client_context = ssl.create_default_context()
            client_context.check_hostname = False
            client_context.verify_mode = ssl.CERT_NONE
            tls = client_context.wrap_socket(raw, server_hostname="127.0.0.1")
            tls.sendall(b"GET /secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            data = b""
            while b"\r\n\r\n" not in data:
                data += tls.recv(4096)
            head, _, rest = data.partition(b"\r\n\r\n")
            length = int(
                next(line for line in head.split(b"\r\n") if line.lower().startswith(b"content-length:")).split(b":")[1]
            )
            while len(rest) < length:
                rest += tls.recv(4096)
            data = head + b"\r\n\r\n" + rest
            tls.close()
            self.assertIn(b"200", data)
            self.assertIn(b"hello origin", data)
        finally:
            origin_tls.shutdown()
            origin_tls.server_close()
        exchanges = self.exchanges()
        self.assertTrue(
            any(e.url == f"https://127.0.0.1:{origin_port}/secret" and e.status_code == 200 for e in exchanges),
            [e.to_dict() for e in exchanges],
        )


if __name__ == "__main__":
    unittest.main()
