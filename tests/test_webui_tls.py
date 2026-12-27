"""Tests del hardening TLS del panel web local (Fase 10 ARTEX)."""

import http.client
import shutil
import ssl
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.traffic.mitm.ca import MitmCA
from scripts.webui.server import WebUIServer


@unittest.skipUnless(shutil.which("openssl") is not None, "openssl no disponible")
class TestWebUiTls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        ca = MitmCA(base / "ca")
        ca.ensure()
        cert, key = ca.issue_cert("127.0.0.1")
        self.db_path = str(base / "graph.db")
        self.server = WebUIServer(
            self.db_path,
            token="test-token",
            port=0,
            tls_cert=str(cert),
            tls_key=str(key),
        )
        self.server.start()

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def test_https_api_loopback(self):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection("127.0.0.1", self.server.actual_port, context=context, timeout=10)
        conn.request("GET", "/api/tasks", headers={"Authorization": "Bearer test-token"})
        response = conn.getresponse()
        response.read()
        conn.close()
        self.assertEqual(response.status, 200)

    def test_tls_requires_cert_and_key_together(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                WebUIServer(str(Path(tmp) / "g.db"), tls_cert="c.pem")


if __name__ == "__main__":
    unittest.main()
