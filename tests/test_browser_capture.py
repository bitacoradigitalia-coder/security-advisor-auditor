"""Tests de la captura de sesiones de navegador (Playwright opcional)."""

import importlib.util
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.graph.backend import connect_database
from scripts.graph.exploration import ExplorationGraph
from scripts.traffic.mitm.browser_capture import capture_session
from scripts.traffic.store import TrafficStore

PLAYWRIGHT_AVAILABLE = importlib.util.find_spec("playwright") is not None


class OriginHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"hello browser"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestBrowserCaptureSafety(unittest.TestCase):
    def test_invalid_url(self):
        result = capture_session("ftp://example.com", ":memory:", Path("/tmp"))
        self.assertFalse(result.ok)
        self.assertIn("URL invalida", result.error)

    @unittest.skipIf(PLAYWRIGHT_AVAILABLE, "playwright instalado")
    def test_playwright_optional_error(self):
        result = capture_session("http://127.0.0.1:1/", ":memory:", Path("/tmp"))
        self.assertFalse(result.ok)
        self.assertIn("playwright", result.error)


@unittest.skipUnless(PLAYWRIGHT_AVAILABLE, "playwright no instalado")
class TestBrowserCaptureE2E(unittest.TestCase):
    def test_capture_local_origin_through_mitm(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            db_path = str(base / "graph.db")
            with connect_database(db_path) as db:
                graph = ExplorationGraph(db)
                company = graph.assets.add_company("BrowserTest", handle="browsertest")
                task = graph.create_task("Browser", company_id=company.id, goal="G")
                task_id = task.id
            origin = ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            try:
                url = f"http://127.0.0.1:{origin.server_address[1]}/page"
                result = capture_session(url, db_path, base / "ca", task_id=task_id)
                self.assertTrue(result.ok, result.error)
            finally:
                origin.shutdown()
                origin.server_close()
            with connect_database(db_path) as db:
                exchanges = TrafficStore(db).list(task_id=task_id)
            self.assertTrue(any(e.url.endswith("/page") for e in exchanges), [e.to_dict() for e in exchanges])


if __name__ == "__main__":
    unittest.main()
