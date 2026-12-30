"""Tests de notificaciones webhooks (Fase 6 ARTEX)."""

import http.server
import sys
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.notifications import (
    WebhookConfig,
    WebhookNotifier,
    severity_at_least,
    validate_webhook_url,
)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.server.received.append(self.rfile.read(length))
        status = self.server.response_status
        self.send_response(status)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@contextmanager
def local_hook_server(status=200):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.received = []
    server.response_status = status
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/hook", server.received
    finally:
        server.shutdown()
        server.server_close()


class TestValidation(unittest.TestCase):
    def test_severity_thresholds(self):
        self.assertTrue(severity_at_least("critical", "high"))
        self.assertTrue(severity_at_least("high", "high"))
        self.assertFalse(severity_at_least("medium", "high"))
        self.assertTrue(severity_at_least("low", "low"))

    def test_url_validation(self):
        with self.assertRaises(ValueError):
            validate_webhook_url("ftp://x.com/hook")
        with self.assertRaises(ValueError):
            validate_webhook_url("http://localhost/hook")
        with self.assertRaises(ValueError):
            validate_webhook_url("http://127.0.0.1/hook")
        with self.assertRaises(ValueError):
            validate_webhook_url("http://10.0.0.5/hook")
        validate_webhook_url("http://127.0.0.1/hook", allow_local=True)
        validate_webhook_url("https://hooks.example.com/x")


class TestNotifier(unittest.TestCase):
    def test_notify_filters_by_severity_and_payload(self):
        with local_hook_server() as (url, received):
            notifier = WebhookNotifier([WebhookConfig(url=url, type="generic", min_severity="high", allow_local=True)])
            findings = [
                {"name": "SQLi", "severity": "high"},
                {"name": "Info", "severity": "low"},
            ]
            results = notifier.notify("task1", findings)
            self.assertEqual(len(results), 1)
            self.assertTrue(results[0]["ok"])
            self.assertEqual(len(received), 1)
            self.assertIn(b"SQLi", received[0])
            self.assertIn(b"task1", received[0])

    def test_slack_payload_format(self):
        with local_hook_server() as (url, received):
            notifier = WebhookNotifier([WebhookConfig(url=url, type="slack", min_severity="low", allow_local=True)])
            notifier.notify("task1", [{"name": "XSS", "severity": "medium"}])
            self.assertIn(b'"text"', received[0])
            self.assertIn(b"XSS", received[0])

    def test_server_error_is_controlled(self):
        with local_hook_server(status=500) as (url, _received):
            notifier = WebhookNotifier([WebhookConfig(url=url, allow_local=True)])
            results = notifier.notify("task1", [{"name": "SQLi", "severity": "critical"}])
            self.assertFalse(results[0]["ok"])
            self.assertEqual(results[0]["status_code"], 500)

    def test_connection_error_is_controlled(self):
        notifier = WebhookNotifier([WebhookConfig(url="http://127.0.0.1:1/hook", allow_local=True, timeout=2)])
        results = notifier.notify("task1", [{"name": "SQLi", "severity": "high"}])
        self.assertFalse(results[0]["ok"])
        self.assertIn("error", results[0])


if __name__ == "__main__":
    unittest.main()
