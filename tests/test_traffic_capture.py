"""Tests de captura, evidencia y replay con servidor HTTP local (Fase 3)."""

import http.server
import sys
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path

import requests

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.tools import ToolResult
from scripts.engine.worker import Worker
from scripts.graph.db import GraphDB
from scripts.graph.exploration import ExplorationGraph
from scripts.traffic.capture import capture_requests, replay_exchange
from scripts.traffic.evidence import attach_evidence, verify_finding_evidence
from scripts.traffic.store import TrafficStore


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append(("GET", self.path, None))
        body = b"hello evidence quote 12345"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        self.server.seen.append(("POST", self.path, body))
        self.send_response(201)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@contextmanager
def local_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.seen = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", server.seen
    finally:
        server.shutdown()
        server.server_close()


class TrafficBase(unittest.TestCase):
    def setUp(self):
        self.db = GraphDB(":memory:")
        self.store = TrafficStore(self.db)
        self.graph = ExplorationGraph(self.db)

    def tearDown(self):
        self.db.close()


class TestCapture(TrafficBase):
    def test_capture_requests_records_exchange(self):
        with local_server() as (base, seen):
            with capture_requests(self.store, "task1"):
                response = requests.get(base + "/path", timeout=10)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(self.store.count("task1"), 1)
            exchange = self.store.list(task_id="task1")[0]
            self.assertEqual(exchange.method, "GET")
            self.assertEqual(exchange.status_code, 200)
            self.assertIn("evidence quote 12345", exchange.response_body)
            self.assertEqual(seen[0][1], "/path")

    def test_capture_does_not_break_on_store_error(self):
        with local_server() as (base, _seen):
            self.store.record = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db rota"))
            with capture_requests(self.store, "task1"):
                response = requests.get(base + "/path", timeout=10)
            self.assertEqual(response.status_code, 200)


class TestEvidenceAndReplay(TrafficBase):
    def make_finding(self, task_id="task1"):
        task = self.graph.create_task("T", goal="G")
        return self.graph.add_node(task.id, "finding", {"name": "SQLi", "location": {}, "retest_status": "pending"})

    def test_attach_and_verify_evidence(self):
        with local_server() as (base, _seen):
            with capture_requests(self.store, "task1"):
                requests.get(base + "/path", timeout=10)
        finding = self.make_finding()
        evidence = attach_evidence(self.graph, self.store, finding, "task1")
        self.assertEqual(len(evidence), 1)
        self.assertIn("evidence quote 12345", evidence[0]["quote"])
        node = self.graph.get_node(finding.id)
        report = verify_finding_evidence(self.graph, self.store, node)
        self.assertTrue(report["ok"])

    def test_verify_detects_tampered_quote(self):
        with local_server() as (base, _seen):
            with capture_requests(self.store, "task1"):
                requests.get(base + "/path", timeout=10)
        finding = self.make_finding()
        attach_evidence(self.graph, self.store, finding, "task1")
        content = dict(self.graph.get_node(finding.id).content)
        content["evidence_traffic"][0]["quote"] = "cita falsa"
        self.graph.update_node_content(finding.id, content)
        report = verify_finding_evidence(self.graph, self.store, self.graph.get_node(finding.id))
        self.assertFalse(report["ok"])

    def test_replay_resends_recorded_exchange(self):
        with local_server() as (base, seen):
            exchange = self.store.record("task1", "POST", base + "/submit", request_body="abc=1")
            result = replay_exchange(self.store, exchange.id)
            self.assertEqual(result["status_code"], 201)
            self.assertIn(("POST", "/submit", b"abc=1"), seen)

    def test_replay_unknown_exchange_raises(self):
        with self.assertRaises(ValueError):
            replay_exchange(self.store, 9999)


class TestWorkerTrafficIntegration(TrafficBase):
    def test_worker_captures_and_attaches_evidence(self):
        with local_server() as (base, _seen):
            company = self.graph.assets.add_company("Acme", handle="acme")
            asset = self.graph.assets.observe_asset(company.id, "endpoint", base + "/path")
            task = self.graph.create_task("T", company_id=company.id, goal="G")
            intent = self.graph.add_node(task.id, "intent", {"tool": "active_scan", "target": base + "/path"})
            self.graph.add_anchor(intent.id, asset.id)

            def runner(tool, target, scope):
                requests.get(target, timeout=10)
                return ToolResult(
                    ok=True,
                    tool=tool,
                    target=target,
                    findings=[{"id": "F1", "name": "SQLi", "severity": "high", "location": {}}],
                )

            worker = Worker(self.graph, tool_runner=runner, traffic_store=self.store)
            summary = worker.work_next(task.id)
            self.assertTrue(summary["ok"])
            self.assertGreaterEqual(self.store.count(task.id), 1)
            finding = self.graph.list_nodes(task.id, type="finding")[0]
            self.assertTrue(finding.content.get("evidence_traffic"))
            report = verify_finding_evidence(self.graph, self.store, finding)
            self.assertTrue(report["ok"])


if __name__ == "__main__":
    unittest.main()
