"""Tests del servidor web local y API REST (Fase 5 ARTEX)."""

import sys
import tempfile
import time
import unittest
from pathlib import Path

import requests

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.tools import ToolResult
from scripts.graph.db import GraphDB
from scripts.graph.exploration import ExplorationGraph
from scripts.webui.server import WebUIServer


def fake_runner(tool, target, scope):
    return ToolResult(
        ok=True,
        tool=tool,
        target=target,
        findings=[{"id": "F1", "name": "SQLi", "severity": "high", "location": {}}],
    )


class WebUITestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "graph.db")
        with GraphDB(self.db_path) as db:
            graph = ExplorationGraph(db)
            company = graph.assets.add_company("Acme", handle="acme")
            graph.assets.observe_asset(company.id, "endpoint", "https://api.example.com/login")
            self.task = graph.create_task("Demo", company_id=company.id, goal="G")
            self.task_id = self.task.id
        self.server = WebUIServer(self.db_path, token="test-token", tool_runner=fake_runner, port=0)
        self.server.start()
        self.base = f"http://127.0.0.1:{self.server.actual_port}"

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def api(self, path, method="GET", body=None, token="test-token"):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return requests.request(method, self.base + path, headers=headers, json=body, timeout=10)

    def wait_status(self, task_id, expected, timeout=15):
        deadline = time.time() + timeout
        while time.time() < deadline:
            response = self.api(f"/api/tasks/{task_id}")
            if response.status_code == 200 and response.json()["task"]["status"] == expected:
                return response.json()
            time.sleep(0.2)
        self.fail(f"timeout esperando estado {expected}")


class TestAuthAndReads(WebUITestBase):
    def test_api_requires_token(self):
        self.assertEqual(self.api("/api/tasks", token=None).status_code, 401)
        self.assertEqual(self.api("/api/tasks", token="wrong").status_code, 401)
        self.assertEqual(self.api("/api/tasks").status_code, 200)

    def test_dashboard_served_without_api_auth(self):
        response = requests.get(self.base + "/", timeout=10)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Panel local", response.text)

    def test_list_tasks(self):
        tasks = self.api("/api/tasks").json()
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0]["id"], self.task_id)

    def test_task_detail_has_graph(self):
        data = self.api(f"/api/tasks/{self.task_id}").json()
        self.assertIn("nodes", data)
        self.assertIn("edges", data)
        self.assertIn("coverage", data)
        self.assertTrue(any(node["type"] == "goal" for node in data["nodes"]))

    def test_assets_endpoint(self):
        assets = self.api("/api/assets").json()
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["value"], "https://api.example.com/login")

    def test_traffic_and_decisions_endpoints(self):
        self.assertEqual(self.api("/api/traffic").status_code, 200)
        self.assertEqual(self.api("/api/decisions").status_code, 200)

    def test_unknown_task_returns_400(self):
        self.assertEqual(self.api("/api/tasks/task_falso").status_code, 400)


class TestBackgroundJobs(WebUITestBase):
    def test_run_approve_and_resume_via_api(self):
        response = self.api(f"/api/tasks/{self.task_id}/run", method="POST", body={})
        self.assertEqual(response.status_code, 202)
        detail = self.wait_status(self.task_id, "paused")
        intents = [n for n in detail["nodes"] if n["type"] == "intent"]
        self.assertEqual(len(intents), 1)
        response = self.api(
            f"/api/tasks/{self.task_id}/approve",
            method="POST",
            body={"intent_id": intents[0]["id"], "decision": "allow", "actor": "tester"},
        )
        self.assertEqual(response.status_code, 200)
        self.api(f"/api/tasks/{self.task_id}/run", method="POST", body={})
        detail = self.wait_status(self.task_id, "completed")
        self.assertEqual(detail["coverage"]["counts"]["covered"], 1)
        findings = self.api(f"/api/tasks/{self.task_id}/findings").json()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["content"]["name"], "SQLi")
        decisions = self.api(f"/api/decisions?task={self.task_id}").json()
        self.assertTrue(any(d["decided_by"] == "tester" for d in decisions))

    def test_cancel_via_api(self):
        self.api(f"/api/tasks/{self.task_id}/run", method="POST", body={})
        self.wait_status(self.task_id, "paused")
        response = self.api(f"/api/tasks/{self.task_id}/cancel", method="POST", body={})
        self.assertEqual(response.status_code, 200)
        detail = self.wait_status(self.task_id, "cancelled")
        self.assertEqual(detail["task"]["status"], "cancelled")

    def test_pause_via_api(self):
        response = self.api(f"/api/tasks/{self.task_id}/pause", method="POST", body={})
        self.assertEqual(response.status_code, 200)
        self.wait_status(self.task_id, "paused")

    def test_approve_requires_auth(self):
        response = self.api(
            f"/api/tasks/{self.task_id}/approve",
            method="POST",
            body={"intent_id": "n", "decision": "allow"},
            token=None,
        )
        self.assertEqual(response.status_code, 401)


class TestMetrics(WebUITestBase):
    def test_metrics_require_auth(self):
        self.assertEqual(self.api("/api/metrics", token=None).status_code, 401)

    def test_dashboard_has_metrics_section(self):
        response = requests.get(self.base + "/", timeout=10)
        self.assertIn("Métricas", response.text)

    def test_metrics_after_completed_run(self):
        self.api(f"/api/tasks/{self.task_id}/run", method="POST", body={})
        self.wait_status(self.task_id, "paused")
        detail = self.wait_status(self.task_id, "paused")
        intents = [n for n in detail["nodes"] if n["type"] == "intent"]
        self.api(
            f"/api/tasks/{self.task_id}/approve",
            method="POST",
            body={"intent_id": intents[0]["id"], "decision": "allow", "actor": "tester"},
        )
        self.api(f"/api/tasks/{self.task_id}/run", method="POST", body={})
        self.wait_status(self.task_id, "completed")
        metrics = self.api("/api/metrics").json()
        self.assertEqual(metrics["tasks_total"], 1)
        self.assertEqual(metrics["tasks_by_status"]["completed"], 1)
        self.assertEqual(metrics["findings_total"], 1)
        self.assertEqual(metrics["findings_by_severity"]["high"], 1)
        self.assertEqual(metrics["coverage"]["covered"], 1)
        self.assertEqual(metrics["assets_total"], 1)
        self.assertGreaterEqual(metrics["decisions_total"], 1)

    def test_compute_metrics_empty_db(self):
        from scripts.webui.metrics import compute_metrics

        with tempfile.TemporaryDirectory() as tmp:
            with GraphDB(str(Path(tmp) / "empty.db")) as db:
                metrics = compute_metrics(db)
        self.assertEqual(metrics["tasks_total"], 0)
        self.assertEqual(metrics["findings_total"], 0)
        self.assertEqual(metrics["tasks_by_status"], {})
        self.assertEqual(metrics["coverage"], {"pending": 0, "covered": 0, "proven": 0})


class TestServerSafety(unittest.TestCase):
    def test_non_loopback_host_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                WebUIServer(str(Path(tmp) / "g.db"), host="0.0.0.0")

    def test_token_file_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "g.db")
            server = WebUIServer(db_path, port=0)
            token_path = Path(db_path + ".token")
            self.assertTrue(token_path.exists())
            mode = token_path.stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)
            again = WebUIServer(db_path, port=0)
            self.assertEqual(again.token, server.token)


if __name__ == "__main__":
    unittest.main()
