"""Tests del Worker y de las tools reales (Fase 2 ARTEX)."""

import sys
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.tools import ToolResult, run_static_analysis
from scripts.engine.worker import Worker
from scripts.graph.db import GraphDB
from scripts.graph.exploration import ExplorationGraph

VULNERABLE_EXAMPLE = str(Path(__file__).resolve().parents[1] / "examples" / "vulnerable")


def fake_runner(tool, target, scope):
    return ToolResult(
        ok=True,
        tool=tool,
        target=target,
        findings=[{"id": "F1", "name": "SQLi", "severity": "high", "location": {}}],
    )


class WorkerBase(unittest.TestCase):
    def setUp(self):
        self.db = GraphDB(":memory:")
        self.graph = ExplorationGraph(self.db)
        self.company = self.graph.assets.add_company("Acme", handle="acme")
        self.task = self.graph.create_task("Pentest", company_id=self.company.id, goal="Audit")

    def tearDown(self):
        self.db.close()

    def make_intent(self, tool, target, asset):
        intent = self.graph.add_node(self.task.id, "intent", {"tool": tool, "target": target})
        self.graph.add_anchor(intent.id, asset.id)
        return intent


class TestStaticTool(unittest.TestCase):
    def test_static_analysis_on_vulnerable_example(self):
        result = run_static_analysis(VULNERABLE_EXAMPLE, mode="QUICK")
        self.assertTrue(result.ok)
        self.assertGreater(len(result.findings), 0)
        first = result.findings[0]
        self.assertIn("name", first)
        self.assertIn("severity", first)

    def test_static_analysis_missing_dir(self):
        result = run_static_analysis("/no/existe/este/dir")
        self.assertFalse(result.ok)
        self.assertIsNotNone(result.error)

    def test_active_scan_rejects_non_url(self):
        from scripts.engine.tools import run_active_scan

        result = run_active_scan("no-es-url")
        self.assertFalse(result.ok)


class TestWorker(WorkerBase):
    def test_work_next_static_analysis_write_back(self):
        asset = self.graph.assets.observe_asset(self.company.id, "app", VULNERABLE_EXAMPLE)
        intent = self.make_intent("static_analysis", VULNERABLE_EXAMPLE, asset)
        worker = Worker(self.graph)
        summary = worker.work_next(self.task.id)
        self.assertIsNotNone(summary)
        self.assertTrue(summary["ok"])
        self.assertGreater(summary["findings"], 0)
        findings = self.graph.list_nodes(self.task.id, type="finding")
        self.assertGreater(len(findings), 0)
        anchors = self.graph.list_anchors(node_id=findings[0].id)
        self.assertEqual(anchors[0]["asset_id"], asset.id)
        report = self.graph.coverage(self.task.id)
        self.assertEqual(report["counts"]["covered"], 1)
        self.assertEqual(worker.pending_intents(self.task.id), [])
        self.assertEqual(self.graph.get_node(intent.id).task_id, self.task.id)

    def test_work_next_with_fake_runner(self):
        asset = self.graph.assets.observe_asset(self.company.id, "endpoint", "https://a.example.com/x")
        self.make_intent("active_scan", asset.value, asset)
        worker = Worker(self.graph, tool_runner=fake_runner)
        summary = worker.work_next(self.task.id)
        self.assertEqual(summary["findings"], 1)
        findings = self.graph.list_nodes(self.task.id, type="finding")
        self.assertEqual(findings[0].content["name"], "SQLi")
        self.assertEqual(findings[0].external_id, "F1")

    def test_tool_failure_writes_controlled_error(self):
        asset = self.graph.assets.observe_asset(self.company.id, "app", "/no/existe")
        self.make_intent("static_analysis", "/no/existe", asset)
        worker = Worker(self.graph)
        summary = worker.work_next(self.task.id)
        self.assertFalse(summary["ok"])
        facts = self.graph.list_nodes(self.task.id, type="fact")
        self.assertTrue(any(fact.content.get("kind") == "tool_error" for fact in facts))
        report = self.graph.coverage(self.task.id)
        self.assertEqual(report["counts"]["pending"], 1)

    def test_no_pending_intents_returns_none(self):
        worker = Worker(self.graph, tool_runner=fake_runner)
        self.assertIsNone(worker.work_next(self.task.id))


if __name__ == "__main__":
    unittest.main()
