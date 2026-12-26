"""Tests del Engine loop, budgets, pause/cancel y Retester (Fase 2 ARTEX)."""

import sys
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.engine import Budgets, Engine
from scripts.engine.retester import Retester
from scripts.engine.tools import ToolResult
from scripts.graph.db import GraphDB
from scripts.graph.exploration import ExplorationGraph


def fake_runner(tool, target, scope):
    return ToolResult(
        ok=True,
        tool=tool,
        target=target,
        findings=[{"id": "F1", "name": "SQLi", "severity": "high", "location": {}}],
    )


class EngineBase(unittest.TestCase):
    def setUp(self):
        self.db = GraphDB(":memory:")
        self.graph = ExplorationGraph(self.db)
        self.company = self.graph.assets.add_company("Acme", handle="acme")
        self.endpoint = self.graph.assets.observe_asset(self.company.id, "endpoint", "https://api.example.com/login")
        self.app = self.graph.assets.observe_asset(self.company.id, "app", "/tmp/repo")

    def tearDown(self):
        self.db.close()

    def make_task(self, name="Pentest"):
        return self.graph.create_task(name, company_id=self.company.id, goal="Audit")


class TestEngineLoop(EngineBase):
    def test_full_loop_completes_and_proves_goal(self):
        task = self.make_task()
        engine = Engine(self.db, tool_runner=fake_runner, gate_enabled=False)
        summary = engine.run(task.id)
        self.assertEqual(summary["stop_reason"], "completed")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["intents_dispatched"], 2)
        self.assertEqual(summary["intents_worked"], 2)
        self.assertEqual(summary["pending_assets"], 0)
        goals = self.graph.list_nodes(task.id, type="goal")
        self.assertTrue(goals[0].content.get("proven"))
        self.assertEqual(len(self.graph.list_nodes(task.id, type="finding")), 2)
        report = self.graph.coverage(task.id)
        self.assertEqual(report["counts"]["covered"], 2)
        kinds = [entry["kind"] for entry in self.graph.activity(task.id)]
        self.assertIn("goal_proven", kinds)
        self.assertIn("intent_dispatched", kinds)

    def test_budget_intents_stops_early(self):
        task = self.make_task()
        engine = Engine(self.db, tool_runner=fake_runner, gate_enabled=False)
        summary = engine.run(task.id, Budgets(max_intents=1))
        self.assertEqual(summary["stop_reason"], "budget_intents")
        self.assertEqual(summary["status"], "running")

    def test_budget_turns_stops(self):
        task = self.make_task()
        engine = Engine(self.db, tool_runner=fake_runner, gate_enabled=False)
        summary = engine.run(task.id, Budgets(max_turns=1))
        self.assertEqual(summary["stop_reason"], "budget_turns")

    def test_run_on_cancelled_task(self):
        task = self.make_task()
        engine = Engine(self.db, tool_runner=fake_runner, gate_enabled=False)
        engine.cancel(task.id, "usuario pidio")
        summary = engine.run(task.id)
        self.assertEqual(summary["stop_reason"], "cancelled")
        self.assertEqual(summary["status"], "cancelled")

    def test_pause_mid_loop_stops(self):
        task = self.make_task()
        holder = {}

        def pausing_runner(tool, target, scope):
            if not holder.get("paused"):
                holder["paused"] = True
                holder["engine"].pause(task.id, "revision manual")
            return fake_runner(tool, target, scope)

        engine = Engine(self.db, tool_runner=pausing_runner, gate_enabled=False)
        holder["engine"] = engine
        summary = engine.run(task.id)
        self.assertEqual(summary["stop_reason"], "paused")
        self.assertEqual(summary["status"], "paused")
        activities = self.graph.activity(task.id)
        self.assertTrue(any(a["kind"] == "paused" and a["detail"]["cause"] == "revision manual" for a in activities))

    def test_pause_and_cancel_log_causes(self):
        task = self.make_task()
        engine = Engine(self.db, tool_runner=fake_runner, gate_enabled=False)
        engine.pause(task.id, "espera de aprobacion")
        self.assertEqual(self.graph.get_task(task.id).status, "paused")
        engine.cancel(task.id, "alcance cambiado")
        self.assertEqual(self.graph.get_task(task.id).status, "cancelled")
        kinds = [entry["kind"] for entry in self.graph.activity(task.id)]
        self.assertIn("paused", kinds)
        self.assertIn("cancelled", kinds)


class TestRetester(EngineBase):
    def make_finding(self, asset, name="SQLi"):
        task = self.make_task()
        finding = self.graph.add_node(task.id, "finding", {"name": name, "location": {}, "retest_status": "pending"})
        self.graph.add_anchor(finding.id, asset.id)
        return task, finding

    def test_still_reproducible(self):
        task, finding = self.make_finding(self.endpoint)
        retester = Retester(self.graph, probe=lambda url: [{"name": "SQLi", "location": {}}])
        result = retester.retest_task(task.id)
        self.assertEqual(result["counts"]["still_reproducible"], 1)
        self.assertEqual(self.graph.get_node(finding.id).content["retest_status"], "still_reproducible")

    def test_fixed_when_probe_clean(self):
        task, finding = self.make_finding(self.endpoint)
        retester = Retester(self.graph, probe=lambda url: [])
        result = retester.retest_task(task.id)
        self.assertEqual(result["counts"]["fixed"], 1)
        self.assertEqual(self.graph.get_node(finding.id).content["retest_status"], "fixed")

    def test_cannot_confirm_on_probe_error(self):
        task, finding = self.make_finding(self.endpoint)

        def bad_probe(url):
            raise RuntimeError("red caida")

        retester = Retester(self.graph, probe=bad_probe)
        result = retester.retest_task(task.id)
        self.assertEqual(result["counts"]["cannot_confirm"], 1)
        self.assertEqual(self.graph.get_node(finding.id).content["retest_status"], "cannot_confirm")

    def test_non_http_assets_are_skipped(self):
        task, finding = self.make_finding(self.app)
        retester = Retester(self.graph, probe=lambda url: [])
        result = retester.retest_task(task.id)
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(self.graph.get_node(finding.id).content["retest_status"], "pending")


if __name__ == "__main__":
    unittest.main()
