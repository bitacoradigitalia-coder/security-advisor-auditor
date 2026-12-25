"""Tests del ApprovalGate y su integracion con el engine (Fase 4 ARTEX)."""

import sys
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.engine import Engine
from scripts.engine.tools import ToolResult
from scripts.gates.gate import ApprovalGate
from scripts.gates.store import ApprovalStore
from scripts.graph.db import GraphDB
from scripts.graph.exploration import ExplorationGraph


def fake_runner(tool, target, scope):
    return ToolResult(
        ok=True,
        tool=tool,
        target=target,
        findings=[{"id": "F1", "name": "SQLi", "severity": "high", "location": {}}],
    )


class GateBase(unittest.TestCase):
    def setUp(self):
        self.db = GraphDB(":memory:")
        self.graph = ExplorationGraph(self.db)
        self.store = ApprovalStore(self.db)
        self.gate = ApprovalGate(self.store, self.graph)
        self.company = self.graph.assets.add_company("Acme", handle="acme")
        self.task = self.graph.create_task(
            "T",
            company_id=self.company.id,
            goal="G",
            scope=[{"type": "root_domain", "value": "example.com"}],
        )
        self.intent = self.graph.add_node(
            self.task.id,
            "intent",
            {"tool": "active_scan", "target": "https://api.example.com/login"},
        )

    def tearDown(self):
        self.db.close()

    def check(self, **kwargs):
        return self.gate.check_tool(self.task, self.intent, "active_scan", self.intent.content["target"], **kwargs)


class TestGateDecisions(GateBase):
    def test_default_is_ask_and_recorded(self):
        decision = self.check()
        self.assertEqual(decision.action, "ask")
        history = self.store.history(self.task.id)
        self.assertEqual(history[0]["decision"], "ask")
        self.assertEqual(history[0]["source"], "system")

    def test_allow_rule(self):
        self.store.add_rule("string", "active_scan", "allow")
        decision = self.check()
        self.assertEqual(decision.action, "allow")
        self.assertEqual(decision.source, "rule")

    def test_deny_rule(self):
        self.store.add_rule("argv_prefix", "active_scan", "deny")
        decision = self.check()
        self.assertEqual(decision.action, "deny")
        self.assertEqual(decision.source, "rule")

    def test_turbo_auto_approves_ask(self):
        decision = self.check(turbo=True)
        self.assertEqual(decision.action, "allow")
        self.assertEqual(decision.source, "turbo")
        history = self.store.history(self.task.id)
        self.assertEqual(history[0]["decided_by"], "turbo")

    def test_approver_callback(self):
        decision = self.check(approver=lambda info: "allow")
        self.assertEqual(decision.action, "allow")
        self.assertEqual(decision.source, "human")

    def test_target_gate_denies_out_of_scope(self):
        other = self.graph.add_node(self.task.id, "intent", {"tool": "active_scan", "target": "https://evil.com/x"})
        decision = self.gate.check_tool(self.task, other, "active_scan", "https://evil.com/x")
        self.assertEqual(decision.action, "deny")
        self.assertEqual(decision.source, "system")
        history = self.store.history(self.task.id)
        self.assertEqual(history[0]["reason"], "target_fuera_de_scope")

    def test_target_gate_allows_in_scope(self):
        decision = self.check()
        self.assertNotEqual(decision.reason, "target_fuera_de_scope")

    def test_human_approve_then_allow(self):
        first = self.check()
        self.assertEqual(first.action, "ask")
        self.gate.approve(self.task.id, self.intent.id, "ana", "allow", reason="ok")
        second = self.check()
        self.assertEqual(second.action, "allow")
        self.assertEqual(second.source, "human")

    def test_approve_validations(self):
        with self.assertRaises(ValueError):
            self.gate.approve(self.task.id, "node_falso", "ana", "allow")
        with self.assertRaises(ValueError):
            self.gate.approve(self.task.id, self.intent.id, "ana", "maybe")


class TestEngineGateIntegration(unittest.TestCase):
    def setUp(self):
        self.db = GraphDB(":memory:")
        self.graph = ExplorationGraph(self.db)
        self.company = self.graph.assets.add_company("Acme", handle="acme")
        self.asset = self.graph.assets.observe_asset(self.company.id, "endpoint", "https://api.example.com/login")

    def tearDown(self):
        self.db.close()

    def make_task(self):
        return self.graph.create_task("T", company_id=self.company.id, goal="G")

    def test_engine_awaits_approval_then_resumes(self):
        task = self.make_task()
        engine = Engine(self.db, tool_runner=fake_runner)
        summary = engine.run(task.id)
        self.assertEqual(summary["stop_reason"], "awaiting_approval")
        self.assertEqual(summary["status"], "paused")
        intent = self.graph.list_nodes(task.id, type="intent")[0]
        engine.gate.approve(task.id, intent.id, "ana", "allow")
        summary = engine.run(task.id)
        self.assertEqual(summary["stop_reason"], "completed")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(len(self.graph.list_nodes(task.id, type="finding")), 1)

    def test_engine_denied_by_rule(self):
        task = self.make_task()
        engine = Engine(self.db, tool_runner=fake_runner)
        engine.approvals.add_rule("string", "active_scan", "deny")
        summary = engine.run(task.id)
        self.assertEqual(summary["stop_reason"], "no_progress")
        self.assertEqual(len(self.graph.list_nodes(task.id, type="finding")), 0)
        kinds = [entry["kind"] for entry in self.graph.activity(task.id)]
        self.assertIn("tool_failed", kinds)

    def test_engine_turbo_completes(self):
        task = self.make_task()
        engine = Engine(self.db, tool_runner=fake_runner, turbo=True)
        summary = engine.run(task.id)
        self.assertEqual(summary["stop_reason"], "completed")
        sources = {entry["source"] for entry in engine.gate.history(task.id)}
        self.assertIn("turbo", sources)


if __name__ == "__main__":
    unittest.main()
