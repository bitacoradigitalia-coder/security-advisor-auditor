"""
Tests del ExplorationGraph (Fase 1 ARTEX).

Cubre: ciclo de vida de tareas, nodos, aristas de linaje, ancestors,
anchors nodo<->asset, activity log y coverage ledger con scope assets.
"""

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from graph.db import GraphDB  # noqa: E402
from graph.exploration import ExplorationGraph  # noqa: E402


class TestExplorationGraph(unittest.TestCase):
    def setUp(self):
        self.db = GraphDB(":memory:")
        self.graph = ExplorationGraph(self.db)
        self.company = self.graph.assets.add_company("Acme", handle="acme")
        self.graph.assets.set_scope(
            self.company.id, [{"type": "root_domain", "value": "example.com"}]
        )
        self.root = self.graph.assets.observe_asset(
            self.company.id, "root_domain", "example.com"
        )
        self.endpoint = self.graph.assets.observe_asset(
            self.company.id, "endpoint", "https://example.com/login"
        )
        self.outside = self.graph.assets.observe_asset(
            self.company.id, "root_domain", "otro.net"
        )

    def tearDown(self):
        self.db.close()

    def _make_task(self, **kwargs):
        kwargs.setdefault("company_id", self.company.id)
        kwargs.setdefault("scope", [{"type": "root_domain", "value": "example.com"}])
        return self.graph.create_task("Pentest", **kwargs)

    def test_task_lifecycle_and_goal_node(self):
        task = self._make_task(goal="Encontrar SQLi")
        self.assertEqual(task.status, "pending")
        goals = self.graph.list_nodes(task.id, type="goal")
        self.assertEqual(len(goals), 1)
        self.assertEqual(goals[0].content["description"], "Encontrar SQLi")
        updated = self.graph.update_task_status(task.id, "running")
        self.assertEqual(updated.status, "running")
        self.assertEqual(len(self.graph.list_tasks(status="running")), 1)
        with self.assertRaises(ValueError):
            self.graph.update_task_status(task.id, "bogus")

    def test_nodes_edges_and_ancestors(self):
        task = self._make_task(goal="Meta")
        goal = self.graph.list_nodes(task.id, type="goal")[0]
        intent = self.graph.add_node(task.id, "intent", {"description": "Probar login"})
        fact = self.graph.add_node(task.id, "fact", {"description": "id vulnerable"})
        finding = self.graph.add_node(
            task.id, "finding", {"description": "SQLi"}, external_id="SAA-0001"
        )
        self.graph.add_edge(task.id, goal.id, intent.id, "spawns")
        self.graph.add_edge(task.id, intent.id, fact.id, "yields")
        self.graph.add_edge(task.id, fact.id, finding.id, "proves")
        self.graph.add_edge(task.id, fact.id, finding.id, "proves")
        self.assertEqual(len(self.graph.get_edges(task.id)), 3)
        ancestors = self.graph.ancestors(task.id, finding.id)
        self.assertEqual({n.id for n in ancestors}, {goal.id, intent.id, fact.id})
        with self.assertRaises(ValueError):
            self.graph.add_edge(task.id, goal.id, intent.id, "bogus")
        with self.assertRaises(ValueError):
            self.graph.add_node(task.id, "bogus", {})

    def test_edges_require_same_task(self):
        task_a = self._make_task()
        task_b = self._make_task()
        node_a = self.graph.add_node(task_a.id, "intent", {})
        node_b = self.graph.add_node(task_b.id, "fact", {})
        with self.assertRaises(ValueError):
            self.graph.add_edge(task_a.id, node_a.id, node_b.id, "yields")

    def test_anchors_and_nodes_for_asset(self):
        task = self._make_task()
        finding = self.graph.add_node(task.id, "finding", {"description": "SQLi"})
        self.graph.add_anchor(finding.id, self.endpoint.id)
        self.graph.add_anchor(finding.id, self.endpoint.id)
        anchors = self.graph.list_anchors(node_id=finding.id)
        self.assertEqual(len(anchors), 1)
        nodes = self.graph.nodes_for_asset(self.endpoint.id)
        self.assertEqual([n.id for n in nodes], [finding.id])
        with self.assertRaises(ValueError):
            self.graph.add_anchor(finding.id, "asset_inexistente")

    def test_activity_log(self):
        task = self._make_task()
        self.graph.log_activity(task.id, "intent_dispatched", detail={"n": 1})
        entries = self.graph.activity(task.id)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["kind"], "intent_dispatched")
        self.assertEqual(entries[0]["detail"], {"n": 1})
        self.assertEqual(entries[1]["kind"], "task_created")

    def test_scope_assets_and_coverage(self):
        task = self._make_task()
        scoped = self.graph.scope_assets(task.id)
        values = {a.value for a in scoped}
        self.assertIn("example.com", values)
        self.assertIn("https://example.com/login", values)
        self.assertNotIn("otro.net", values)
        self.assertEqual(self.graph.coverage(task.id)["scope_assets"], 2)
        self.graph.mark_covered(task.id, self.endpoint.id, status="covered")
        self.graph.mark_covered(task.id, self.endpoint.id, status="proven")
        report = self.graph.coverage(task.id)
        self.assertEqual(report["tracked"], 1)
        self.assertEqual(report["counts"]["proven"], 1)
        self.assertEqual(report["items"][0]["asset_id"], self.endpoint.id)
        with self.assertRaises(ValueError):
            self.graph.mark_covered(task.id, self.endpoint.id, status="bogus")

    def test_scope_assets_without_scope_returns_all_company_assets(self):
        task = self.graph.create_task("Sin scope", company_id=self.company.id)
        self.assertEqual(len(self.graph.scope_assets(task.id)), 3)

    def test_task_without_company_has_no_scope_assets(self):
        task = self.graph.create_task("Local")
        self.assertEqual(self.graph.scope_assets(task.id), [])


if __name__ == "__main__":
    unittest.main()
