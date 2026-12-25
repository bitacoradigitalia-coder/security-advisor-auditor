"""Tests del retest loop autonomo (Fase 6 ARTEX)."""

import sys
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.autoretest import RetestLoop
from scripts.engine.retester import Retester
from scripts.graph.db import GraphDB
from scripts.graph.exploration import ExplorationGraph


class RetestLoopBase(unittest.TestCase):
    def setUp(self):
        self.db = GraphDB(":memory:")
        self.graph = ExplorationGraph(self.db)
        self.company = self.graph.assets.add_company("Acme", handle="acme")
        self.endpoint = self.graph.assets.observe_asset(self.company.id, "endpoint", "https://api.example.com/login")
        self.task = self.graph.create_task("T", company_id=self.company.id, goal="G")
        self.finding = self.graph.add_node(
            self.task.id,
            "finding",
            {"name": "SQLi", "location": {}, "retest_status": "pending"},
        )
        self.graph.add_anchor(self.finding.id, self.endpoint.id)

    def tearDown(self):
        self.db.close()


class TestRetestLoop(RetestLoopBase):
    def test_pending_retests_count(self):
        loop = RetestLoop(self.graph, retester=Retester(self.graph, probe=lambda url: []))
        self.assertEqual(loop.pending_retests(self.task.id), 1)

    def test_continuous_stops_when_fixed(self):
        calls = {"n": 0}

        def probe(url):
            calls["n"] += 1
            if calls["n"] == 1:
                return [{"name": "SQLi", "location": {}}]
            return []

        loop = RetestLoop(self.graph, retester=Retester(self.graph, probe=probe))
        result = loop.run_continuous(self.task.id, interval=0, max_rounds=5)
        self.assertEqual(result["rounds"], 2)
        self.assertEqual(result["last"]["counts"]["fixed"], 1)
        self.assertEqual(self.graph.get_node(self.finding.id).content["retest_status"], "fixed")
        kinds = [entry["kind"] for entry in self.graph.activity(self.task.id)]
        self.assertEqual(kinds.count("autoretest_round"), 2)
        self.assertIn("autoretest_stopped", kinds)

    def test_continuous_respects_max_rounds(self):
        loop = RetestLoop(
            self.graph,
            retester=Retester(self.graph, probe=lambda url: [{"name": "SQLi", "location": {}}]),
        )
        result = loop.run_continuous(self.task.id, interval=0, max_rounds=3)
        self.assertEqual(result["rounds"], 3)
        self.assertEqual(result["last"]["counts"]["still_reproducible"], 1)

    def test_run_once_logs_round(self):
        loop = RetestLoop(self.graph, retester=Retester(self.graph, probe=lambda url: []))
        result = loop.run_once(self.task.id)
        self.assertEqual(result["counts"]["fixed"], 1)
        kinds = [entry["kind"] for entry in self.graph.activity(self.task.id)]
        self.assertIn("autoretest_round", kinds)


if __name__ == "__main__":
    unittest.main()
