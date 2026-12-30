"""Tests del Planner heuristico y con LLM (Fase 2 ARTEX)."""

import sys
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.llm import LLMError
from scripts.engine.planner import Planner
from scripts.graph.db import GraphDB
from scripts.graph.exploration import ExplorationGraph


class FakeLLM:
    def __init__(self, response: str) -> None:
        self.response = response
        self.prompts: list[str] = []

    def generate(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.response


class PlannerBase(unittest.TestCase):
    def setUp(self):
        self.db = GraphDB(":memory:")
        self.graph = ExplorationGraph(self.db)
        self.company = self.graph.assets.add_company("Acme", handle="acme")
        self.endpoint = self.graph.assets.observe_asset(self.company.id, "endpoint", "https://api.example.com/login")
        self.app = self.graph.assets.observe_asset(self.company.id, "app", "/tmp/repo")
        self.task = self.graph.create_task("Pentest", company_id=self.company.id, goal="Audit")

    def tearDown(self):
        self.db.close()


class TestHeuristicPlanner(PlannerBase):
    def test_dispatches_intents_for_pending_assets(self):
        planner = Planner(self.graph)
        dispatched = planner.plan(self.task.id)
        self.assertEqual(len(dispatched), 2)
        intents = self.graph.list_nodes(self.task.id, type="intent")
        self.assertEqual(len(intents), 2)
        tools = {node.content["tool"] for node in intents}
        self.assertEqual(tools, {"active_scan", "static_analysis"})
        goal = self.graph.list_nodes(self.task.id, type="goal")[0]
        edges = self.graph.get_edges(self.task.id, source_id=goal.id)
        self.assertEqual(len(edges), 2)
        for node in intents:
            self.assertEqual(len(self.graph.list_anchors(node_id=node.id)), 1)

    def test_no_duplicates_on_second_plan(self):
        planner = Planner(self.graph)
        planner.plan(self.task.id)
        self.assertEqual(planner.plan(self.task.id), [])

    def test_limit_respected(self):
        planner = Planner(self.graph)
        self.assertEqual(len(planner.plan(self.task.id, limit=1)), 1)

    def test_pending_assets(self):
        planner = Planner(self.graph)
        self.assertEqual(len(planner.pending_assets(self.task.id)), 2)


class TestLLMPlanner(PlannerBase):
    def test_llm_intents_validated(self):
        response = (
            '[{"description": "Probar login", "tool": "active_scan", '
            '"target": "https://api.example.com/login", "asset_id": "' + self.endpoint.id + '"}]'
        )
        planner = Planner(self.graph, llm=FakeLLM(response))
        dispatched = planner.plan(self.task.id)
        self.assertEqual(len(dispatched), 1)
        self.assertEqual(dispatched[0].content["tool"], "active_scan")

    def test_llm_invalid_tool_raises(self):
        response = '[{"tool": "hack", "asset_id": "' + self.endpoint.id + '"}]'
        planner = Planner(self.graph, llm=FakeLLM(response))
        with self.assertRaises(LLMError):
            planner.plan(self.task.id)

    def test_llm_invalid_asset_raises(self):
        response = '[{"tool": "active_scan", "asset_id": "asset_falso"}]'
        planner = Planner(self.graph, llm=FakeLLM(response))
        with self.assertRaises(LLMError):
            planner.plan(self.task.id)

    def test_llm_without_array_raises(self):
        planner = Planner(self.graph, llm=FakeLLM("no json here"))
        with self.assertRaises(LLMError):
            planner.plan(self.task.id)


if __name__ == "__main__":
    unittest.main()
