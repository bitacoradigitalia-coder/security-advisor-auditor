"""Tests del pool multi-LLM (Fase 6 ARTEX)."""

import sys
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.llm import LLMError
from scripts.engine.llmpool import LLMPool


class FakeClient:
    def __init__(self, name, fail=False):
        self.name = name
        self.fail = fail
        self.calls = 0

    def generate(self, prompt):
        self.calls += 1
        if self.fail:
            raise LLMError(f"{self.name} caido")
        return f"{self.name}:{prompt}"


class TestLLMPool(unittest.TestCase):
    def test_rotation_round_robin(self):
        pool = LLMPool([("a", FakeClient("a")), ("b", FakeClient("b"))])
        self.assertEqual(pool.generate("x"), "a:x")
        self.assertEqual(pool.generate("x"), "b:x")
        self.assertEqual(pool.generate("x"), "a:x")

    def test_failover_marks_unhealthy(self):
        bad = FakeClient("bad", fail=True)
        good = FakeClient("good")
        pool = LLMPool([("bad", bad), ("good", good)])
        self.assertEqual(pool.generate("x"), "good:x")
        self.assertFalse(pool.is_healthy("bad"))
        self.assertTrue(pool.is_healthy("good"))

    def test_all_down_raises(self):
        pool = LLMPool([("a", FakeClient("a", fail=True))])
        with self.assertRaises(LLMError):
            pool.generate("x")

    def test_check_health_recovers_provider(self):
        flaky = FakeClient("flaky", fail=True)
        pool = LLMPool([("flaky", flaky), ("good", FakeClient("good"))])
        pool.generate("x")
        self.assertFalse(pool.is_healthy("flaky"))
        flaky.fail = False
        health = pool.check_health()
        self.assertTrue(health["flaky"])
        self.assertEqual(pool.generate("x"), "flaky:x")

    def test_requires_providers(self):
        with self.assertRaises(ValueError):
            LLMPool([])


if __name__ == "__main__":
    unittest.main()
