"""Tests del TrafficStore (Fase 3 ARTEX)."""

import sys
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.graph.db import GraphDB
from scripts.traffic.store import MAX_BODY_CHARS, TrafficStore


class TestTrafficStore(unittest.TestCase):
    def setUp(self):
        self.db = GraphDB(":memory:")
        self.store = TrafficStore(self.db)

    def tearDown(self):
        self.db.close()

    def test_record_get_and_count(self):
        ex = self.store.record(
            task_id="task1",
            method="get",
            url="https://example.com/a",
            status_code=200,
            response_body="cuerpo",
        )
        self.assertEqual(ex.method, "GET")
        self.assertEqual(self.store.count("task1"), 1)
        fetched = self.store.get(ex.id)
        self.assertEqual(fetched.response_body, "cuerpo")
        self.assertEqual(self.store.get(9999), None)

    def test_list_filters_by_task_and_host(self):
        self.store.record("task1", "GET", "https://api.example.com/x")
        self.store.record("task1", "GET", "https://other.net/y")
        self.store.record("task2", "GET", "https://api.example.com/z")
        self.assertEqual(len(self.store.list(task_id="task1")), 2)
        self.assertEqual(len(self.store.list(host="example.com")), 2)
        self.assertEqual(len(self.store.list(task_id="task1", host="api.example.com")), 1)

    def test_bodies_are_truncated(self):
        ex = self.store.record("t", "POST", "https://x.com", request_body="a" * (MAX_BODY_CHARS + 10))
        self.assertEqual(len(ex.request_body), MAX_BODY_CHARS)

    def test_binary_bodies_become_text(self):
        ex = self.store.record("t", "POST", "https://x.com", request_body=b"\xff\xfe bin")
        self.assertIsInstance(ex.request_body, str)


if __name__ == "__main__":
    unittest.main()
