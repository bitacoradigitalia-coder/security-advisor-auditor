"""Tests del sandbox por tarea (Fase 6 ARTEX)."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.sandbox import TaskSandbox
from scripts.graph.db import GraphDB
from scripts.graph.exploration import ExplorationGraph

VULNERABLE_EXAMPLE = str(Path(__file__).resolve().parents[1] / "examples" / "vulnerable")


class SandboxBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "graph.db")
        with GraphDB(self.db_path) as db:
            graph = ExplorationGraph(db)
            self.company = graph.assets.add_company("Acme", handle="acme")
            self.task = graph.create_task(
                "T",
                company_id=self.company.id,
                goal="G",
                scope=[{"type": "root_domain", "value": "example.com"}],
            )
        self.sandbox = TaskSandbox(self.db_path)

    def tearDown(self):
        self.tmp.cleanup()


class TestWorkspace(SandboxBase):
    def test_workspace_per_task_isolated(self):
        ws1 = self.sandbox.workspace_for("task_a")
        ws2 = self.sandbox.workspace_for("task_b")
        self.assertTrue(ws1.is_dir())
        self.assertTrue(ws2.is_dir())
        self.assertNotEqual(ws1, ws2)
        self.assertEqual(ws1.parent, self.sandbox.workspace_root)


class TestDockerSpec(SandboxBase):
    def test_docker_unavailable_raises(self):
        with patch("scripts.engine.sandbox.shutil.which", return_value=None):
            self.assertFalse(TaskSandbox.docker_available())
            with self.assertRaises(RuntimeError):
                self.sandbox.docker_spec("task_a")

    def test_docker_spec_when_available(self):
        with patch("scripts.engine.sandbox.shutil.which", return_value="/usr/bin/docker"):
            spec = self.sandbox.docker_spec("task_a")
        self.assertEqual(spec["image"], "artex-worker:local")
        self.assertEqual(spec["network"], "none")
        self.assertTrue(spec["read_only_rootfs"])
        self.assertIn("task_a", spec["workspace"])


class TestEgress(SandboxBase):
    def test_egress_denies_out_of_scope(self):
        result = self.sandbox.execute(self.task, "active_scan", "https://evil.com/x")
        self.assertFalse(result.ok)
        self.assertIn("egreso denegado", result.error)

    def test_egress_allows_in_scope_url_validation(self):
        with self.assertRaises(Exception):
            self.sandbox.check_egress(self.task, "https://evil.com/x")
        self.sandbox.check_egress(self.task, "https://api.example.com/login")

    def test_execute_local_static_analysis(self):
        task = self.task
        task.scope = []
        result = self.sandbox.execute(task, "static_analysis", VULNERABLE_EXAMPLE)
        self.assertTrue(result.ok)
        self.assertGreater(len(result.findings), 0)


if __name__ == "__main__":
    unittest.main()
