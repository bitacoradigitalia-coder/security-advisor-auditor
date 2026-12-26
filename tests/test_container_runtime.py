"""Tests del cycle de contenedores Docker (Fase 8 ARTEX)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.static_analysis.container_runtime import DockerRuntime, DockerRuntimeError


class FakeRunner:
    def __init__(self, routes=None, default=None):
        self.calls = []
        self.routes = routes or {}
        self.default = default or subprocess.CompletedProcess([], 0, "", "")

    def __call__(self, argv):
        self.calls.append(argv)
        for prefix, response in self.routes.items():
            if argv[1 : 1 + len(prefix)] == list(prefix):
                return response
        return self.default


def cp(code=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


def make_runtime(routes=None, default=None):
    runner = FakeRunner(routes, default)
    return DockerRuntime(runner=runner), runner


class TestAvailability(unittest.TestCase):
    def test_available_true(self):
        runtime, _ = make_runtime({("version",): cp(0, "27.0")})
        self.assertTrue(runtime.available())

    def test_available_false_on_error(self):
        runtime, _ = make_runtime({("version",): cp(1, stderr="cannot connect")})
        self.assertFalse(runtime.available())

    def test_available_false_on_empty_stdout(self):
        runtime, _ = make_runtime({("version",): cp(0, "")})
        self.assertFalse(runtime.available())


class TestBuildImage(unittest.TestCase):
    def test_build_with_task_labels(self):
        runtime, runner = make_runtime()
        tag = runtime.build_image("task-1", Path("/ctx"))
        self.assertEqual(tag, "saa-task-1:local")
        argv = runner.calls[0]
        self.assertEqual(argv[1], "build")
        self.assertIn("saa.task=task-1", argv)
        self.assertIn("saa.managed=true", argv)

    def test_build_failure_raises(self):
        runtime, _ = make_runtime({("build",): cp(1, stderr="boom")})
        with self.assertRaises(DockerRuntimeError):
            runtime.build_image("task-1", Path("/ctx"))


class TestRunContainer(unittest.TestCase):
    def test_defaults_network_none_and_labels(self):
        runtime, runner = make_runtime()
        name = runtime.run_container("task-1", "img:latest")
        self.assertTrue(name.startswith("saa-task-1-"))
        argv = runner.calls[0]
        self.assertEqual(argv[1], "run")
        self.assertIn("none", argv)
        self.assertIn("saa.task=task-1", argv)
        self.assertIn("saa.managed=true", argv)

    def test_rejects_public_ports(self):
        runtime, runner = make_runtime()
        for host in ("0.0.0.0", "::", "192.168.1.10"):
            with self.assertRaises(ValueError):
                runtime.run_container("task-1", "img", ports=[(host, 8080, 80)])
        self.assertEqual(runner.calls, [])

    def test_loopback_publish_allowed(self):
        runtime, runner = make_runtime()
        runtime.run_container("task-1", "img", ports=[("127.0.0.1", 8080, 80)])
        argv = runner.calls[0]
        self.assertIn("127.0.0.1:8080:80", argv)

    def test_managed_container_cleanup_on_error(self):
        runtime, runner = make_runtime()
        with self.assertRaisesRegex(RuntimeError, "boom"):
            with runtime.managed_container("task-1", "img") as name:
                raise RuntimeError("boom")
        self.assertTrue(any(call[1:4] == ["rm", "-f", name] for call in runner.calls))


class TestScanImage(unittest.TestCase):
    def test_root_and_secret_detected(self):
        inspect = json.dumps([{"Config": {"User": "", "Env": ["API_KEY=abc", "PATH=/usr/bin"]}}])
        runtime, _ = make_runtime({("image", "inspect"): cp(0, inspect)})
        result = runtime.scan_image("img")
        self.assertEqual(result.errors, [])
        rules = {finding.rule_id for finding in result.findings}
        self.assertIn("runs-as-root", rules)
        self.assertIn("hardcoded-secret", rules)

    def test_non_root_no_secret_clean(self):
        inspect = json.dumps([{"Config": {"User": "1000", "Env": ["PATH=/usr/bin"]}}])
        runtime, _ = make_runtime({("image", "inspect"): cp(0, inspect)})
        result = runtime.scan_image("img")
        self.assertEqual(result.findings, [])

    def test_inspect_error_controlled(self):
        runtime, _ = make_runtime({("image", "inspect"): cp(1, stderr="no such image")})
        result = runtime.scan_image("img")
        self.assertTrue(result.errors)
        self.assertEqual(result.findings, [])


_DAEMON = DockerRuntime().available()


@unittest.skipUnless(_DAEMON, "docker daemon no disponible")
class TestDockerIntegration(unittest.TestCase):
    def test_build_scan_cleanup_scratch(self):
        with tempfile.TemporaryDirectory() as tmp:
            context = Path(tmp)
            (context / "Dockerfile").write_text("FROM scratch\nLABEL saa.test=true\n", encoding="utf-8")
            runtime = DockerRuntime()
            tag = runtime.build_image("itest", context)
            try:
                result = runtime.scan_image(tag)
                self.assertEqual(result.errors, [])
                self.assertTrue(any(f.rule_id == "runs-as-root" for f in result.findings))
            finally:
                runtime.remove_image(tag)


if __name__ == "__main__":
    unittest.main()
