"""Tests de los adaptadores de tooling avanzado (Fase 9 ARTEX)."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.core.scope_manager import ScopeConfig, ScopeManager
from scripts.pentesting.advanced import ADVANCED_TOOLS
from scripts.pentesting.advanced.android import AndroidAdapter, parse_manifest_xmltree
from scripts.pentesting.advanced.ghidra import GhidraAdapter, parse_ghidra_output
from scripts.pentesting.advanced.iot import IotAdapter
from scripts.pentesting.advanced.oast import OastAdapter
from scripts.pentesting.advanced.repeater import RepeaterAdapter

MANIFEST_SAMPLE = """E: manifest
E: activity
A: android:exported(0x01010010)="true"
E: service
A: android:exported(0x01010010)="false"
"""


def make_scope(*domains):
    config = ScopeConfig()
    config.allowed_domains = sorted(domains)
    return ScopeManager(config)


def cp(code=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class FakeResponse:
    def __init__(self, status_code=200, content=b"", json_data=None):
        self.status_code = status_code
        self.content = content
        self._json = json_data or {}

    def json(self):
        return self._json


class FakeOpener:
    def __init__(self, routes=None, default=None):
        self.calls = []
        self.routes = routes or {}
        self.default = default or FakeResponse(404)

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        for prefix, response in self.routes.items():
            if url.startswith(prefix):
                return response
        return self.default


class TestRegistry(unittest.TestCase):
    def test_five_adapters(self):
        self.assertEqual(set(ADVANCED_TOOLS), {"ghidra", "oast", "repeater", "android", "iot"})


class TestScopeEnforcement(unittest.TestCase):
    def test_out_of_scope_rejected(self):
        scope = make_scope("example.com")
        result = RepeaterAdapter().run("http://evil.com/", scope)
        self.assertFalse(result.ok)
        self.assertIn("scope", result.error)

    def test_unavailable_binary_reported(self):
        with mock.patch("scripts.pentesting.advanced.base.shutil.which", return_value=None):
            result = GhidraAdapter().run("/bin/vulnerable", make_scope("example.com"))
        self.assertFalse(result.ok)
        self.assertIn("no disponible", result.error)


class TestGhidra(unittest.TestCase):
    def test_parse_vuln_lines(self):
        findings = parse_ghidra_output("INFO: ok\nVULN|high|Buffer overflow|detalle\notra linea\n")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["name"], "Buffer overflow")
        self.assertEqual(findings[0]["severity"], "high")

    def test_parse_vuln_lines_con_prefijo_ghidra(self):
        output = "INFO  SaaVulnScript.java> VULN|high|Llamada a funcion insegura: strcpy|00101173\n"
        findings = parse_ghidra_output(output)
        self.assertEqual(len(findings), 1)
        self.assertIn("strcpy", findings[0]["name"])
        self.assertEqual(findings[0]["severity"], "high")

    def test_run_with_mocked_binary(self):
        runner = mock.Mock(return_value=cp(0, "INFO: ok\nVULN|medium|Stack overflow|detalle\n"))
        adapter = GhidraAdapter(runner=runner)
        with mock.patch("scripts.pentesting.advanced.base.shutil.which", return_value="/usr/bin/analyzeHeadless"):
            result = adapter.run("/bin/vulnerable")
        self.assertTrue(result.ok)
        self.assertEqual(result.findings[0]["name"], "Stack overflow")
        self.assertEqual(result.facts[0]["kind"], "ghidra_analyzed")

    def test_binary_failure_controlled(self):
        runner = mock.Mock(return_value=cp(1, stderr="cannot import"))
        adapter = GhidraAdapter(runner=runner)
        with mock.patch("scripts.pentesting.advanced.base.shutil.which", return_value="/usr/bin/analyzeHeadless"):
            result = adapter.run("/bin/vulnerable")
        self.assertFalse(result.ok)
        self.assertIn("cannot import", result.error)


class TestOast(unittest.TestCase):
    def test_trigger_and_interactions(self):
        opener = FakeOpener(
            {"https://oast.example": FakeResponse(200, json_data={"interactions": [{"name": "DNS lookup"}]})}
        )
        adapter = OastAdapter(oast_url="https://oast.example", opener=opener)
        result = adapter.run("http://example.com/")
        self.assertTrue(result.ok)
        self.assertEqual(result.findings[0]["name"], "DNS lookup")
        trigger_url, trigger_kwargs = opener.calls[0]
        self.assertEqual(trigger_url, "http://example.com/")
        self.assertIn("X-OAST-Token", trigger_kwargs["headers"])
        self.assertTrue(opener.calls[1][0].startswith("https://oast.example/api/interactions"))

    def test_without_oast_server_only_trigger(self):
        opener = FakeOpener()
        adapter = OastAdapter(oast_url="", opener=opener)
        result = adapter.run("http://example.com/")
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, [])
        self.assertEqual(len(opener.calls), 1)
        self.assertFalse(result.facts[0]["oast_configured"])

    def test_scope_rejection_skips_trigger(self):
        opener = FakeOpener()
        adapter = OastAdapter(oast_url="", opener=opener)
        result = adapter.run("http://evil.com/", make_scope("example.com"))
        self.assertFalse(result.ok)
        self.assertEqual(opener.calls, [])


class TestRepeater(unittest.TestCase):
    def test_replay_through_scope(self):
        scope = make_scope("example.com")
        with mock.patch.object(scope, "request", return_value=FakeResponse(200, b"ok")) as request_mock:
            result = RepeaterAdapter().replay("http://example.com/x", scope, method="POST", body="a=1")
        self.assertTrue(result.ok)
        self.assertEqual(result.facts[0]["status"], 200)
        self.assertEqual(request_mock.call_args[0][0], "POST")

    def test_requires_scope(self):
        result = RepeaterAdapter().replay("http://example.com/", None)
        self.assertFalse(result.ok)
        self.assertIn("ScopeManager", result.error)


class TestAndroid(unittest.TestCase):
    def test_parse_exported_components(self):
        findings = parse_manifest_xmltree(MANIFEST_SAMPLE)
        self.assertEqual(len(findings), 1)
        self.assertIn("activity", findings[0]["name"])

    def test_run_with_mocked_aapt(self):
        runner = mock.Mock(return_value=cp(0, MANIFEST_SAMPLE))
        adapter = AndroidAdapter(runner=runner)
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "app.apk"
            apk.write_bytes(b"PK\x03\x04")
            with mock.patch("scripts.pentesting.advanced.base.shutil.which", return_value="/usr/bin/aapt"):
                result = adapter.run(str(apk))
        self.assertTrue(result.ok)
        self.assertEqual(len(result.findings), 1)

    def test_missing_apk(self):
        adapter = AndroidAdapter(runner=mock.Mock())
        with mock.patch("scripts.pentesting.advanced.base.shutil.which", return_value="/usr/bin/aapt"):
            result = adapter.run("/no/existe.apk")
        self.assertFalse(result.ok)
        self.assertIn("APK no encontrado", result.error)


class TestIot(unittest.TestCase):
    def test_fingerprint_and_credentials(self):
        class IotOpener:
            def __init__(self):
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append((url, kwargs))
                if kwargs.get("auth") == ("admin", "admin"):
                    return FakeResponse(200)
                if url == "http://iot.example/status":
                    return FakeResponse(200)
                return FakeResponse(404)

        opener = IotOpener()
        adapter = IotAdapter(opener=opener, credentials=[("admin", "admin")])
        result = adapter.run("http://iot.example")
        self.assertTrue(result.ok)
        self.assertEqual(result.facts[0]["endpoints"], ["/status"])
        self.assertEqual(result.findings[0]["severity"], "critical")

    def test_no_credentials_no_findings(self):
        opener = FakeOpener({"http://iot.example/status": FakeResponse(200)})
        adapter = IotAdapter(opener=opener)
        result = adapter.run("http://iot.example")
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.facts[0]["endpoints"], ["/status"])


if __name__ == "__main__":
    unittest.main()
