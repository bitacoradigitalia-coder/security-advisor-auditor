"""
Tests del modulo GoAnalyzer (mejora A11).

Cubre: deteccion de vulnerabilidades comunes en Go (command injection,
SQL injection, TLS skip, hardcoded secrets, weak random, etc.) y que
el codigo seguro no genere falsos positivos.
"""

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
FIXTURES_DIR = str(Path(__file__).resolve().parent / "fixtures" / "go")
for p in (SCRIPTS_DIR, FIXTURES_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from static_analysis.go_analyzer import GoAnalyzer, GO_RULES


def has_rule(result, rule_id: str) -> bool:
    """Verifica si el result contiene un finding de la regla dada."""
    return any(f.id.startswith(rule_id + ":") for f in result.findings)


def count_rule(result, rule_id: str) -> int:
    """Conta findings de la regla dada."""
    return len([f for f in result.findings if f.id.startswith(rule_id + ":")])


class TestGoAnalyzer(unittest.TestCase):
    """GoAnalyzer: deteccion de vulnerabilidades en codigo Go."""

    def setUp(self):
        self.analyzer = GoAnalyzer()
        self.fixtures_dir = FIXTURES_DIR

    def test_analyzer_initializes(self):
        """El analyzer se inicializa correctamente."""
        self.assertEqual(self.analyzer.TOOL_NAME, "go_native")
        self.assertEqual(self.analyzer.LANGUAGE, "go")

    def test_has_go_rules(self):
        """El analyzer tiene reglas Go definidas."""
        self.assertGreater(len(GO_RULES), 0)
        rule_ids = [r.rule_id for r in GO_RULES]
        self.assertIn("GO001", rule_ids)
        self.assertIn("GO003", rule_ids)

    def test_detects_command_injection(self):
        """Detecta exec.Command con entrada de request."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable.go")
        self.assertTrue(has_rule(result, "GO001"))

    def test_detects_sql_injection(self):
        """Detecta query con concatenacion de strings."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable.go")
        self.assertTrue(has_rule(result, "GO003"))

    def test_detects_tls_skip_verify(self):
        """Detecta InsecureSkipVerify: true."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable.go")
        self.assertTrue(has_rule(result, "GO002"))

    def test_detects_hardcoded_password(self):
        """Detecta password hardcodeada."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable.go")
        self.assertTrue(has_rule(result, "GO005"))

    def test_detects_weak_random(self):
        """Detecta math/rand para seguridad."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable.go")
        self.assertTrue(has_rule(result, "GO008"))

    def test_safe_file_fewer_findings(self):
        """El archivo seguro tiene menos findings que el vulnerable."""
        vuln_result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable.go")
        safe_result = self.analyzer.analyze_file(f"{self.fixtures_dir}/safe.go")
        self.assertLess(len(safe_result.findings), len(vuln_result.findings))

    def test_safe_file_no_critical(self):
        """El archivo seguro no tiene findings criticos."""
        safe_result = self.analyzer.analyze_file(f"{self.fixtures_dir}/safe.go")
        critical = [f for f in safe_result.findings if f.severity == "critical"]
        self.assertEqual(len(critical), 0)

    def test_analyze_directory(self):
        """Analiza un directorio de archivos Go."""
        result = self.analyzer.analyze_directory(self.fixtures_dir)
        self.assertTrue(result.success)
        self.assertGreater(result.statistics.get("files_scanned", 0), 0)
        self.assertGreater(len(result.findings), 0)

    def test_nonexistent_file(self):
        """Archivo inexistente genera error."""
        result = self.analyzer.analyze_file("/ruta/inexistente.go")
        self.assertFalse(result.success)
        self.assertGreater(len(result.errors), 0)

    def test_non_go_file_ignored(self):
        """Archivos no-Go son ignorados."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/../openapi/secure_api.json")
        self.assertTrue(result.success)
        self.assertEqual(len(result.findings), 0)

    def test_result_to_dict(self):
        """ScanResult.to_dict tiene los campos esperados."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable.go")
        d = result.to_dict()
        for key in (
            "target",
            "tool",
            "language",
            "findings",
            "statistics",
            "errors",
            "success",
        ):
            self.assertIn(key, d)
        self.assertEqual(d["tool"], "go_native")
        self.assertEqual(d["language"], "go")


if __name__ == "__main__":
    unittest.main()
