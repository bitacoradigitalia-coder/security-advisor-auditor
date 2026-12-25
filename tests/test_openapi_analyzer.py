"""
Tests del modulo OpenAPIAnalyzer.

Cubre: analisis de specs OpenAPI, deteccion de endpoints sin auth,
deteccion de endpoints sensibles expuestos, y schemes de seguridad debiles.
"""

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
FIXTURES_DIR = str(Path(__file__).resolve().parent / "fixtures" / "openapi")
for p in (SCRIPTS_DIR, FIXTURES_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from static_analysis.openapi_analyzer import (
    OpenAPIAnalyzer,
)


class TestOpenAPIAnalyzer(unittest.TestCase):
    """OpenAPIAnalyzer: analisis de specs."""

    def setUp(self):
        self.analyzer = OpenAPIAnalyzer()
        self.fixtures_dir = FIXTURES_DIR

    def test_analyzes_yaml_spec(self):
        """Analiza un spec YAML."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable_api.yaml")
        self.assertEqual(result.api_version, "3.0.0")
        self.assertEqual(result.info_title, "Test API")
        self.assertGreater(result.total_endpoints, 0)

    def test_analyzes_json_spec(self):
        """Analiza un spec JSON."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/secure_api.json")
        self.assertEqual(result.api_version, "3.0.0")
        self.assertEqual(result.info_title, "Secure API")

    def test_detects_endpoint_without_auth(self):
        """Detecta endpoints sin security definido."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable_api.yaml")
        no_auth = [f for f in result.findings if f.rule_id == "OAS-001"]
        self.assertGreater(len(no_auth), 0)
        self.assertGreater(result.endpoints_without_auth, 0)

    def test_detects_sensitive_endpoint_exposed(self):
        """Detecta endpoints sensibles (/admin, /debug) sin proteccion."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable_api.yaml")
        sensitive = [f for f in result.findings if f.rule_id == "OAS-002"]
        self.assertGreater(len(sensitive), 0)
        paths = [f.path for f in sensitive]
        self.assertTrue(any("/admin" in p or "/debug" in p for p in paths))

    def test_detects_weak_security_scheme(self):
        """Detecta schemes de seguridad debiles (basic, apiKey en query)."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable_api.yaml")
        # El fixture tiene basic_auth scheme
        basic_findings = [f for f in result.findings if f.rule_id == "OAS-003"]
        self.assertGreater(len(basic_findings), 0)

    def test_secure_api_fewer_findings(self):
        """API segura tiene menos findings que API vulnerable."""
        vuln_result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable_api.yaml")
        secure_result = self.analyzer.analyze_file(f"{self.fixtures_dir}/secure_api.json")
        self.assertLess(len(secure_result.findings), len(vuln_result.findings))

    def test_secure_api_global_security(self):
        """API con security global no marca endpoints como sin auth."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/secure_api.json")
        no_auth = [f for f in result.findings if f.rule_id == "OAS-001"]
        self.assertEqual(len(no_auth), 0)
        self.assertEqual(result.endpoints_without_auth, 0)

    def test_nonexistent_file(self):
        """Archivo inexistente genera error."""
        result = self.analyzer.analyze_file("/ruta/inexistente.yaml")
        self.assertGreater(len(result.errors), 0)

    def test_result_summary(self):
        """El resumen del resultado tiene contadores correctos."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable_api.yaml")
        d = result.to_dict()
        self.assertIn("summary", d)
        self.assertIn("total_findings", d["summary"])
        self.assertIn("total_endpoints", d["summary"])
        self.assertIn("endpoints_without_auth", d["summary"])

    def test_finding_to_dict(self):
        """OpenAPIFinding.to_dict tiene todos los campos."""
        result = self.analyzer.analyze_file(f"{self.fixtures_dir}/vulnerable_api.yaml")
        if result.findings:
            d = result.findings[0].to_dict()
            for key in (
                "rule_id",
                "name",
                "severity",
                "path",
                "method",
                "description",
                "location",
                "type",
            ):
                self.assertIn(key, d)

    def test_analyze_directory(self):
        """Analiza todos los specs en un directorio."""
        results = self.analyzer.analyze_directory(self.fixtures_dir)
        self.assertGreater(len(results), 0)

    def test_sensitive_path_patterns(self):
        """Los patrones de paths sensibles matchean correctamente."""
        from static_analysis.openapi_analyzer import SENSITIVE_PATH_PATTERNS
        import re

        test_paths = [
            "/admin/users",
            "/internal/api",
            "/debug/metrics",
            "/config/settings",
        ]
        for tp in test_paths:
            matched = any(re.search(p, tp, re.IGNORECASE) for p, _ in SENSITIVE_PATH_PATTERNS)
            self.assertTrue(matched, f"{tp} deberia matchear un patron sensible")


if __name__ == "__main__":
    unittest.main()
