"""
Tests del modulo StrideAnalyzer (mejora M20).

Cubre: deteccion de componentes desde manifiestos, generacion de
candidatos STRIDE, mapeo a checks disponibles, y reporte de brechas.
"""

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
FIXTURES_DIR = str(Path(__file__).resolve().parent / "fixtures" / "threat_model")
for p in (SCRIPTS_DIR, FIXTURES_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from threat_model.stride import StrideAnalyzer, STRIDE_HEURISTICS, CHECK_AVAILABILITY


class TestStrideAnalyzer(unittest.TestCase):
    """StrideAnalyzer: deteccion de componentes y generarion de amenazas."""

    def setUp(self):
        self.analyzer = StrideAnalyzer()
        self.fixture_dir = FIXTURES_DIR

    def test_detects_database_component(self):
        """Detecta componente database desde docker-compose y requirements."""
        result = self.analyzer.analyze_directory(self.fixture_dir)
        comp_types = [c.component_type for c in result.components]
        self.assertIn("database", comp_types)

    def test_detects_cache_component(self):
        """Detecta componente cache (redis)."""
        result = self.analyzer.analyze_directory(self.fixture_dir)
        comp_types = [c.component_type for c in result.components]
        self.assertIn("cache", comp_types)

    def test_detects_queue_component(self):
        """Detecta componente queue (rabbitmq/celery)."""
        result = self.analyzer.analyze_directory(self.fixture_dir)
        comp_types = [c.component_type for c in result.components]
        self.assertIn("queue", comp_types)

    def test_detects_storage_component(self):
        """Detecta componente storage (minio/boto3)."""
        result = self.analyzer.analyze_directory(self.fixture_dir)
        comp_types = [c.component_type for c in result.components]
        self.assertIn("storage", comp_types)

    def test_detects_container_component(self):
        """Detecta componente container desde Dockerfile."""
        result = self.analyzer.analyze_directory(self.fixture_dir)
        comp_types = [c.component_type for c in result.components]
        self.assertIn("container", comp_types)

    def test_generates_stride_threats(self):
        """Genera candidatos STRIDE para los componentes detectados."""
        result = self.analyzer.analyze_directory(self.fixture_dir)
        self.assertGreater(len(result.threats), 0)
        # Cada amenaza tiene stride, nombre, descripcion y check
        for threat in result.threats:
            self.assertIn(threat.stride, ["S", "T", "R", "I", "D", "E"])
            self.assertTrue(threat.name)
            self.assertTrue(threat.description)
            self.assertTrue(threat.check)

    def test_separates_covered_and_gaps(self):
        """Separa amenazas cubiertas de brechas (sin check)."""
        result = self.analyzer.analyze_directory(self.fixture_dir)
        total = len(result.covered) + len(result.gaps)
        self.assertEqual(total, len(result.threats))
        # Debe haber al menos algunas brechas (checks no disponibles)
        self.assertGreater(len(result.gaps), 0)

    def test_covered_threats_have_check_info(self):
        """Las amenazas cubiertas tienen modulo y rules del check."""
        result = self.analyzer.analyze_directory(self.fixture_dir)
        for threat in result.covered:
            self.assertTrue(threat.check_available)
            self.assertTrue(threat.check_module)
            self.assertNotEqual(threat.check_module, "none")

    def test_gaps_have_limitation_documented(self):
        """Las brechas generan limitaciones documentadas."""
        result = self.analyzer.analyze_directory(self.fixture_dir)
        if result.gaps:
            self.assertGreater(len(result.limitations), 0)

    def test_summary_counts(self):
        """El resumen tiene contadores correctos."""
        result = self.analyzer.analyze_directory(self.fixture_dir)
        summary = result.to_dict()["summary"]
        self.assertEqual(summary["total_components"], len(result.components))
        self.assertEqual(summary["total_threats"], len(result.threats))
        self.assertEqual(summary["covered"], len(result.covered))
        self.assertEqual(summary["gaps"], len(result.gaps))

    def test_nonexistent_directory(self):
        """Directorio inexistente genera limitacion."""
        result = self.analyzer.analyze_directory("/ruta/inexistente")
        self.assertEqual(len(result.components), 0)
        self.assertGreater(len(result.limitations), 0)

    def test_stride_legend(self):
        """La legenda STRIDE tiene las 6 categorias."""
        legend = self.analyzer.get_stride_legend()
        self.assertEqual(len(legend), 6)
        for key in ["S", "T", "R", "I", "D", "E"]:
            self.assertIn(key, legend)


class TestStrideHeuristics(unittest.TestCase):
    """Tabla de heuristicas STRIDE."""

    def test_all_component_types_have_heuristics(self):
        """Todos los tipos de componente tienen heuristicas."""
        expected_types = [
            "database",
            "cache",
            "queue",
            "storage",
            "api",
            "frontend",
            "auth",
            "cicd",
            "container",
        ]
        for comp_type in expected_types:
            self.assertIn(comp_type, STRIDE_HEURISTICS)
            self.assertGreater(len(STRIDE_HEURISTICS[comp_type]), 0)

    def test_all_checks_have_availability(self):
        """Todos los checks referenciados tienen entrada en CHECK_AVAILABILITY."""
        for comp_type, heuristics in STRIDE_HEURISTICS.items():
            for h in heuristics:
                self.assertIn(
                    h["check"],
                    CHECK_AVAILABILITY,
                    f"Check '{h['check']}' no está en CHECK_AVAILABILITY",
                )

    def test_heuristic_structure(self):
        """Cada heuristica tiene los campos requeridos."""
        for comp_type, heuristics in STRIDE_HEURISTICS.items():
            for h in heuristics:
                self.assertIn("stride", h)
                self.assertIn("name", h)
                self.assertIn("description", h)
                self.assertIn("check", h)
                self.assertIn("check_source", h)
                self.assertIn(h["stride"], ["S", "T", "R", "I", "D", "E"])


if __name__ == "__main__":
    unittest.main()
