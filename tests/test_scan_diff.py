"""
Tests del modulo ScanDiffer.

Cubre: comparacion de escaneos, deteccion de findings nuevos, cerrados
y persistentes, y resumen por severidad.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from core.scan_diff import ScanDiffer


def make_audit(findings: list) -> dict:
    """Crea un dict de audit de prueba."""
    return {
        "schema_version": "2.0",
        "findings": findings,
    }


def make_finding(
    fid: str,
    title: str = "Test",
    severity: str = "high",
    file: str = "test.py",
    line: int = 1,
    cwe: str = "CWE-89",
) -> dict:
    return {
        "id": fid,
        "title": title,
        "severity": severity,
        "cwe": cwe,
        "location": {"file": file, "line_start": line, "line_end": line},
    }


class TestScanDiffer(unittest.TestCase):
    """ScanDiffer: comparacion de escaneos."""

    def setUp(self):
        self.differ = ScanDiffer()

    def test_all_new_findings(self):
        """Todos los findings son nuevos si el viejo esta vacio."""
        old = make_audit([])
        new = make_audit([make_finding("SAA-1"), make_finding("SAA-2")])
        result = self.differ.compare_data(old, new)
        self.assertEqual(len(result.new_findings), 2)
        self.assertEqual(len(result.closed_findings), 0)
        self.assertEqual(len(result.persistent_findings), 0)

    def test_all_closed_findings(self):
        """Todos los findings son cerrados si el nuevo esta vacio."""
        old = make_audit([make_finding("SAA-1"), make_finding("SAA-2")])
        new = make_audit([])
        result = self.differ.compare_data(old, new)
        self.assertEqual(len(result.new_findings), 0)
        self.assertEqual(len(result.closed_findings), 2)
        self.assertEqual(len(result.persistent_findings), 0)

    def test_persistent_findings(self):
        """Findings en ambos escaneos son persistentes."""
        old = make_audit([make_finding("SAA-1"), make_finding("SAA-2")])
        new = make_audit([make_finding("SAA-1"), make_finding("SAA-2")])
        result = self.differ.compare_data(old, new)
        self.assertEqual(len(result.new_findings), 0)
        self.assertEqual(len(result.closed_findings), 0)
        self.assertEqual(len(result.persistent_findings), 2)

    def test_mixed_changes(self):
        """Cambios mixtos: nuevo + cerrado + persistente."""
        old = make_audit([make_finding("SAA-1"), make_finding("SAA-2")])
        new = make_audit([make_finding("SAA-2"), make_finding("SAA-3")])
        result = self.differ.compare_data(old, new)
        self.assertEqual(len(result.new_findings), 1)  # SAA-3
        self.assertEqual(len(result.closed_findings), 1)  # SAA-1
        self.assertEqual(len(result.persistent_findings), 1)  # SAA-2
        self.assertEqual(result.new_findings[0].finding_id, "SAA-3")
        self.assertEqual(result.closed_findings[0].finding_id, "SAA-1")
        self.assertEqual(result.persistent_findings[0].finding_id, "SAA-2")

    def test_summary_counts(self):
        """El resumen tiene contadores correctos."""
        old = make_audit([make_finding("SAA-1", severity="high")])
        new = make_audit(
            [
                make_finding("SAA-1", severity="high"),
                make_finding("SAA-2", severity="critical"),
                make_finding("SAA-3", severity="low"),
            ]
        )
        result = self.differ.compare_data(old, new)
        d = result.to_dict()
        self.assertEqual(d["summary"]["total_new"], 2)
        self.assertEqual(d["summary"]["total_closed"], 0)
        self.assertEqual(d["summary"]["total_persistent"], 1)
        self.assertEqual(d["summary"]["new_by_severity"].get("critical"), 1)
        self.assertEqual(d["summary"]["new_by_severity"].get("low"), 1)

    def test_compare_files(self):
        """compare() funciona con archivos JSON."""
        old_data = make_audit([make_finding("SAA-1")])
        new_data = make_audit([make_finding("SAA-1"), make_finding("SAA-2")])

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            old_path = f.name
            json.dump(old_data, f)
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            new_path = f.name
            json.dump(new_data, f)

        try:
            result = self.differ.compare(old_path, new_path)
            self.assertEqual(len(result.new_findings), 1)
            self.assertEqual(len(result.persistent_findings), 1)
            self.assertEqual(result.old_file, old_path)
            self.assertEqual(result.new_file, new_path)
        finally:
            Path(old_path).unlink()
            Path(new_path).unlink()

    def test_finding_without_id(self):
        """Findings sin ID usan file:line:cwe como clave."""
        old = make_audit(
            [
                {
                    "title": "Test",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "location": {"file": "a.py", "line_start": 10, "line_end": 10},
                }
            ]
        )
        new = make_audit(
            [
                {
                    "title": "Test",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "location": {"file": "a.py", "line_start": 10, "line_end": 10},
                }
            ]
        )
        result = self.differ.compare_data(old, new)
        self.assertEqual(len(result.persistent_findings), 1)

    def test_diff_entry_to_dict(self):
        """DiffEntry.to_dict tiene todos los campos."""
        from core.scan_diff import DiffEntry

        entry = DiffEntry(
            finding_id="SAA-1",
            status="new",
            title="Test",
            severity="high",
            file="a.py",
            line=10,
            cwe="CWE-89",
        )
        d = entry.to_dict()
        for key in ("finding_id", "status", "title", "severity", "file", "line", "cwe"):
            self.assertIn(key, d)


if __name__ == "__main__":
    unittest.main()
