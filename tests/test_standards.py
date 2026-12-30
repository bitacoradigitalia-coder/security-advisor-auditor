"""Tests del mapeo a OWASP SAMM / NIST CSF / CIS Controls (mejora A22)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.reporting.standards import (
    STANDARDS,
    controls_for_cwe,
    coverage_report,
    main,
    map_findings,
)

SAMPLE = [
    {"name": "SQLi", "cwe": "CWE-89", "severity": "high"},
    {"name": "XSS", "cwe": "CWE-79", "severity": "medium"},
    {"name": "Sin CWE", "severity": "low"},
]


class TestControlsForCwe(unittest.TestCase):
    def test_known_cwe_all_standards(self):
        for standard in STANDARDS:
            self.assertTrue(controls_for_cwe("CWE-89", standard), standard)

    def test_unknown_cwe_empty(self):
        for standard in STANDARDS:
            self.assertEqual(controls_for_cwe("CWE-9999", standard), [])

    def test_case_insensitive(self):
        self.assertEqual(controls_for_cwe("cwe-89", "nist_csf"), controls_for_cwe("CWE-89", "nist_csf"))

    def test_unknown_standard_raises(self):
        with self.assertRaises(ValueError):
            controls_for_cwe("CWE-89", "iso-27001")


class TestMapFindings(unittest.TestCase):
    def test_groups_by_standard_and_control(self):
        mapped = map_findings(SAMPLE)
        self.assertEqual(set(mapped), set(STANDARDS))
        self.assertTrue(mapped["owasp_samm"]["DB-02"])
        self.assertTrue(mapped["nist_csf"]["PR.PS-01"])
        self.assertTrue(mapped["cis_controls"]["16"])

    def test_findings_without_cwe_not_mapped(self):
        mapped = map_findings([{"name": "Sin CWE"}])
        for standard in STANDARDS:
            self.assertEqual(mapped[standard], {})


class TestCoverageReport(unittest.TestCase):
    def test_report_all_standards(self):
        report = coverage_report(SAMPLE)
        self.assertEqual(set(report), set(STANDARDS))
        self.assertEqual(report["nist_csf"]["total_findings"], 3)
        self.assertIn("Sin CWE", report["nist_csf"]["unmapped_findings"])
        self.assertGreater(report["owasp_samm"]["findings_mapped"], 0)

    def test_report_single_standard(self):
        report = coverage_report(SAMPLE, standard="cis_controls")
        self.assertIn("controls_addressed", report)
        self.assertNotIn("owasp_samm", report)

    def test_invalid_standard_raises(self):
        with self.assertRaises(ValueError):
            coverage_report(SAMPLE, standard="bad")


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.findings = self.dir / "findings.json"
        self.findings.write_text(json.dumps(SAMPLE), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_cli_json(self):
        import io
        import unittest.mock

        with unittest.mock.patch("sys.stdout", new=io.StringIO()) as stdout:
            code = main([str(self.findings), "--json"])
        self.assertEqual(code, 0)
        data = json.loads(stdout.getvalue())
        self.assertIn("owasp_samm", data)

    def test_cli_single_standard_text(self):
        import io
        import unittest.mock

        with unittest.mock.patch("sys.stdout", new=io.StringIO()) as stdout:
            code = main([str(self.findings), "--standard", "cis_controls"])
        self.assertEqual(code, 0)
        self.assertIn("cis_controls", stdout.getvalue())

    def test_cli_invalid_json(self):
        self.findings.write_text("no json", encoding="utf-8")
        code = main([str(self.findings), "--json"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
