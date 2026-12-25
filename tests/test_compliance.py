"""
Tests del modulo ComplianceReporter.

Cubre: mapeo CWE a controles de cumplimiento, generacion de reportes
por estandar, y lista de estandares.
"""

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from reporting.compliance import (
    ComplianceReporter,
    COMPLIANCE_MAPPING,
    STANDARD_INFO,
)


def make_finding(fid: str, cwe: str = "CWE-89", title: str = "Test", severity: str = "high") -> dict:
    return {"id": fid, "cwe": cwe, "title": title, "severity": severity}


class TestComplianceReporter(unittest.TestCase):
    """ComplianceReporter: mapeo y generacion de reportes."""

    def setUp(self):
        self.reporter = ComplianceReporter()

    def test_generate_pci_dss_report(self):
        """Genera reporte PCI-DSS con findings mapeados."""
        findings = [
            make_finding("f1", "CWE-89"),  # SQLi -> PCI 6.2.4, 6.5.1
            make_finding("f2", "CWE-79"),  # XSS -> PCI 6.2.4, 6.5.1
            make_finding("f3", "CWE-639"),  # IDOR -> PCI 7.2.1, 7.2.5
        ]
        report = self.reporter.generate_report(findings, "pci-dss")
        self.assertEqual(report.standard, "pci-dss")
        self.assertEqual(report.total_findings, 3)
        self.assertEqual(report.mapped_findings, 3)
        self.assertGreater(len(report.controls_covered), 0)
        self.assertIn("6.2.4", report.controls_covered)

    def test_generate_hipaa_report(self):
        """Genera reporte HIPAA."""
        findings = [make_finding("f1", "CWE-798")]  # Hardcoded creds -> HIPAA 164.312(a)(2)
        report = self.reporter.generate_report(findings, "hipaa")
        self.assertEqual(report.standard, "hipaa")
        self.assertEqual(report.mapped_findings, 1)
        self.assertIn("164.312(a)(2)", report.controls_covered)

    def test_generate_gdpr_report(self):
        """Genera reporte GDPR."""
        findings = [make_finding("f1", "CWE-200")]  # Info exposure -> GDPR Art. 32
        report = self.reporter.generate_report(findings, "gdpr")
        self.assertEqual(report.standard, "gdpr")
        self.assertEqual(report.mapped_findings, 1)
        self.assertIn("Art. 32", report.controls_covered)

    def test_generate_soc2_report(self):
        """Genera reporte SOC2."""
        findings = [make_finding("f1", "CWE-89")]
        report = self.reporter.generate_report(findings, "soc2")
        self.assertEqual(report.standard, "soc2")
        self.assertEqual(report.mapped_findings, 1)
        self.assertIn("CC6.1", report.controls_covered)

    def test_unmapped_findings(self):
        """Findings sin CWE conocido cuentan como unmapped."""
        findings = [
            make_finding("f1", "CWE-89"),
            make_finding("f2", "CWE-999999"),  # CWE desconocido
            {"id": "f3", "title": "Sin CWE"},  # sin cwe
        ]
        report = self.reporter.generate_report(findings, "pci-dss")
        self.assertEqual(report.total_findings, 3)
        self.assertEqual(report.mapped_findings, 1)
        self.assertEqual(report.unmapped_findings, 2)

    def test_generate_all_standards(self):
        """generate_all_standards genera reportes para todos."""
        findings = [make_finding("f1", "CWE-89")]
        reports = self.reporter.generate_all_standards(findings)
        self.assertEqual(len(reports), 4)  # pci-dss, hipaa, gdpr, soc2
        for std, report in reports.items():
            self.assertEqual(report.standard, std)
            self.assertEqual(report.mapped_findings, 1)

    def test_list_standards(self):
        """list_standards retorna todos los estandares."""
        standards = self.reporter.list_standards()
        self.assertEqual(len(standards), 4)
        ids = [s["id"] for s in standards]
        self.assertIn("pci-dss", ids)
        self.assertIn("hipaa", ids)
        self.assertIn("gdpr", ids)
        self.assertIn("soc2", ids)

    def test_invalid_standard_defaults_to_pci(self):
        """Estandar invalido hace fallback a pci-dss."""
        findings = [make_finding("f1", "CWE-89")]
        report = self.reporter.generate_report(findings, "invalid-standard")
        self.assertEqual(report.standard, "pci-dss")

    def test_report_to_dict(self):
        """ComplianceReport.to_dict tiene todos los campos."""
        findings = [make_finding("f1", "CWE-89")]
        report = self.reporter.generate_report(findings, "pci-dss")
        d = report.to_dict()
        for key in (
            "standard",
            "standard_name",
            "total_findings",
            "mapped_findings",
            "unmapped_findings",
            "controls_covered",
            "findings",
            "timestamp",
        ):
            self.assertIn(key, d)

    def test_compliance_mapping_structure(self):
        """COMPLIANCE_MAPPING tiene estructura válida."""
        for cwe, mapping in COMPLIANCE_MAPPING.items():
            self.assertTrue(cwe.startswith("CWE-"))
            for std, controls in mapping.items():
                self.assertIn(std, STANDARD_INFO)
                self.assertIsInstance(controls, list)
                self.assertGreater(len(controls), 0)

    def test_all_cwes_have_all_standards(self):
        """Todos los CWE mapean a los 4 estandares."""
        for cwe, mapping in COMPLIANCE_MAPPING.items():
            for std in ["pci-dss", "hipaa", "gdpr", "soc2"]:
                self.assertIn(std, mapping, f"{cwe} no mapea a {std}")


if __name__ == "__main__":
    unittest.main()
