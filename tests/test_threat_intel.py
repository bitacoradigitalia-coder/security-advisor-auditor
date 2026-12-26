"""
Tests del modulo ThreatIntel (CISA KEV integration).

Cubre: carga de catalogo KEV desde archivo, mapeo CVE->CWE,
priorizacion de findings segun KEV.
"""

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
FIXTURES_DIR = str(Path(__file__).resolve().parent / "fixtures" / "kev")
for p in (SCRIPTS_DIR, FIXTURES_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from core.threat_intel import ThreatIntel

KEV_FIXTURE = str(Path(FIXTURES_DIR) / "test_kev.json")


def make_finding(
    fid: str,
    cwe: str = "",
    category: str = "",
    severity: str = "high",
    title: str = "Test",
) -> dict:
    f = {"id": fid, "title": title, "severity": severity}
    if cwe:
        f["cwe"] = cwe
    if category:
        f["category"] = category
    return f


class TestThreatIntel(unittest.TestCase):
    """ThreatIntel: carga KEV y priorizacion."""

    def setUp(self):
        self.ti = ThreatIntel(kev_file=KEV_FIXTURE)

    def test_loads_kev_file(self):
        """Carga el catalogo KEV desde archivo."""
        self.assertEqual(len(self.ti.kev_entries), 3)

    def test_kev_entry_fields(self):
        """Las entradas KEV tienen los campos correctos."""
        entry = self.ti.get_kev_by_cve("CVE-2021-44228")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.vendor_project, "Apache")
        self.assertEqual(entry.product, "Log4j")
        self.assertTrue(entry.known_ransomware_campaign)
        self.assertEqual(entry.cwe, "CWE-502")

    def test_get_kev_by_cwe(self):
        """get_kev_by_cwe retorna entradas que matchean CWE."""
        entries = self.ti.get_kev_by_cwe("CWE-502")
        self.assertEqual(len(entries), 1)  # Solo CVE-2021-44228 en el fixture
        self.assertEqual(entries[0].cve_id, "CVE-2021-44228")

    def test_prioritize_kev_finding_higher_score(self):
        """Findings con CWE en KEV reciben score mayor."""
        findings = [
            make_finding("f1", cwe="CWE-502", severity="high"),  # Log4Shell en KEV
            make_finding("f2", cwe="CWE-999", severity="high"),  # CWE desconocido
        ]
        prioritized = self.ti.prioritize_findings(findings)
        self.assertEqual(len(prioritized), 2)
        # El primero debe ser el que matchea KEV (score mayor)
        self.assertTrue(prioritized[0].is_kev)
        self.assertFalse(prioritized[1].is_kev)
        self.assertGreater(prioritized[0].priority_score, prioritized[1].priority_score)

    def test_ransomware_increases_score(self):
        """CVEs con campana de ransomware reciben bonus de score."""
        findings = [make_finding("f1", cwe="CWE-502", severity="high")]
        prioritized = self.ti.prioritize_findings(findings)
        self.assertTrue(prioritized[0].is_kev)
        self.assertTrue(prioritized[0].ransomware)
        self.assertEqual(prioritized[0].priority_score, 90)  # 30 (high) + 40 (KEV) + 20 (ransomware)

    def test_derive_cwe_from_category(self):
        """Deriva CWE desde category cuando falta cwe."""
        findings = [make_finding("f1", category="sqli", severity="high")]
        prioritized = self.ti.prioritize_findings(findings)
        self.assertEqual(prioritized[0].cwe, "CWE-89")
        self.assertFalse(prioritized[0].is_kev)  # CWE-89 no esta en el fixture KEV

    def test_priority_ordering(self):
        """Los findings se ordenan por priority_score descendente."""
        findings = [
            make_finding("f1", cwe="CWE-999", severity="low"),
            make_finding("f2", cwe="CWE-502", severity="high"),
            make_finding("f3", cwe="CWE-998", severity="critical"),
        ]
        prioritized = self.ti.prioritize_findings(findings)
        scores = [p.priority_score for p in prioritized]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_get_stats(self):
        """get_stats retorna estadisticas correctas."""
        stats = self.ti.get_stats()
        self.assertEqual(stats["total_kev_entries"], 3)
        self.assertEqual(stats["with_cwe_mapping"], 3)
        self.assertEqual(stats["ransomware_count"], 1)

    def test_prioritized_finding_to_dict(self):
        """PrioritizedFinding.to_dict tiene todos los campos."""
        findings = [make_finding("f1", cwe="CWE-502")]
        prioritized = self.ti.prioritize_findings(findings)
        d = prioritized[0].to_dict()
        for key in (
            "finding_id",
            "title",
            "severity",
            "cwe",
            "is_kev",
            "kev_cve",
            "kev_name",
            "ransomware",
            "priority_score",
            "priority_reason",
        ):
            self.assertIn(key, d)

    def test_empty_kev(self):
        """ThreatIntel sin KEV carga funciona (todos sin match)."""
        ti = ThreatIntel()
        findings = [make_finding("f1", cwe="CWE-502", severity="high")]
        prioritized = ti.prioritize_findings(findings)
        self.assertFalse(prioritized[0].is_kev)
        self.assertEqual(prioritized[0].priority_score, 30)


if __name__ == "__main__":
    unittest.main()
