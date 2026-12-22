"""
Tests del modulo OwaspMapper (mejora M17).

Cubre: carga del mapping, enriquecimiento de findings con campos
owasp_category y asvs_references, y resumen de coverage.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from core.owasp_mapper import OwaspMapper
from static_analysis.base_analyzer import Finding


class TestOwaspMapper(unittest.TestCase):
    """OwaspMapper: carga, mapeo y enriquecimiento."""

    def setUp(self):
        self.mapper = OwaspMapper()
    
    def test_mapping_file_loads(self):
        """El archivo de mapping se carga correctamente."""
        self.assertIsNotNone(self.mapper._mapping_data)
        self.assertIn('cwe_mapping', self.mapper._mapping_data)
        self.assertIn('owasp_top10', self.mapper._mapping_data)
        self.assertIn('asvs_chapters', self.mapper._mapping_data)
    
    def test_map_cwe_sqli(self):
        """CWE-89 (SQLi) mapea a A03 y ASVS V5."""
        result = self.mapper.map_cwe("CWE-89")
        self.assertIsNotNone(result)
        self.assertIn("A03", result['owasp'])
        self.assertTrue(any(ref.startswith("V5") for ref in result['asvs']))
    
    def test_map_cwe_xss(self):
        """CWE-79 (XSS) mapea a A03."""
        result = self.mapper.map_cwe("CWE-79")
        self.assertIsNotNone(result)
        self.assertIn("A03", result['owasp'])
    
    def test_map_cwe_idor(self):
        """CWE-639 (IDOR) mapea a A01 (Broken Access Control)."""
        result = self.mapper.map_cwe("CWE-639")
        self.assertIsNotNone(result)
        self.assertIn("A01", result['owasp'])
    
    def test_map_cwe_ssrf(self):
        """CWE-918 (SSRF) mapea a A10."""
        result = self.mapper.map_cwe("CWE-918")
        self.assertIsNotNone(result)
        self.assertIn("A10", result['owasp'])
    
    def test_map_unknown_cwe(self):
        """CWE desconocido retorna None."""
        result = self.mapper.map_cwe("CWE-999999")
        self.assertIsNone(result)
    
    def test_get_owasp_category(self):
        """get_owasp_category retorna lista de categorias."""
        cats = self.mapper.get_owasp_category("CWE-89")
        self.assertIsInstance(cats, list)
        self.assertIn("A03", cats)
    
    def test_get_asvs_references(self):
        """get_asvs_references retorna lista de referencias."""
        refs = self.mapper.get_asvs_references("CWE-89")
        self.assertIsInstance(refs, list)
        self.assertGreater(len(refs), 0)
    
    def test_get_owasp_name(self):
        """get_owasp_name retorna nombre de categoria."""
        name = self.mapper.get_owasp_name("A03")
        self.assertEqual(name, "Injection")
    
    def test_enrich_finding_adds_fields(self):
        """enrich_finding agrega owasp_category y asvs_references."""
        finding = {'id': 'test-1', 'cwe': 'CWE-89', 'title': 'SQL Injection'}
        enriched = self.mapper.enrich_finding(finding)
        self.assertIn('owasp_category', enriched)
        self.assertIn('asvs_references', enriched)
        self.assertIn("A03", enriched['owasp_category'])
    
    def test_enrich_finding_preserves_existing(self):
        """enrich_finding no sobrescribe campos existentes."""
        finding = {
            'id': 'test-1',
            'cwe': 'CWE-89',
            'owasp_category': ['CUSTOM'],
        }
        enriched = self.mapper.enrich_finding(finding)
        self.assertEqual(enriched['owasp_category'], ['CUSTOM'])
    
    def test_enrich_finding_no_cwe(self):
        """Finding sin CWE no se modifica."""
        finding = {'id': 'test-1', 'title': 'No CWE'}
        enriched = self.mapper.enrich_finding(finding)
        self.assertNotIn('owasp_category', enriched)
    
    def test_enrich_findings_list(self):
        """enrich_findings_list enriquece multiples findings."""
        findings = [
            {'id': 'f1', 'cwe': 'CWE-89'},
            {'id': 'f2', 'cwe': 'CWE-79'},
            {'id': 'f3', 'cwe': 'CWE-999'},
        ]
        enriched = self.mapper.enrich_findings_list(findings)
        self.assertIn('owasp_category', enriched[0])
        self.assertIn('owasp_category', enriched[1])
        self.assertNotIn('owasp_category', enriched[2])
    
    def test_coverage_summary(self):
        """get_coverage_summary genera resumen correcto."""
        findings = [
            {'id': 'f1', 'cwe': 'CWE-89'},
            {'id': 'f2', 'cwe': 'CWE-79'},
            {'id': 'f3', 'cwe': 'CWE-639'},
            {'id': 'f4'},  # sin CWE
        ]
        summary = self.mapper.get_coverage_summary(findings)
        self.assertEqual(summary['total_findings'], 4)
        self.assertEqual(summary['mapped_findings'], 3)
        self.assertEqual(len(summary['unmapped_findings']), 1)
        self.assertIn('A03', summary['owasp_coverage'])
        self.assertIn('A01', summary['owasp_coverage'])
    
    def test_coverage_summary_empty(self):
        """Coverage summary con lista vacia."""
        summary = self.mapper.get_coverage_summary([])
        self.assertEqual(summary['total_findings'], 0)
        self.assertEqual(summary['mapped_findings'], 0)
    
    def test_enrich_finding_derives_cwe_from_category(self):
        """enrich_finding deriva CWE desde category cuando falta cwe."""
        finding = {'id': 'test-1', 'category': 'sqli', 'title': 'SQL Injection'}
        enriched = self.mapper.enrich_finding(finding)
        self.assertEqual(enriched.get('cwe'), 'CWE-89')
        self.assertIn('owasp_category', enriched)
        self.assertIn("A03", enriched['owasp_category'])
    
    def test_enrich_finding_derives_cwe_xss_category(self):
        """Category 'xss' deriva CWE-79."""
        finding = {'id': 'test-1', 'category': 'xss'}
        enriched = self.mapper.enrich_finding(finding)
        self.assertEqual(enriched.get('cwe'), 'CWE-79')
        self.assertIn("A03", enriched.get('owasp_category', []))
    
    def test_coverage_summary_derives_from_category(self):
        """get_coverage_summary deriva CWE desde category."""
        findings = [
            {'id': 'f1', 'category': 'sqli'},
            {'id': 'f2', 'category': 'xss'},
            {'id': 'f3', 'category': 'idor'},
        ]
        summary = self.mapper.get_coverage_summary(findings)
        self.assertEqual(summary['mapped_findings'], 3)
        self.assertEqual(len(summary['unmapped_findings']), 0)


class TestFindingEnrichment(unittest.TestCase):
    """Finding dataclass con campos OWASP/ASVS."""
    
    def test_finding_has_owasp_fields(self):
        """Finding tiene campos owasp_category y asvs_references."""
        f = Finding(title="Test", cwe=None) if hasattr(Finding, 'cwe') else Finding(title="Test")
        self.assertEqual(f.owasp_category, [])
        self.assertEqual(f.asvs_references, [])
    
    def test_finding_to_dict_includes_owasp_fields(self):
        """to_dict incluye owasp_category y asvs_references."""
        f = Finding(title="Test")
        f.owasp_category = ["A03"]
        f.asvs_references = ["V5.1"]
        d = f.to_dict()
        self.assertEqual(d['owasp_category'], ["A03"])
        self.assertEqual(d['asvs_references'], ["V5.1"])
    
    def test_finding_from_dict_reads_owasp_fields(self):
        """from_dict lee owasp_category y asvs_references."""
        data = {
            'id': 'test',
            'title': 'Test',
            'owasp_category': ['A01'],
            'asvs_references': ['V4.1'],
        }
        f = Finding.from_dict(data)
        self.assertEqual(f.owasp_category, ['A01'])
        self.assertEqual(f.asvs_references, ['V4.1'])
    
    def test_finding_from_dict_defaults(self):
        """from_dict usa valores por defecto para campos OWASP ausentes."""
        data = {'id': 'test', 'title': 'Test'}
        f = Finding.from_dict(data)
        self.assertEqual(f.owasp_category, [])
        self.assertEqual(f.asvs_references, [])


if __name__ == '__main__':
    unittest.main()
