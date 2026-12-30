"""
Tests del modulo PurpleTeamLoop.

Cubre: generacion de reglas desde findings, WAF simulado,
ciclo Red->Blue->Red, y iteraciones.
"""

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from integrations.purple_team import (
    PurpleTeamLoop,
    SimulatedWAF,
    DetectionRule,
    VULN_TO_RULE_PATTERN,
)


def make_finding(fid: str, vuln_type: str, severity: str = "high") -> dict:
    return {
        "id": fid,
        "type": vuln_type,
        "severity": severity,
        "title": f"Test {vuln_type}",
    }


class TestDetectionRule(unittest.TestCase):
    """DetectionRule: creacion y matching."""

    def test_rule_matches_pattern(self):
        """La regla matchea texto que coincide con el patron."""
        rule = DetectionRule(name="SQLi", pattern=r"union\s+select", action="block")
        self.assertTrue(rule.matches("1' UNION SELECT * FROM users"))
        self.assertFalse(rule.matches("normal request"))

    def test_rule_to_dict(self):
        """to_dict incluye todos los campos."""
        rule = DetectionRule(name="Test", pattern="test")
        d = rule.to_dict()
        for key in (
            "rule_id",
            "name",
            "pattern",
            "action",
            "severity",
            "source_finding_id",
            "created_at",
            "active",
            "hit_count",
        ):
            self.assertIn(key, d)


class TestSimulatedWAF(unittest.TestCase):
    """SimulatedWAF: inspeccion de requests."""

    def test_waf_blocks_matching_request(self):
        """WAF bloquea request que matchea una regla."""
        waf = SimulatedWAF()
        rule = DetectionRule(name="SQLi", pattern=r"union\s+select", action="block")
        waf.add_rule(rule)

        event = waf.inspect("/api?q=1' union select * from users")
        self.assertEqual(event.action_taken, "block")
        self.assertEqual(event.matched_rule_id, rule.rule_id)

    def test_waf_allows_non_matching_request(self):
        """WAF permite request que no matchea."""
        waf = SimulatedWAF()
        rule = DetectionRule(name="SQLi", pattern=r"union\s+select", action="block")
        waf.add_rule(rule)

        event = waf.inspect("/api/users")
        self.assertEqual(event.action_taken, "allow")

    def test_waf_stats(self):
        """get_stats retorna contadores correctos."""
        waf = SimulatedWAF()
        rule = DetectionRule(name="SQLi", pattern=r"union\s+select")
        waf.add_rule(rule)
        waf.inspect("/api?q=union select")
        waf.inspect("/api/normal")

        stats = waf.get_stats()
        self.assertEqual(stats["total_rules"], 1)
        self.assertEqual(stats["total_events"], 2)
        self.assertEqual(stats["blocked"], 1)
        self.assertEqual(stats["allowed"], 1)

    def test_remove_rule(self):
        """remove_rule elimina una regla."""
        waf = SimulatedWAF()
        rule = DetectionRule(name="Test", pattern="test")
        waf.add_rule(rule)
        self.assertEqual(len(waf.rules), 1)
        self.assertTrue(waf.remove_rule(rule.rule_id))
        self.assertEqual(len(waf.rules), 0)


class TestPurpleTeamLoop(unittest.TestCase):
    """PurpleTeamLoop: ciclo completo."""

    def setUp(self):
        self.loop = PurpleTeamLoop()

    def test_generates_rule_from_sqli_finding(self):
        """Genera regla SQLi desde finding sqli."""
        finding = make_finding("f1", "sqli")
        rule = self.loop.generate_rule_from_finding(finding)
        self.assertIn("SQL", rule.name.upper())
        self.assertEqual(rule.source_finding_id, "f1")

    def test_generates_rule_from_xss_finding(self):
        """Genera regla XSS desde finding xss."""
        finding = make_finding("f2", "xss")
        rule = self.loop.generate_rule_from_finding(finding)
        self.assertIn("XSS", rule.name.upper())

    def test_run_cycle_processes_findings(self):
        """run_cycle procesa todos los findings."""
        findings = [
            make_finding("f1", "sqli"),
            make_finding("f2", "xss"),
            make_finding("f3", "rce"),
        ]
        result = self.loop.run_cycle(findings)
        self.assertEqual(result.findings_processed, 3)
        self.assertEqual(result.rules_generated, 3)
        self.assertEqual(len(result.rules), 3)
        self.assertEqual(len(result.iterations), 3)

    def test_run_cycle_blocks_attacks(self):
        """Las reglas generadas bloquean los attacks simulados."""
        findings = [
            make_finding("f1", "sqli"),
            make_finding("f2", "xss"),
        ]
        result = self.loop.run_cycle(findings)
        # Al menos una regla debe bloquear
        self.assertGreater(result.rules_blocked_attacks, 0)

    def test_cycle_result_to_dict(self):
        """PurpleCycleResult.to_dict tiene todos los campos."""
        findings = [make_finding("f1", "sqli")]
        result = self.loop.run_cycle(findings)
        d = result.to_dict()
        for key in (
            "cycle_id",
            "findings_processed",
            "rules_generated",
            "rules_blocked_attacks",
            "rules_failed_to_block",
            "rules",
            "waf_stats",
            "iterations",
            "timestamp",
        ):
            self.assertIn(key, d)

    def test_iterative_cycle(self):
        """run_iterative_cycle ejecuta iteraciones."""
        findings = [make_finding("f1", "sqli")]
        result = self.loop.run_iterative_cycle(findings, max_iterations=2)
        self.assertEqual(result.findings_processed, 1)
        self.assertGreater(len(result.iterations), 0)

    def test_save_and_load_rules(self):
        """save_rules y load_rules preservan las reglas."""
        import tempfile

        findings = [make_finding("f1", "sqli"), make_finding("f2", "xss")]
        self.loop.run_cycle(findings)

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            path = f.name

        try:
            self.loop.save_rules(path)

            new_loop = PurpleTeamLoop()
            new_loop.load_rules(path)
            self.assertEqual(len(new_loop.waf.rules), 2)
        finally:
            Path(path).unlink()

    def test_vuln_pattern_mapping(self):
        """Todos los tipos de vuln tienen patron de regla."""
        for vuln_type in [
            "sqli",
            "xss",
            "rce",
            "ssrf",
            "path_traversal",
            "lfi",
            "idor",
        ]:
            self.assertIn(vuln_type, VULN_TO_RULE_PATTERN)
            self.assertIn("pattern", VULN_TO_RULE_PATTERN[vuln_type])
            self.assertIn("name", VULN_TO_RULE_PATTERN[vuln_type])


if __name__ == "__main__":
    unittest.main()
