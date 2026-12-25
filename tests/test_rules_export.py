"""Tests de exportacion YARA/Sigma (mejora A18)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.sca.rules_export import (
    finding_to_sigma,
    finding_to_yara,
    findings_to_sigma,
    findings_to_yara,
    main,
)

SAMPLE = [
    {
        "title": "SQL Injection en login",
        "description": "Parámetro vulnerable a inyección SQL",
        "severity": "high",
        "cwe": "CWE-89",
        "evidence": ["SELECT * FROM users WHERE id = ' OR '1'='1", "/login"],
    },
    {
        "title": "XSS reflejado",
        "description": "Reflejo sin escapado",
        "severity": "low",
        "evidence": [],
    },
]


class TestYaraExport(unittest.TestCase):
    def test_rule_structure(self):
        rule = finding_to_yara(SAMPLE[0], 1)
        self.assertIn("rule SAA_001_SQL_Injection_en_login", rule)
        self.assertIn('description = "Parámetro vulnerable a inyección SQL"', rule)
        self.assertIn('severity = "high"', rule)
        self.assertIn('cwe = "CWE-89"', rule)
        self.assertIn("$s1", rule)
        self.assertIn("any of them", rule)

    def test_rule_name_sanitized(self):
        rule = finding_to_yara({"title": "../raro::nombre!"}, 1)
        self.assertIn("rule SAA_001_raro_nombre", rule)

    def test_fallback_strings_from_title(self):
        rule = finding_to_yara(SAMPLE[1], 2)
        self.assertIn("$s1", rule)

    def test_multiple_rules(self):
        output = findings_to_yara(SAMPLE)
        self.assertEqual(output.count("rule SAA_"), 2)


class TestSigmaExport(unittest.TestCase):
    def test_rule_structure(self):
        rule = finding_to_sigma(SAMPLE[0], 1)
        self.assertIn('title: "SQL Injection en login"', rule)
        self.assertIn("logsource:", rule)
        self.assertIn("detection:", rule)
        self.assertIn("condition: selection", rule)
        self.assertIn("level: high", rule)
        self.assertIn("keywords:", rule)

    def test_severity_mapping(self):
        self.assertIn("level: low", finding_to_sigma(SAMPLE[1], 2))
        critical = dict(SAMPLE[0], severity="critical")
        self.assertIn("level: high", finding_to_sigma(critical, 1))

    def test_deterministic_id(self):
        self.assertEqual(finding_to_sigma(SAMPLE[0], 1), finding_to_sigma(SAMPLE[0], 1))

    def test_multiple_rules_separator(self):
        output = findings_to_sigma(SAMPLE)
        self.assertIn("\n---\n", output)


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.findings = self.dir / "findings.json"
        self.findings.write_text(json.dumps(SAMPLE), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_cli_yara(self):
        out = self.dir / "rules.yar"
        code = main([str(self.findings), "--format", "yara", "-o", str(out)])
        self.assertEqual(code, 0)
        self.assertIn("rule SAA_001", out.read_text(encoding="utf-8"))

    def test_cli_sigma_dict_input(self):
        self.findings.write_text(json.dumps({"findings": SAMPLE}), encoding="utf-8")
        out = self.dir / "rules.yml"
        code = main([str(self.findings), "--format", "sigma", "-o", str(out)])
        self.assertEqual(code, 0)
        self.assertIn("title:", out.read_text(encoding="utf-8"))

    def test_cli_invalid_json(self):
        self.findings.write_text("no json", encoding="utf-8")
        code = main([str(self.findings), "--format", "yara", "-o", str(self.dir / "x")])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
