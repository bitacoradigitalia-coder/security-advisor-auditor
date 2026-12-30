"""Tests de dependency confusion y typosquatting (mejora A17)."""

import io
import json
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.sca.dependency_confusion import (
    analyze_package_name,
    main,
    scan_package_json,
    scan_requirements,
)


class TestPackageNameAnalysis(unittest.TestCase):
    def test_typosquatting_detected(self):
        findings = analyze_package_name("reqeusts")
        self.assertTrue(any(f.rule_id == "typosquatting" for f in findings))

    def test_popular_package_not_flagged(self):
        self.assertEqual(analyze_package_name("requests"), [])

    def test_internal_suggestive_detected(self):
        findings = analyze_package_name("mycorp-internal-lib")
        self.assertTrue(any(f.rule_id == "internal-suggestive" for f in findings))

    def test_normal_package_not_flagged(self):
        self.assertEqual(analyze_package_name("mi-paquete-utillity"), [])


class TestManifestScans(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_requirements_scan(self):
        path = self.dir / "requirements.txt"
        path.write_text("requests==2.31.0\nreqeusts==2.31.0\n# comment\n", encoding="utf-8")
        result = scan_requirements(path)
        self.assertEqual(result.packages_scanned, 2)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].package, "reqeusts")

    def test_package_json_scan(self):
        path = self.dir / "package.json"
        path.write_text(
            json.dumps({"dependencies": {"lodash": "1.0.0", "lodahs": "1.0.0"}}),
            encoding="utf-8",
        )
        result = scan_package_json(path)
        self.assertEqual(result.packages_scanned, 2)
        self.assertTrue(any(f.package == "lodahs" for f in result.findings))

    def test_cli_json_output(self):
        path = self.dir / "requirements.txt"
        path.write_text("reqeusts==1.0.0\n", encoding="utf-8")
        with unittest.mock.patch("sys.stdout", new=io.StringIO()) as stdout:
            code = main([str(path), "--json"])
        self.assertEqual(code, 0)
        self.assertIn("typosquatting", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
