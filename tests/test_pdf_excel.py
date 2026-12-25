"""Tests de exportacion PDF/XLSX (mejora A20)."""

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.reporting.pdf_excel import generate_pdf, generate_xlsx, main

SAMPLE = [
    {"name": "SQL Injection", "severity": "high", "cwe": "CWE-89", "description": "Parametro vulnerable"},
    {"name": "XSS & 'reflejado' <script>", "severity": "medium", "description": "Sin escapado"},
]


class TestPdfExport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_pdf_structure(self):
        out = self.dir / "report.pdf"
        generate_pdf(SAMPLE, out)
        data = out.read_bytes()
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))
        self.assertIn(b"/Type /Catalog", data)
        self.assertIn(b"/Type /Page", data)
        self.assertIn(b"xref", data)
        self.assertIn(b"startxref", data)

    def test_pdf_multiple_pages(self):
        many = [{"name": f"Finding {i}", "severity": "low", "description": "d" * 100} for i in range(60)]
        out = self.dir / "many.pdf"
        generate_pdf(many, out)
        data = out.read_bytes()
        self.assertIn(b"/Count 4", data)

    def test_pdf_escapes_parentheses(self):
        out = self.dir / "esc.pdf"
        generate_pdf([{"name": "Bug (critical)", "severity": "high"}], out)
        self.assertIn(rb"Bug \(critical\)", out.read_bytes())

    def test_pdf_empty_findings(self):
        out = self.dir / "empty.pdf"
        generate_pdf([], out)
        self.assertTrue(out.read_bytes().startswith(b"%PDF-1.4"))


class TestXlsxExport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_xlsx_valid_zip(self):
        out = self.dir / "report.xlsx"
        generate_xlsx(SAMPLE, out)
        self.assertTrue(zipfile.is_zipfile(out))
        with zipfile.ZipFile(out) as archive:
            names = set(archive.namelist())
            self.assertIn("[Content_Types].xml", names)
            self.assertIn("xl/workbook.xml", names)
            self.assertIn("xl/worksheets/sheet1.xml", names)
            sheet = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
        self.assertIn("SQL Injection", sheet)
        self.assertIn("high", sheet)

    def test_xlsx_escapes_xml(self):
        out = self.dir / "escape.xlsx"
        generate_xlsx(SAMPLE, out)
        with zipfile.ZipFile(out) as archive:
            sheet = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
        self.assertIn("XSS &amp; 'reflejado' &lt;script&gt;", sheet)

    def test_xlsx_header_row(self):
        out = self.dir / "header.xlsx"
        generate_xlsx(SAMPLE, out)
        with zipfile.ZipFile(out) as archive:
            sheet = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
        for header in ("ID", "Title", "Severity", "CWE", "Description"):
            self.assertIn(header, sheet)


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.findings = self.dir / "findings.json"
        self.findings.write_text(json.dumps({"findings": SAMPLE}), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_cli_pdf(self):
        out = self.dir / "cli.pdf"
        code = main([str(self.findings), "--format", "pdf", "-o", str(out)])
        self.assertEqual(code, 0)
        self.assertTrue(out.read_bytes().startswith(b"%PDF-1.4"))

    def test_cli_xlsx(self):
        out = self.dir / "cli.xlsx"
        code = main([str(self.findings), "--format", "xlsx", "-o", str(out)])
        self.assertEqual(code, 0)
        self.assertTrue(zipfile.is_zipfile(out))

    def test_cli_invalid_json(self):
        self.findings.write_text("no json", encoding="utf-8")
        code = main([str(self.findings), "--format", "pdf", "-o", str(self.dir / "x.pdf")])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
