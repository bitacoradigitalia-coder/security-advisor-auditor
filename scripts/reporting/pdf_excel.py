"""Exportacion de findings a PDF y Excel (XLSX) sin dependencias (mejora A20).

- PDF: genera un PDF 1.4 valido escribiendo objetos, xref y streams a mano.
- XLSX: genera un libro Excel valido mediante zipfile con XML inline strings.

Uso::

    python -m scripts.reporting.pdf_excel findings.json --format pdf -o report.pdf
    python -m scripts.reporting.pdf_excel findings.json --format xlsx -o report.xlsx
"""

from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path
from typing import Any, Optional
from xml.sax.saxutils import escape

LINES_PER_PAGE = 46


def _pdf_escape(text: str) -> str:
    return text.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


def _finding_lines(findings: list[dict[str, Any]], title: str) -> list[str]:
    lines = [title, ""]
    for i, finding in enumerate(findings, start=1):
        name = finding.get("name") or finding.get("title") or f"finding-{i}"
        severity = finding.get("severity", "info")
        cwe = finding.get("cwe", "")
        description = str(finding.get("description", "")).replace("\n", " ")
        lines.append(f"{i}. [{str(severity).upper()}] {name} {cwe}".rstrip())
        lines.append(f"   {description[:110]}")
        lines.append("")
    return lines


def generate_pdf(findings: list[dict[str, Any]], output: Path, title: str = "Security Audit Report") -> None:
    lines = _finding_lines(findings, title)
    pages = [lines[i : i + LINES_PER_PAGE] for i in range(0, len(lines), LINES_PER_PAGE)] or [[]]
    objects: list[bytes] = []
    page_count = len(pages)
    kids = " ".join(f"{4 + 2 * i} 0 R" for i in range(page_count))
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {page_count} >>".encode("latin-1"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    for i, page_lines in enumerate(pages):
        stream_lines = ["BT", "/F1 10 Tf", "50 800 Td", "14 TL"]
        for line in page_lines:
            safe = _pdf_escape(line).encode("latin-1", errors="replace").decode("latin-1")
            stream_lines.append(f"({safe}) Tj T*")
        stream_lines.append("ET")
        stream = "\n".join(stream_lines).encode("latin-1")
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {5 + 2 * i} 0 R >>".encode(
                "latin-1"
            )
        )
        objects.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
    buffer = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(len(buffer))
        buffer += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_offset = len(buffer)
    buffer += f"xref\n0 {len(objects) + 1}\n".encode()
    buffer += b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        buffer += f"{offset:010d} 00000 n \n".encode()
    buffer += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode()
    output.write_bytes(bytes(buffer))


def _sheet_xml(rows: list[list[str]]) -> str:
    parts = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>',
    ]
    for row_index, row in enumerate(rows, start=1):
        cells = []
        for col_index, value in enumerate(row):
            col = chr(ord("A") + col_index)
            cells.append(f'<c r="{col}{row_index}" t="inlineStr"><is><t>{escape(value)}</t></is></c>')
        parts.append(f'<row r="{row_index}">{"".join(cells)}</row>')
    parts.append("</sheetData></worksheet>")
    return "".join(parts)


def generate_xlsx(findings: list[dict[str, Any]], output: Path) -> None:
    rows: list[list[str]] = [["ID", "Title", "Severity", "CWE", "Description"]]
    for i, finding in enumerate(findings, start=1):
        name = finding.get("name") or finding.get("title") or f"finding-{i}"
        rows.append(
            [
                str(i),
                str(name),
                str(finding.get("severity", "info")),
                str(finding.get("cwe", "")),
                str(finding.get("description", "")).replace("\n", " "),
            ]
        )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Findings" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    workbook_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", rels)
        archive.writestr("xl/workbook.xml", workbook)
        archive.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        archive.writestr("xl/worksheets/sheet1.xml", _sheet_xml(rows))


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Exportar findings a PDF/XLSX (A20)")
    parser.add_argument("findings", help="JSON con la lista de findings")
    parser.add_argument("--format", choices=["pdf", "xlsx"], required=True)
    parser.add_argument("-o", "--output", required=True)
    parser.add_argument("--title", default="Security Audit Report")
    args = parser.parse_args(argv)
    try:
        data = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error leyendo findings: {exc}", file=sys.stderr)
        return 2
    if isinstance(data, dict):
        data = data.get("findings", [])
    if not isinstance(data, list):
        print("El JSON debe ser una lista de findings", file=sys.stderr)
        return 2
    findings = [item for item in data if isinstance(item, dict)]
    output = Path(args.output)
    try:
        if args.format == "pdf":
            generate_pdf(findings, output, title=args.title)
        else:
            generate_xlsx(findings, output)
    except OSError as exc:
        print(f"Error escribiendo salida: {exc}", file=sys.stderr)
        return 2
    print(f"Reporte {args.format} generado en {output} ({len(findings)} findings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
