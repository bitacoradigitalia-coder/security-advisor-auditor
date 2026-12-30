"""Mapeo de findings (CWE) a estandares OWASP SAMM, NIST CSF y CIS Controls
(mejora A22).

Extiende el enfoque de ``scripts.reporting.compliance`` (PCI-DSS/HIPAA/GDPR/
SOC2) con tres marcos de ciberseguridad de uso habitual:

- ``owasp_samm``: practices y procesos SAMM v2 (SM/DB/VR/GO).
- ``nist_csf``: categorias NIST CSF 2.0 (GV/ID/PR/DE/RS/RC).
- ``cis_controls``: Controls v8 (1-18).

Uso::

    python -m scripts.reporting.standards findings.json --json
    python -m scripts.reporting.standards findings.json --standard nist_csf
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional, cast

STANDARDS = ("owasp_samm", "nist_csf", "cis_controls")

STANDARDS_MAPPING: dict[str, dict[str, list[str]]] = {
    "CWE-89": {
        "owasp_samm": ["DB-02", "VR-03"],
        "nist_csf": ["PR.PS-01", "PR.DS-01", "DE.CM-01"],
        "cis_controls": ["16", "7", "8"],
    },
    "CWE-79": {
        "owasp_samm": ["DB-02", "VR-03"],
        "nist_csf": ["PR.PS-01", "PR.DS-01"],
        "cis_controls": ["16", "9"],
    },
    "CWE-22": {
        "owasp_samm": ["DB-03", "VR-02"],
        "nist_csf": ["PR.PS-01", "PR.AA-01"],
        "cis_controls": ["4", "16"],
    },
    "CWE-78": {
        "owasp_samm": ["DB-03", "VR-03"],
        "nist_csf": ["PR.PS-01", "PR.DS-01"],
        "cis_controls": ["4", "16"],
    },
    "CWE-94": {
        "owasp_samm": ["DB-03", "VR-03"],
        "nist_csf": ["PR.PS-01"],
        "cis_controls": ["4", "16"],
    },
    "CWE-20": {
        "owasp_samm": ["DB-02", "VR-03"],
        "nist_csf": ["PR.PS-01", "ID.RA-01"],
        "cis_controls": ["16", "7"],
    },
    "CWE-306": {
        "owasp_samm": ["DB-02", "VR-03"],
        "nist_csf": ["PR.AA-01", "PR.AA-02", "PR.AA-03"],
        "cis_controls": ["5", "6"],
    },
    "CWE-862": {
        "owasp_samm": ["DB-02", "VR-03"],
        "nist_csf": ["PR.AA-01", "PR.AA-05"],
        "cis_controls": ["5", "6"],
    },
    "CWE-287": {
        "owasp_samm": ["DB-02", "VR-03"],
        "nist_csf": ["PR.AA-01", "PR.AA-02"],
        "cis_controls": ["5", "6"],
    },
    "CWE-352": {
        "owasp_samm": ["DB-02", "VR-03"],
        "nist_csf": ["PR.AA-03", "PR.DS-01"],
        "cis_controls": ["6", "16"],
    },
    "CWE-330": {
        "owasp_samm": ["DB-03", "VR-02"],
        "nist_csf": ["PR.DS-01", "PR.DS-02"],
        "cis_controls": ["3", "4"],
    },
    "CWE-326": {
        "owasp_samm": ["DB-03", "VR-02"],
        "nist_csf": ["PR.DS-01", "PR.DS-02"],
        "cis_controls": ["3", "4"],
    },
    "CWE-315": {
        "owasp_samm": ["DB-03", "GO-02"],
        "nist_csf": ["PR.DS-02", "PR.PS-01"],
        "cis_controls": ["3", "9"],
    },
    "CWE-798": {
        "owasp_samm": ["DB-03", "GO-02"],
        "nist_csf": ["PR.AA-01", "PR.DS-01"],
        "cis_controls": ["5", "3"],
    },
    "CWE-200": {
        "owasp_samm": ["VR-04", "GO-02"],
        "nist_csf": ["DE.CM-01", "PR.DS-01"],
        "cis_controls": ["8", "3"],
    },
    "CWE-502": {
        "owasp_samm": ["DB-03", "VR-02"],
        "nist_csf": ["PR.PS-01", "PR.DS-01"],
        "cis_controls": ["16", "10"],
    },
    "CWE-434": {
        "owasp_samm": ["DB-02", "VR-03"],
        "nist_csf": ["PR.PS-01", "PR.DS-01"],
        "cis_controls": ["9", "16"],
    },
    "CWE-611": {
        "owasp_samm": ["DB-03", "VR-02"],
        "nist_csf": ["PR.PS-01", "PR.DS-01"],
        "cis_controls": ["4", "16"],
    },
    "CWE-918": {
        "owasp_samm": ["DB-01", "VR-03"],
        "nist_csf": ["ID.RA-01", "PR.PS-01", "DE.CM-01"],
        "cis_controls": ["7", "13"],
    },
}


def controls_for_cwe(cwe: str, standard: str) -> list[str]:
    if standard not in STANDARDS:
        raise ValueError(f"standard desconocido: {standard}")
    return list(STANDARDS_MAPPING.get(cwe.upper(), {}).get(standard, []))


def map_findings(findings: list[dict[str, Any]]) -> dict[str, dict[str, list[dict[str, Any]]]]:
    mapped: dict[str, dict[str, list[dict[str, Any]]]] = {standard: {} for standard in STANDARDS}
    for finding in findings:
        cwe = str(finding.get("cwe", "")).upper()
        if not cwe.startswith("CWE-"):
            continue
        for standard in STANDARDS:
            for control in controls_for_cwe(cwe, standard):
                mapped[standard].setdefault(control, []).append(finding)
    return mapped


def coverage_report(findings: list[dict[str, Any]], standard: Optional[str] = None) -> dict[str, Any]:
    standards = [standard] if standard else list(STANDARDS)
    for item in standards:
        if item not in STANDARDS:
            raise ValueError(f"standard desconocido: {item}")
    mapped = map_findings(findings)
    report: dict[str, Any] = {}
    for item in standards:
        controls = mapped[item]
        mapped_ids = {id(finding) for control_findings in controls.values() for finding in control_findings}
        unmapped = [
            str(finding.get("name") or finding.get("title") or "finding")
            for finding in findings
            if id(finding) not in mapped_ids
        ]
        report[item] = {
            "controls_addressed": sorted(controls),
            "controls_total_in_mapping": len(
                {control for cwe in STANDARDS_MAPPING for control in STANDARDS_MAPPING[cwe][item]}
            ),
            "findings_mapped": len(mapped_ids),
            "total_findings": len(findings),
            "unmapped_findings": unmapped,
        }
    return cast(dict[str, Any], report if standard is None else report[standard])


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Mapeo a OWASP SAMM / NIST CSF / CIS Controls (A22)")
    parser.add_argument("findings", help="JSON con la lista de findings")
    parser.add_argument("--standard", choices=STANDARDS)
    parser.add_argument("--json", action="store_true")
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
    try:
        report = coverage_report(findings, standard=args.standard)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    items = report if args.standard is None else {args.standard: report}
    for standard, item in items.items():
        print(f"== {standard} ==")
        print(f"  Controles atacados: {', '.join(item['controls_addressed']) or 'ninguno'}")
        print(f"  Findings mapeados: {item['findings_mapped']}/{item['total_findings']}")
        if item["unmapped_findings"]:
            print(f"  Sin mapeo: {', '.join(item['unmapped_findings'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
