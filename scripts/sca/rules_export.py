"""Exportacion de findings a reglas YARA y Sigma (mejora A18).

Convierte findings de auditoria (JSON) en reglas listas para YARA y Sigma.
Solo stdlib; la salida Sigma se genera como YAML textual.

Uso::

    python -m scripts.sca.rules_export findings.json --format yara -o rules.yar
    python -m scripts.sca.rules_export findings.json --format sigma -o rules.yml
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any, Optional

SEVERITY_MAP = {
    "critical": "high",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "informational",
    "info": "informational",
}


def _sanitize_rule_name(title: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", title).strip("_")
    return cleaned[:60] or "finding"


def _yara_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _yaml_quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _evidence_strings(finding: dict[str, Any]) -> list[str]:
    evidence = finding.get("evidence")
    strings: list[str] = []
    if isinstance(evidence, list):
        for item in evidence:
            if isinstance(item, str) and item.strip():
                strings.append(item.strip())
            elif isinstance(item, dict):
                for value in item.values():
                    if isinstance(value, str) and value.strip():
                        strings.append(value.strip())
    elif isinstance(evidence, dict):
        for value in evidence.values():
            if isinstance(value, str) and value.strip():
                strings.append(value.strip())
    if not strings:
        title = str(finding.get("title", "finding"))
        strings = [word for word in re.split(r"\W+", title) if len(word) >= 4][:5]
    return strings[:20]


def finding_to_yara(finding: dict[str, Any], index: int) -> str:
    title = str(finding.get("title", f"finding-{index}"))
    rule_name = f"SAA_{index:03d}_{_sanitize_rule_name(title)}"
    description = str(finding.get("description", title)).replace("\n", " ")
    severity = str(finding.get("severity", "informational"))
    cwe = str(finding.get("cwe", ""))
    strings = _evidence_strings(finding)
    lines = [
        f"rule {rule_name} {{",
        "    meta:",
        f'        description = "{_yara_escape(description)}"',
        f'        severity = "{_yara_escape(severity)}"',
    ]
    if cwe:
        lines.append(f'        cwe = "{_yara_escape(cwe)}"')
    lines.append("    strings:")
    for i, value in enumerate(strings, start=1):
        lines.append(f'        $s{i} = "{_yara_escape(value)}" ascii')
    lines.append("    condition:")
    lines.append("        any of them")
    lines.append("}")
    return "\n".join(lines)


def findings_to_yara(findings: list[dict[str, Any]]) -> str:
    return "\n\n".join(finding_to_yara(finding, i) for i, finding in enumerate(findings, start=1)) + "\n"


def finding_to_sigma(finding: dict[str, Any], index: int) -> str:
    title = str(finding.get("title", f"finding-{index}"))
    description = str(finding.get("description", title)).replace("\n", " ")
    severity = str(finding.get("severity", "informational")).lower()
    level = SEVERITY_MAP.get(severity, "informational")
    rule_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"saa:{title}:{index}"))
    strings = _evidence_strings(finding)
    lines = [
        f"title: {_yaml_quote(title)}",
        f"id: {_yaml_quote(rule_id)}",
        "status: test",
        f"description: {_yaml_quote(description)}",
        'author: "Security Advisor Auditor"',
        "logsource:",
        "    category: application",
        "detection:",
        "    selection:",
        "        keywords:",
    ]
    for value in strings:
        lines.append(f"            - {_yaml_quote(value)}")
    lines.append("    condition: selection")
    lines.append(f"level: {level}")
    return "\n".join(lines)


def findings_to_sigma(findings: list[dict[str, Any]]) -> str:
    return "\n---\n".join(finding_to_sigma(finding, i) for i, finding in enumerate(findings, start=1)) + "\n"


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Exportar findings a reglas YARA/Sigma (A18)")
    parser.add_argument("findings", help="JSON con la lista de findings")
    parser.add_argument("--format", choices=["yara", "sigma"], required=True)
    parser.add_argument("-o", "--output", required=True, help="Archivo de salida")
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
    output = findings_to_yara(findings) if args.format == "yara" else findings_to_sigma(findings)
    try:
        Path(args.output).write_text(output, encoding="utf-8")
    except OSError as exc:
        print(f"Error escribiendo salida: {exc}", file=sys.stderr)
        return 2
    print(f"{len(findings)} reglas {args.format} exportadas a {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
