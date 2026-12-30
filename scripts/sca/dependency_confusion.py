"""Deteccion de dependency confusion y typosquatting (mejora A17).

Analiza manifests de dependencias (requirements.txt y package.json) y
señala:
- ``typosquatting``: nombres a distancia de edicion 1 de paquetes populares.
- ``internal-suggestive``: nombres que sugieren paquetes internos
  (internal/corp/company) pero que se resolverian desde un registro
  publico, el patron tipico de dependency confusion.

Uso::

    python -m scripts.sca.dependency_confusion ./requirements.txt --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

POPULAR_PACKAGES = {
    "requests",
    "flask",
    "django",
    "numpy",
    "pandas",
    "pytest",
    "urllib3",
    "certifi",
    "idna",
    "react",
    "lodash",
    "express",
    "axios",
    "vue",
    "angular",
    "next",
    "torch",
    "tensorflow",
}
INTERNAL_MARKERS = ("internal", "corp", "company", "in-house", "inhouse")
REQUIREMENT_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)")


@dataclass
class DependencyFinding:
    package: str
    rule_id: str
    severity: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "detail": self.detail,
        }


@dataclass
class DependencyScanResult:
    target: str
    findings: list[DependencyFinding] = field(default_factory=list)
    packages_scanned: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "packages_scanned": self.packages_scanned,
            "findings": [finding.to_dict() for finding in self.findings],
            "errors": self.errors,
        }


def damerau_levenshtein(a: str, b: str) -> int:
    """Distancia OSA: Levenshtein + transposiciones adyacentes."""
    len_a, len_b = len(a), len(b)
    d = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        d[i][0] = i
    for j in range(len_b + 1):
        d[0][j] = j
    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + cost)
    return d[len_a][len_b]


def analyze_package_name(name: str) -> list[DependencyFinding]:
    findings: list[DependencyFinding] = []
    lowered = name.lower()
    for marker in INTERNAL_MARKERS:
        if marker in lowered:
            findings.append(
                DependencyFinding(
                    name,
                    "internal-suggestive",
                    "medium",
                    f"El nombre '{name}' sugiere paquete interno; verificar registro-privado",
                )
            )
            break
    if lowered not in POPULAR_PACKAGES and len(lowered) > 3:
        for popular in POPULAR_PACKAGES:
            if damerau_levenshtein(lowered, popular) == 1:
                findings.append(
                    DependencyFinding(
                        name,
                        "typosquatting",
                        "high",
                        f"'{name}' esta a distancia 1 de '{popular}' (posible typosquatting)",
                    )
                )
                break
    return findings


def parse_requirements(text: str) -> list[str]:
    packages: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://")):
            continue
        match = REQUIREMENT_RE.match(line)
        if match:
            packages.append(match.group(1))
    return packages


def scan_requirements(path: Path) -> DependencyScanResult:
    result = DependencyScanResult(target=str(path))
    try:
        packages = parse_requirements(path.read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        result.errors.append(str(exc))
        return result
    result.packages_scanned = len(packages)
    for package in packages:
        result.findings.extend(analyze_package_name(package))
    return result


def scan_package_json(path: Path) -> DependencyScanResult:
    result = DependencyScanResult(target=str(path))
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result.errors.append(str(exc))
        return result
    packages: list[str] = []
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section, {})
        if isinstance(deps, dict):
            packages.extend(deps.keys())
    result.packages_scanned = len(packages)
    for package in packages:
        result.findings.extend(analyze_package_name(package))
    return result


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Dependency confusion / typosquatting (A17)")
    parser.add_argument("target", help="requirements.txt, package.json o directorio del proyecto")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    target = Path(args.target)
    if target.is_dir():
        results = []
        req = target / "requirements.txt"
        pkg = target / "package.json"
        if req.exists():
            results.append(scan_requirements(req))
        if pkg.exists():
            results.append(scan_package_json(pkg))
        if not results:
            results.append(DependencyScanResult(target=str(target), errors=["sin manifests"]))
    elif target.name == "package.json":
        results = [scan_package_json(target)]
    else:
        results = [scan_requirements(target)]
    findings = [finding for result in results for finding in result.findings]
    errors = [error for result in results for error in result.errors]
    if args.json:
        print(
            json.dumps(
                {
                    "target": str(target),
                    "packages_scanned": sum(r.packages_scanned for r in results),
                    "findings": [finding.to_dict() for finding in findings],
                    "errors": errors,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        for finding in findings:
            print(f"[{finding.severity.upper()}] {finding.rule_id} {finding.package}: {finding.detail}")
        print(f"Packages: {sum(r.packages_scanned for r in results)}; findings: {len(findings)}")
    return 0 if not errors else 2


if __name__ == "__main__":
    sys.exit(main())
