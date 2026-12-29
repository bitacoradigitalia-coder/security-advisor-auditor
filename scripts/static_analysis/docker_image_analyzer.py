"""Analisis estatico de Dockerfiles (mejora A16, enfoque Trivy-lite).

Detecta configuraciones inseguras en Dockerfiles: tags `:latest`, ejecucion
como root, secrets en variables de entorno, descarga y ejecucion remota en
`RUN ... | sh`, `ADD` de URLs remotas y copias amplias. El analisis de
capas de imagen real requiere Docker y queda como extension futura.

Uso::

    python -m scripts.static_analysis.docker_image_analyzer ./Dockerfile --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


@dataclass
class DockerFinding:
    rule_id: str
    severity: str
    message: str
    line: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
        }


@dataclass
class DockerScanResult:
    target: str
    findings: list[DockerFinding] = field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def success(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "findings": [finding.to_dict() for finding in self.findings],
            "errors": self.errors,
            "success": self.success,
        }


SECRET_ENV_RE = re.compile(r"(API_KEY|PASSWORD|SECRET|TOKEN|PRIVATE_KEY)", re.IGNORECASE)
REMOTE_RUN_RE = re.compile(r"(curl|wget)[^\n|]*\|\s*(sh|bash)", re.IGNORECASE)


class DockerfileAnalyzer:
    def analyze_file(self, path: Path) -> DockerScanResult:
        result = DockerScanResult(target=str(path))
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            result.errors.append(f"Error leyendo {path}: {exc}")
            return result
        result.files_scanned = 1
        user_seen = False
        for number, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            instruction, _, value = line.partition(" ")
            instruction = instruction.upper()
            if instruction == "FROM":
                self._check_from(value, number, result)
            elif instruction == "USER":
                user_seen = True
            elif instruction == "ENV":
                self._check_env(value, number, result)
            elif instruction == "RUN":
                if REMOTE_RUN_RE.search(value):
                    result.findings.append(
                        DockerFinding(
                            "remote-code-execution",
                            "high",
                            "Descarga y ejecucion remota en RUN (| sh/bash)",
                            number,
                        )
                    )
            elif instruction == "ADD":
                if value.startswith(("http://", "https://")):
                    result.findings.append(
                        DockerFinding(
                            "remote-add",
                            "medium",
                            "ADD de URL remota (superficie de ataque)",
                            number,
                        )
                    )
            elif instruction == "COPY":
                if value.strip() in (". .", "./ ./", ". /app"):
                    result.findings.append(
                        DockerFinding(
                            "broad-copy",
                            "low",
                            "COPY amplia del contexto de build",
                            number,
                        )
                    )
        if not user_seen:
            result.findings.append(
                DockerFinding(
                    "runs-as-root",
                    "high",
                    "Sin instruccion USER: la imagen corre como root por defecto",
                    0,
                )
            )
        return result

    def _check_from(self, value: str, number: int, result: DockerScanResult) -> None:
        image = value.split()[0] if value.split() else ""
        if image.endswith(":latest") or ":" not in image.rsplit("/", 1)[-1]:
            result.findings.append(
                DockerFinding(
                    "latest-tag",
                    "medium",
                    f"Imagen base sin tag fijo ({image or 'vacío'})",
                    number,
                )
            )

    def _check_env(self, value: str, number: int, result: DockerScanResult) -> None:
        if SECRET_ENV_RE.search(value):
            result.findings.append(
                DockerFinding(
                    "hardcoded-secret",
                    "high",
                    "Posible secret en variable de entorno ENV",
                    number,
                )
            )

    def analyze_directory(self, directory: Path) -> DockerScanResult:
        combined = DockerScanResult(target=str(directory))
        dockerfiles = sorted(
            path for path in directory.rglob("*") if path.is_file() and path.name.startswith("Dockerfile")
        )
        if not dockerfiles:
            combined.errors.append(f"No se encontraron Dockerfiles en {directory}")
            return combined
        for path in dockerfiles:
            result = self.analyze_file(path)
            combined.files_scanned += result.files_scanned
            combined.findings.extend(result.findings)
            combined.errors.extend(result.errors)
        return combined


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Analisis estatico de Dockerfiles (A16)")
    parser.add_argument("target", help="Dockerfile o directorio")
    parser.add_argument("--json", action="store_true", help="Salida JSON")
    args = parser.parse_args(argv)
    target = Path(args.target)
    analyzer = DockerfileAnalyzer()
    if target.is_dir():
        result = analyzer.analyze_directory(target)
    else:
        result = analyzer.analyze_file(target)
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        for finding in result.findings:
            print(f"[{finding.severity.upper()}] {finding.rule_id} linea {finding.line}: {finding.message}")
        print(f"Archivos analizados: {result.files_scanned}; findings: {len(result.findings)}")
    return 0 if result.success else 2


if __name__ == "__main__":
    sys.exit(main())
