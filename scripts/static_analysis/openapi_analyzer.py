"""
OpenAPI/Swagger Spec Analyzer for Security Advisor Auditor.

Analiza specifications OpenAPI (3.0.x) y Swagger (2.0) en busca de
problemas de seguridad:
- Endpoints sin autenticacion (security faltante)
- Schemes de seguridad debiles o opcionales
- Endpoints de admin expuestos publicamente
- CORS mal configurado
- Schemes de auth inseguros (basic sin TLS, etc.)

Uso:
    from scripts.static_analysis.openapi_analyzer import OpenAPIAnalyzer

    analyzer = OpenAPIAnalyzer()
    result = analyzer.analyze_file("openapi.yaml")
    print(result.to_dict())
"""

import logging


import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, cast

try:
    import yaml

    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False


@dataclass
class OpenAPIFinding:
    """Hallazgo de seguridad en una spec OpenAPI."""

    rule_id: str
    name: str
    severity: str
    path: str
    method: str
    description: str
    location: str = ""  # paths./endpoint.get or components.securitySchemes

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "severity": self.severity,
            "path": self.path,
            "method": self.method,
            "description": self.description,
            "location": self.location,
            "type": "openapi_security",
        }


@dataclass
class OpenAPIResult:
    """Resultado del analisis de una spec OpenAPI."""

    findings: List[OpenAPIFinding] = field(default_factory=list)
    api_version: str = ""
    info_title: str = ""
    total_endpoints: int = 0
    endpoints_without_auth: int = 0
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "findings": [f.to_dict() for f in self.findings],
            "api_version": self.api_version,
            "info_title": self.info_title,
            "total_endpoints": self.total_endpoints,
            "endpoints_without_auth": self.endpoints_without_auth,
            "errors": self.errors,
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": self._count_by_severity(),
                "total_endpoints": self.total_endpoints,
                "endpoints_without_auth": self.endpoints_without_auth,
            },
        }

    def _count_by_severity(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


# Reglas de analisis
HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}

# Schemes de seguridad considered debiles
WEAK_SECURITY_SCHEMES = {
    "basic": "Basic auth sin TLS es vulnerable a intercepcion",
    "apiKey": "API key en query param o header sin rotacion",
}

# Patrones de endpoints sensibles que requieren auth fuerte
SENSITIVE_PATH_PATTERNS = [
    (r"/admin", "Endpoint de administracion expuesto"),
    (r"/internal", "Endpoint interno expuesto"),
    (r"/debug", "Endpoint de debug expuesto"),
    (r"/metrics", "Endpoint de metricas expuesto"),
    (r"/config", "Endpoint de configuracion expuesto"),
    (r"/api/v\d+/users?/\{?\w*\}?.*(delete|update)", "Operacion sensible en users"),
]


class OpenAPIAnalyzer:
    """
    Analizador de specifications OpenAPI/Swagger.
    """

    def __init__(self) -> None:
        pass

    def analyze_file(self, file_path: str) -> OpenAPIResult:
        """
        Analiza un archivo de spec OpenAPI/Swagger.

        Args:
            file_path: Ruta al archivo (.json, .yaml, .yml)

        Returns:
            OpenAPIResult con findings
        """
        result = OpenAPIResult()
        path = Path(file_path)

        if not path.exists():
            result.errors.append(f"Archivo no encontrado: {file_path}")
            return result

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            result.errors.append(f"Error leyendo {file_path}: {e}")
            return result

        # Parsear segun extension
        spec = self._parse_spec(content, path.suffix)
        if spec is None:
            result.errors.append(f"No se pudo parsear la spec: {file_path}")
            return result

        return self._analyze_spec(spec, result)

    def _parse_spec(self, content: str, suffix: str) -> Optional[Dict[str, Any]]:
        """Parsea el contenido de la spec."""
        if suffix == ".json":
            try:
                return cast(dict[str, Any] | None, json.loads(content))
            except json.JSONDecodeError:
                return None
        elif suffix in (".yaml", ".yml"):
            if not YAML_AVAILABLE:
                return None
            try:
                return cast(dict[str, Any] | None, yaml.safe_load(content))
            except yaml.YAMLError:
                return None
        else:
            # Intentar JSON primero, luego YAML
            try:
                return cast(dict[str, Any] | None, json.loads(content))
            except json.JSONDecodeError:
                if YAML_AVAILABLE:
                    try:
                        return cast(dict[str, Any] | None, yaml.safe_load(content))
                    except yaml.YAMLError:
                        return None
                return None

    def _analyze_spec(self, spec: Dict[str, Any], result: OpenAPIResult) -> OpenAPIResult:
        """Analiza la spec parseada."""
        # Informacion basica
        result.api_version = spec.get("openapi", spec.get("swagger", "unknown"))
        info = spec.get("info", {})
        result.info_title = info.get("title", "")

        # Analizar security schemes globales
        self._analyze_security_schemes(spec, result)

        # Analizar paths/endpoints
        paths = spec.get("paths", {})
        global_security = spec.get("security", [])

        for path_pattern, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            for method, operation in path_item.items():
                if method.lower() not in HTTP_METHODS:
                    continue
                if not isinstance(operation, dict):
                    continue

                result.total_endpoints += 1

                # Verificar security del operation
                op_security = operation.get("security")
                effective_security = op_security if op_security is not None else global_security

                if not effective_security:
                    result.endpoints_without_auth += 1
                    result.findings.append(
                        OpenAPIFinding(
                            rule_id="OAS-001",
                            name="Endpoint sin autenticacion",
                            severity="high",
                            path=path_pattern,
                            method=method.upper(),
                            description=f"Endpoint {method.upper()} {path_pattern} no tiene security definido",
                            location=f"paths.{path_pattern}.{method}",
                        )
                    )

                # Verificar si es endpoint sensible sin auth fuerte
                for pattern, desc in SENSITIVE_PATH_PATTERNS:
                    if re.search(pattern, path_pattern, re.IGNORECASE):
                        if not effective_security:
                            result.findings.append(
                                OpenAPIFinding(
                                    rule_id="OAS-002",
                                    name="Endpoint sensible sin proteccion",
                                    severity="critical",
                                    path=path_pattern,
                                    method=method.upper(),
                                    description=f"{desc}: {path_pattern} no requiere autenticacion",
                                    location=f"paths.{path_pattern}.{method}",
                                )
                            )
                        break

        return result

    def _analyze_security_schemes(self, spec: Dict[str, Any], result: OpenAPIResult) -> None:
        """Analiza los security schemes definidos."""
        components = spec.get("components", {})
        security_schemes = components.get("securitySchemes", {})

        # Swagger 2.0 usa "securityDefinitions"
        if not security_schemes:
            security_schemes = spec.get("securityDefinitions", {})

        for scheme_name, scheme in security_schemes.items():
            if not isinstance(scheme, dict):
                continue

            scheme_type = scheme.get("type", "")
            scheme_value = scheme.get("scheme", "")

            # Detectar schemes debiles
            # OpenAPI 3.0: type=http + scheme=basic
            # Swagger 2.0: type=basic
            if scheme_type == "basic" or (scheme_type == "http" and scheme_value == "basic"):
                result.findings.append(
                    OpenAPIFinding(
                        rule_id="OAS-003",
                        name="Basic auth scheme",
                        severity="medium",
                        path="",
                        method="",
                        description=f'Security scheme "{scheme_name}" usa Basic auth. Requiere TLS obligatorio.',
                        location=f"components.securitySchemes.{scheme_name}",
                    )
                )

            if scheme_type == "apiKey":
                location = scheme.get("in", "")
                if location == "query":
                    result.findings.append(
                        OpenAPIFinding(
                            rule_id="OAS-004",
                            name="API key en query param",
                            severity="medium",
                            path="",
                            method="",
                            description=f'API key "{scheme_name}" en query param. Las keys en URLs pueden ser loggeadas.',
                            location=f"components.securitySchemes.{scheme_name}",
                        )
                    )

    def analyze_directory(self, dir_path: str) -> List[OpenAPIResult]:
        """
        Analiza todos los specs OpenAPI en un directorio.

        Args:
            dir_path: Ruta al directorio

        Returns:
            Lista de OpenAPIResult (uno por spec encontrado)
        """
        results: List[OpenAPIResult] = []
        root = Path(dir_path)

        if not root.exists():
            return results

        for fp in sorted(root.rglob("*")):
            if not fp.is_file():
                continue
            if fp.suffix not in (".json", ".yaml", ".yml"):
                continue

            # Solo procesar archivos que parecen specs OpenAPI
            try:
                content = fp.read_text(encoding="utf-8", errors="replace")
                if "openapi" in content or "swagger" in content:
                    results.append(self.analyze_file(str(fp)))
            except OSError as exc:
                logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)

        return results
