"""
Threat Modeling ligero STRIDE para Security Advisor Auditor v2.3 (mejora M20).

Inventaria componentes del objetivo desde manifiestos (docker-compose,
package.json, requirements.txt, Dockerfile, K8s) y genera candidatos
de amenazas STRIDE por tipo de componente usando una tabla de heuristicas
versionada. Cada amenaza candidata se mapea a un check concreto disponible
en el escaner (reglas del static analyzer o modulos activos).

STRIDE:
  S - Spoofing (suplantacion de identidad)
  T - Tampering (modificacion de datos)
  R - Repudiation (negacion de acciones)
  I - Information Disclosure (divulgacion de informacion)
  D - Denial of Service (denegacion de servicio)
  E - Elevation of Privilege (elevacion de privilegios)

Uso:
    from scripts.threat_model.stride import StrideAnalyzer

    analyzer = StrideAnalyzer()
    result = analyzer.analyze_directory("/ruta/proyecto")
    print(result.to_dict())
"""

import logging


import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Set

# =============================================================================
# TABLA DE HEURISTICAS STRIDE POR TIPO DE COMPONENTE (version 1.0)
# =============================================================================

STRIDE_HEURISTICS: Dict[str, List[Dict[str, str]]] = {
    "database": [
        {
            "stride": "T",
            "name": "Modificacion no autorizada de datos",
            "description": "Datos en BD pueden ser alterados sin autorizacion adecuada",
            "check": "sql_injection",
            "check_source": "static_analysis",
        },
        {
            "stride": "I",
            "name": "Divulgacion de datos sensibles",
            "description": "Consultas sin filtro de tenant permiten ver datos de otros usuarios",
            "check": "idor",
            "check_source": "active_scanner",
        },
        {
            "stride": "E",
            "name": "Elevacion de privilegios via SQL",
            "description": "Inyeccion SQL permite ejecutar comandos o acceder a tablas restringidas",
            "check": "sql_injection",
            "check_source": "static_analysis",
        },
    ],
    "cache": [
        {
            "stride": "T",
            "name": "Envenenamiento de cache",
            "description": "Datos en cache pueden ser modificados por atacante",
            "check": "cache_poisoning",
            "check_source": "none",
        },
        {
            "stride": "I",
            "name": "Exposicion de datos en cache",
            "description": "Cache compartada sin aislamiento entre usuarios",
            "check": "idor",
            "check_source": "active_scanner",
        },
    ],
    "queue": [
        {
            "stride": "T",
            "name": "Modificacion de mensajes en cola",
            "description": "Mensajes en cola pueden ser alterados en transit",
            "check": "message_tampering",
            "check_source": "none",
        },
        {
            "stride": "D",
            "name": "Flooding de mensajes",
            "description": "Atacante puede saturar la cola con mensajes",
            "check": "rate_limiting",
            "check_source": "scope_manager",
        },
    ],
    "storage": [
        {
            "stride": "I",
            "name": "Acceso no autorizado a archivos",
            "description": "Path traversal permite leer archivos fuera del directorio permitido",
            "check": "path_traversal",
            "check_source": "static_analysis",
        },
        {
            "stride": "T",
            "name": "Subida de archivos maliciosos",
            "description": "Archivo subido puede contener codigo malicioso",
            "check": "file_upload",
            "check_source": "none",
        },
        {
            "stride": "S",
            "name": "Acceso a storage con credenciales robadas",
            "description": "Credenciales de storage exponidas permiten acceso no autorizado",
            "check": "hardcoded_secrets",
            "check_source": "static_analysis",
        },
    ],
    "api": [
        {
            "stride": "S",
            "name": "Suplantacion de identidad en API",
            "description": "Tokens JWT debiles o sin validacion permiten suplantacion",
            "check": "jwt_weak",
            "check_source": "static_analysis",
        },
        {
            "stride": "T",
            "name": "Modificacion de peticiones en transit",
            "description": "Sin TLS o con validacion desactivada, peticiones pueden ser alteradas",
            "check": "tls_verification",
            "check_source": "static_analysis",
        },
        {
            "stride": "R",
            "name": "Negacion de acciones (sin logs)",
            "description": "API no registra acciones, permitiendo negacion posterior",
            "check": "logging",
            "check_source": "none",
        },
        {
            "stride": "I",
            "name": "Exposicion de datos via API",
            "description": "Endpoints exponen datos sensibles sin autorizacion",
            "check": "idor",
            "check_source": "active_scanner",
        },
        {
            "stride": "D",
            "name": "Denegacion de servicio via API",
            "description": "Endpoints costosos sin rate limiting permiten DoS",
            "check": "rate_limiting",
            "check_source": "scope_manager",
        },
        {
            "stride": "E",
            "name": "Elevacion de privilegios via API",
            "description": "Endpoints de admin accesibles por usuarios normales",
            "check": "authorization",
            "check_source": "static_analysis",
        },
    ],
    "frontend": [
        {
            "stride": "S",
            "name": "Suplantacion via cookies debiles",
            "description": "Cookies de sesion sin flags Secure/HttpOnly",
            "check": "cookie_flags",
            "check_source": "active_scanner",
        },
        {
            "stride": "T",
            "name": "Modificacion del DOM (XSS)",
            "description": "Inyeccion de scripts permite modificar el DOM del usuario",
            "check": "xss",
            "check_source": "static_analysis",
        },
        {
            "stride": "I",
            "name": "Exposicion de datos en frontend",
            "description": "Datos sensibles expuestos en HTML/JS del cliente",
            "check": "data_exposure",
            "check_source": "static_analysis",
        },
    ],
    "auth": [
        {
            "stride": "S",
            "name": "Suplantacion por autenticacion debil",
            "description": "Passwords debiles o sin hashing seguro",
            "check": "weak_auth",
            "check_source": "static_analysis",
        },
        {
            "stride": "E",
            "name": "Elevacion de privilegios en auth",
            "description": "Roles no validados en el servidor",
            "check": "authorization",
            "check_source": "static_analysis",
        },
    ],
    "cicd": [
        {
            "stride": "T",
            "name": "Modificacion del pipeline CI/CD",
            "description": "Workflows alterados permiten ejecucion de codigo malicioso",
            "check": "gha_security",
            "check_source": "iac_analyzer",
        },
        {
            "stride": "E",
            "name": "Elevacion de privilegios en CI/CD",
            "description": "Secrets exposes en logs o permisos excesivos",
            "check": "gha_secrets",
            "check_source": "iac_analyzer",
        },
        {
            "stride": "I",
            "name": "Divulgacion de secretos en CI/CD",
            "description": "Secretos hardcodeados en workflows",
            "check": "hardcoded_secrets",
            "check_source": "static_analysis",
        },
    ],
    "container": [
        {
            "stride": "E",
            "name": "Contenedor privilegiados",
            "description": "Contenedor con privileged:true da acceso al host",
            "check": "k8s_privileged",
            "check_source": "iac_analyzer",
        },
        {
            "stride": "I",
            "name": "Secretos en imagen de contenedor",
            "description": "Secretos hardcodeados en Dockerfile",
            "check": "docker_secrets",
            "check_source": "iac_analyzer",
        },
        {
            "stride": "T",
            "name": "Imagen flotante (:latest)",
            "description": "Imagen :latest no reproducible, puede ser comprometida",
            "check": "docker_latest",
            "check_source": "iac_analyzer",
        },
    ],
}

# Mapeo de checks a su disponibilidad en el escaner
CHECK_AVAILABILITY: Dict[str, Dict[str, Any]] = {
    "sql_injection": {
        "available": True,
        "module": "static_analysis",
        "rules": ["SQL001", "JS006"],
    },
    "xss": {
        "available": True,
        "module": "static_analysis",
        "rules": ["XSS001", "JS005"],
    },
    "path_traversal": {
        "available": True,
        "module": "static_analysis",
        "rules": ["PATH001"],
    },
    "idor": {"available": True, "module": "active_scanner", "rules": ["differential"]},
    "jwt_weak": {"available": True, "module": "static_analysis", "rules": ["JWT001"]},
    "tls_verification": {
        "available": True,
        "module": "static_analysis",
        "rules": ["TLS001"],
    },
    "hardcoded_secrets": {
        "available": True,
        "module": "static_analysis",
        "rules": ["SEC001", "DOCK002"],
    },
    "authorization": {
        "available": True,
        "module": "static_analysis",
        "rules": ["AUTH001"],
    },
    "cookie_flags": {
        "available": True,
        "module": "active_scanner",
        "rules": ["cookie_check"],
    },
    "rate_limiting": {"available": False, "module": "scope_manager", "rules": []},
    "cache_poisoning": {"available": False, "module": "none", "rules": []},
    "message_tampering": {"available": False, "module": "none", "rules": []},
    "file_upload": {"available": False, "module": "none", "rules": []},
    "logging": {"available": False, "module": "none", "rules": []},
    "weak_auth": {"available": False, "module": "none", "rules": []},
    "data_exposure": {"available": False, "module": "none", "rules": []},
    "gha_security": {
        "available": True,
        "module": "iac_analyzer",
        "rules": ["GHA001", "GHA002"],
    },
    "gha_secrets": {"available": True, "module": "iac_analyzer", "rules": ["GHA004"]},
    "k8s_privileged": {
        "available": True,
        "module": "iac_analyzer",
        "rules": ["K8S001"],
    },
    "docker_secrets": {
        "available": True,
        "module": "iac_analyzer",
        "rules": ["DOCK002"],
    },
    "docker_latest": {
        "available": True,
        "module": "iac_analyzer",
        "rules": ["DOCK004"],
    },
}

# Patrones para detectar componentes desde manifiestos
COMPONENT_PATTERNS: Dict[str, Dict[str, Any]] = {
    "database": {
        "patterns": [r"postgres|mysql|mariadb|mongodb|redis.*db|sqlite|pg\b"],
        "files": [
            "docker-compose.yml",
            "docker-compose.yaml",
            "requirements.txt",
            "package.json",
        ],
    },
    "cache": {
        "patterns": [r"redis|memcached|elasticache"],
        "files": [
            "docker-compose.yml",
            "docker-compose.yaml",
            "requirements.txt",
            "package.json",
        ],
    },
    "queue": {
        "patterns": [r"rabbitmq|kafka|celery|rq\b|bull\b|beanstalkd"],
        "files": [
            "docker-compose.yml",
            "docker-compose.yaml",
            "requirements.txt",
            "package.json",
        ],
    },
    "storage": {
        "patterns": [r"s3|blob|azure.*storage|minio|fs\b|upload"],
        "files": ["docker-compose.yml", "requirements.txt", "package.json"],
    },
    "api": {
        "patterns": [r"fastapi|flask|django|express|koa|rest|graphql|@app\.route|@router\."],
        "files": ["*.py", "*.js", "*.ts"],
    },
    "frontend": {
        "patterns": [r"react|vue|angular|svelte|next\.js|html"],
        "files": ["package.json", "*.html", "*.jsx", "*.tsx"],
    },
    "auth": {
        "patterns": [r"passport|jsonwebtoken|jwt|flask-login|django.auth|oauth"],
        "files": ["requirements.txt", "package.json", "*.py"],
    },
    "cicd": {
        "patterns": [],
        "files": [".github/workflows/*.yml", ".github/workflows/*.yaml"],
    },
    "container": {
        "patterns": [],
        "files": ["Dockerfile", "docker-compose.yml", "*.yaml", "*.yml", "*.tf"],
    },
}


@dataclass
class Component:
    """Componente detectado en el objetivo."""

    component_type: str
    evidence_files: List[str] = field(default_factory=list)
    confidence: str = "medium"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.component_type,
            "evidence_files": self.evidence_files,
            "confidence": self.confidence,
        }


@dataclass
class ThreatCandidate:
    """Candidato de amenaza STRIDE."""

    component_type: str
    stride: str
    name: str
    description: str
    check: str
    check_available: bool
    check_module: str
    check_rules: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "component": self.component_type,
            "stride": self.stride,
            "name": self.name,
            "description": self.description,
            "check": self.check,
            "check_available": self.check_available,
            "check_module": self.check_module,
            "check_rules": self.check_rules,
        }


@dataclass
class StrideResult:
    """Resultado del analisis STRIDE."""

    components: List[Component] = field(default_factory=list)
    threats: List[ThreatCandidate] = field(default_factory=list)
    gaps: List[ThreatCandidate] = field(default_factory=list)  # Amenazas sin check
    covered: List[ThreatCandidate] = field(default_factory=list)  # Amenazas con check
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "components": [c.to_dict() for c in self.components],
            "threats": [t.to_dict() for t in self.threats],
            "gaps": [t.to_dict() for t in self.gaps],
            "covered": [t.to_dict() for t in self.covered],
            "limitations": self.limitations,
            "summary": {
                "total_components": len(self.components),
                "total_threats": len(self.threats),
                "covered": len(self.covered),
                "gaps": len(self.gaps),
            },
        }


class StrideAnalyzer:
    """
    Analizador de threat modeling STRIDE ligero.

    Inventaria componentes desde manifiestos y genera candidatos de
    amenazas STRIDE mapeados a checks concretos del escaner.
    """

    def __init__(self) -> None:
        self.heuristics_version = "1.0"

    def analyze_directory(self, dir_path: str) -> StrideResult:
        """
        Analiza un directorio y genera el reporte STRIDE.

        Args:
            dir_path: Ruta del directorio a analizar

        Returns:
            StrideResult con componentes, amenazas, checks y brechas
        """
        root = Path(dir_path)
        result = StrideResult()

        if not root.exists():
            result.limitations.append(f"Directorio no encontrado: {dir_path}")
            return result

        # 1. Detectar componentes
        components = self._detect_components(root)
        result.components = components

        if not components:
            result.limitations.append("No se detectaron componentes conocidos en el objetivo")
            return result

        # 2. Generar candidatos STRIDE por componente
        all_threats: List[ThreatCandidate] = []
        for component in components:
            threats = self._generate_threats(component.component_type)
            all_threats.extend(threats)

        result.threats = all_threats

        # 3. Separar amenazas cubiertas vs brechas
        for threat in all_threats:
            availability = CHECK_AVAILABILITY.get(threat.check, {"available": False, "module": "none", "rules": []})
            threat.check_available = availability["available"]
            threat.check_module = availability["module"]
            threat.check_rules = availability["rules"]

            if threat.check_available:
                result.covered.append(threat)
            else:
                result.gaps.append(threat)

        # 4. Documentar limitaciones
        if result.gaps:
            result.limitations.append(f"{len(result.gaps)} amenazas STRIDE sin check disponible en el escaner actual")

        return result

    def _detect_components(self, root: Path) -> List[Component]:
        """Detecta componentes presentes en el directorio."""
        components: List[Component] = []
        detected: Set[str] = set()

        # Leer todos los archivos de manifiesto y codigo relevantes
        all_content: Dict[str, str] = {}

        for pattern_name, pattern_info in COMPONENT_PATTERNS.items():
            files_to_check = pattern_info["files"]
            patterns = pattern_info["patterns"]

            for file_pattern in files_to_check:
                if "*" in file_pattern:
                    # Glob pattern
                    for fp in root.rglob(file_pattern.replace("*", "*")):
                        if fp.is_file():
                            try:
                                content = fp.read_text(encoding="utf-8", errors="replace")
                                all_content[str(fp)] = content
                            except OSError as exc:
                                logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)
                else:
                    # Nombre exacto
                    fp = root / file_pattern
                    if fp.is_file():
                        try:
                            content = fp.read_text(encoding="utf-8", errors="replace")
                            all_content[str(fp)] = content
                        except OSError as exc:
                            logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)

        # Tambien leer archivos de workflows de GitHub Actions
        gha_dir = root / ".github" / "workflows"
        if gha_dir.is_dir():
            for fp in gha_dir.rglob("*.y*ml"):
                try:
                    all_content[str(fp)] = fp.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)

        # Detectar Dockerfile
        for fp in root.rglob("Dockerfile*"):
            if fp.is_file():
                try:
                    all_content[str(fp)] = fp.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)

        # Evaluar cada componente
        for comp_type, pattern_info in COMPONENT_PATTERNS.items():
            if comp_type in detected:
                continue

            evidence_files: List[str] = []
            patterns = pattern_info["patterns"]

            for fp_str, content in all_content.items():
                # Verificar si el archivo coincide con los files del componente
                file_match = False
                for file_pattern in pattern_info["files"]:
                    if "*" in file_pattern:
                        import fnmatch

                        if fnmatch.fnmatch(Path(fp_str).name, file_pattern):
                            file_match = True
                            break
                    elif Path(fp_str).name == file_pattern or file_pattern in fp_str:
                        file_match = True
                        break

                # Para cicd y container, los files son patrones especiales
                if comp_type == "cicd" and ".github/workflows" in fp_str:
                    file_match = True
                if comp_type == "container" and ("Dockerfile" in fp_str or fp_str.endswith((".yml", ".yaml", ".tf"))):
                    file_match = True

                if not file_match and not patterns:
                    continue

                # Buscar patrones de contenido
                if patterns:
                    for pat in patterns:
                        if re.search(pat, content, re.IGNORECASE):
                            evidence_files.append(fp_str)
                            break
                elif file_match:
                    evidence_files.append(fp_str)

            if evidence_files:
                confidence = "high" if len(evidence_files) >= 2 else "medium"
                components.append(
                    Component(
                        component_type=comp_type,
                        evidence_files=evidence_files[:5],  # Max 5 evidencias
                        confidence=confidence,
                    )
                )
                detected.add(comp_type)

        return components

    def _generate_threats(self, component_type: str) -> List[ThreatCandidate]:
        """Genera candidatos STRIDE para un tipo de componente."""
        heuristics = STRIDE_HEURISTICS.get(component_type, [])
        threats: List[ThreatCandidate] = []

        for h in heuristics:
            threats.append(
                ThreatCandidate(
                    component_type=component_type,
                    stride=h["stride"],
                    name=h["name"],
                    description=h["description"],
                    check=h["check"],
                    check_available=False,  # Se completa en analyze_directory
                    check_module="",
                )
            )

        return threats

    def get_stride_legend(self) -> Dict[str, str]:
        """Legenda de las categorias STRIDE."""
        return {
            "S": "Spoofing - Suplantacion de identidad",
            "T": "Tampering - Modificacion de datos",
            "R": "Repudiation - Negacion de acciones",
            "I": "Information Disclosure - Divulgacion de informacion",
            "D": "Denial of Service - Denegacion de servicio",
            "E": "Elevation of Privilege - Elevacion de privilegios",
        }
