#!/usr/bin/env python3
import logging

"""Offline CLI. python scripts/audit.py --help"""

import argparse
from typing import Any, cast, Optional
import json
import os
from pathlib import Path
import sys
import zipfile

sys.dont_write_bytecode = True
# Keep package-qualified imports available when invoked as a file from any cwd.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from security_auditor.engine import analyze
from security_auditor.reporting import write_outputs, legacy_report
from security_auditor.safeio import extract_zip
from security_auditor.scanners import plans
from security_auditor.validation import validate_skill
from security_auditor.sources import project_source

# Import core security components
try:
    from scripts.core.scope_manager import ScopeManager, ScopeConfig
    from scripts.core.engagement_manager import EngagementManager

    SCOPE_AVAILABLE = True
except ImportError:
    SCOPE_AVAILABLE = False


def main(argv: Optional[list[str]] = None) -> Any:
    from scripts.core.logging_utils import configure_logging

    configure_logging()
    parser = argparse.ArgumentParser(
        description="Security Advisor Auditor v2.3.0: Análisis de seguridad (estático + activo)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Análisis estático (original)
  python scripts/audit.py scan /ruta/repo --output ./informe --mode DEEP

  # Escaneo activo de URL
  python scripts/audit.py scan https://example.com --output ./informe --active

  # Escaneo con autenticación
  python scripts/audit.py scan https://example.com --output ./informe --active --session admin

  # Escaneo con Nuclei
  python scripts/audit.py scan https://example.com --output ./informe --active --nuclei

  # Fuzzing de parámetros
  python scripts/audit.py fuzz https://example.com/api --param id --output ./fuzz-results

  # Explotación controlada (requiere permiso)
  python scripts/audit.py exploit https://example.com/api?id=1 --vuln sqli --permission-file permissions.json

  # Gestión de Bug Bounty
  python scripts/audit.py bugbounty add-program --name "Example Inc" --scope example.com
  python scripts/audit.py bugbounty add-finding --program "Example Inc" --file ./informe/audit.json

  # Reportes avanzados
  python scripts/audit.py report ./informe/audit.json --output ./reporte-final --format html

  # Validación de skill
  python scripts/audit.py validate-skill .

  # Herramientas disponibles
  python scripts/audit.py tools
        """,
    )

    commands = parser.add_subparsers(dest="command", required=True)

    # Global security options
    parser.add_argument("--scope-config", type=str, help="Archivo de configuracion de alcance (JSON)")
    parser.add_argument("--engagement-id", type=str, help="ID del engagement para autorizacion")
    parser.add_argument("--engagement-file", type=str, help="Archivo de engagements (JSON)")
    parser.add_argument(
        "--no-scope-validation",
        action="store_true",
        help="Deshabilitar validacion de alcance (NO RECOMENDADO)",
    )
    parser.add_argument(
        "--lang",
        type=str,
        default="es",
        choices=["es", "en"],
        help="Idioma de los mensajes (es, en). Default: es",
    )

    # ========================================================================
    # SCAN COMMAND - Análisis completo (estático + activo)
    # ========================================================================
    scan = commands.add_parser("scan", help="Análisis completo: estático y/o activo")
    scan.add_argument("target", type=str, help="Ruta del repositorio o URL del objetivo")
    scan.add_argument("--output", type=Path, required=True, help="Directorio de salida")

    # Static analysis options
    scan.add_argument(
        "--mode",
        choices=("QUICK", "STANDARD", "DEEP"),
        default="QUICK",
        help="Modo de análisis estático (QUICK, STANDARD, DEEP)",
    )
    scan.add_argument("--max-file-bytes", type=int, default=1_000_000)
    scan.add_argument("--max-files", type=int, default=10000)
    scan.add_argument("--max-total-bytes", type=int, default=20_000_000)
    scan.add_argument("--max-depth", type=int, default=64)
    scan.add_argument("--max-seconds", type=float, default=30)
    scan.add_argument(
        "--max-memory-bytes",
        type=int,
        default=128_000_000,
        help="Límite de memoria del subproceso parser y presupuesto estimado AST",
    )
    scan.add_argument("--max-findings", type=int, default=10000)
    scan.add_argument("--max-ast-nodes", type=int, default=50000)
    scan.add_argument("--max-call-depth", type=int, default=4)
    scan.add_argument(
        "--legacy-report",
        action="store_true",
        help="Exportar únicamente campos del contrato v2.0",
    )
    scan.add_argument(
        "--with-analyzers",
        action="store_true",
        help="Ejecutar analizadores adicionales (JS, TS, PHP, IaC) y guardar resultados aparte",
    )
    scan.add_argument("--plugins-dir", type=str, help="Directorio con plugins de reglas custom (.py)")
    scan.add_argument(
        "--pi-scan",
        action="store_true",
        help="Escanear prompt injection embebida en codigo fuente",
    )

    # Active scanning options
    scan.add_argument("--active", action="store_true", help="Habilitar escaneo activo")
    scan.add_argument("--session", type=str, help="Nombre de la sesión autenticada")
    scan.add_argument("--nuclei", action="store_true", help="Ejecutar Nuclei (requiere instalación)")
    scan.add_argument("--nuclei-templates", type=str, help="Plantillas de Nuclei (ej: sqli,xss)")
    scan.add_argument("--fuzz", action="store_true", help="Habilitar fuzzing de parámetros")
    scan.add_argument("--fuzz-params", type=str, help="Parámetros a fuzzar (ej: id,user,token)")
    scan.add_argument(
        "--scan-js",
        action="store_true",
        default=True,
        help="Escanear archivos JavaScript",
    )
    scan.add_argument("--scan-forms", action="store_true", default=True, help="Escanear formularios")
    scan.add_argument("--scan-headers", action="store_true", default=True, help="Escanear headers")
    scan.add_argument("--scan-cookies", action="store_true", default=True, help="Escanear cookies")

    # ========================================================================
    # FUZZ COMMAND - Fuzzing de parámetros
    # ========================================================================
    fuzz = commands.add_parser("fuzz", help="Fuzzing de parámetros para detectar vulnerabilidades")
    fuzz.add_argument("target", type=str, help="URL del objetivo")
    fuzz.add_argument("--output", type=Path, required=True, help="Directorio de salida")
    fuzz.add_argument(
        "--param",
        type=str,
        action="append",
        help="Parámetro a fuzzar (puede repetirse)",
    )
    fuzz.add_argument("--params", type=str, help="Lista de parámetros separados por comas")
    fuzz.add_argument("--wordlist", type=str, help="Ruta al wordlist personalizado")
    fuzz.add_argument(
        "--vuln-types",
        type=str,
        default="sqli,xss,ssrf,rce,lfi,idor",
        help="Tipos de vulnerabilidades a probar (ej: sqli,xss)",
    )
    fuzz.add_argument(
        "--methods",
        type=str,
        default="GET,POST",
        help="Métodos HTTP a probar (ej: GET,POST,PUT)",
    )
    fuzz.add_argument("--session", type=str, help="Nombre de la sesión autenticada")
    fuzz.add_argument("--threads", type=int, default=5, help="Número de hilos")
    fuzz.add_argument("--timeout", type=int, default=30, help="Timeout en segundos")
    fuzz.add_argument("--delay", type=float, default=0.1, help="Retraso entre requests")

    # ========================================================================
    # EXPLOIT COMMAND - Explotación controlada
    # ========================================================================
    exploit = commands.add_parser("exploit", help="Explotación controlada de vulnerabilidades")
    exploit.add_argument("target", type=str, help="URL del objetivo")
    exploit.add_argument(
        "--vuln",
        type=str,
        required=True,
        choices=[
            "sqli",
            "xss",
            "ssrf",
            "rce",
            "lfi",
            "rfi",
            "idor",
            "xxe",
            "csrf",
            "command-injection",
            "path-traversal",
            "open-redirect",
        ],
        help="Tipo de vulnerabilidad",
    )
    exploit.add_argument("--param", type=str, default="", help="Parámetro vulnerable")
    exploit.add_argument("--payload", type=str, default="", help="Payload personalizado")
    exploit.add_argument(
        "--method",
        type=str,
        default="GET",
        choices=["GET", "POST", "PUT", "DELETE", "PATCH"],
        help="Método HTTP",
    )
    exploit.add_argument("--session", type=str, help="Nombre de la sesión autenticada")
    exploit.add_argument(
        "--permission-file",
        type=str,
        required=True,
        help="Archivo de permisos (obligatorio para explotación)",
    )
    exploit.add_argument("--output", type=Path, help="Directorio de salida para resultados")
    exploit.add_argument("--generate-poc", action="store_true", help="Generar PoC automático")

    # ========================================================================
    # BUGBOUNTY COMMAND - Gestión de Bug Bounty
    # ========================================================================
    bugbounty = commands.add_parser("bugbounty", help="Gestión de programas de Bug Bounty")
    bugbounty_sub = bugbounty.add_subparsers(dest="bb_command", required=True)

    # Add program
    add_program = bugbounty_sub.add_parser("add-program", help="Agregar un programa de Bug Bounty")
    add_program.add_argument("--name", type=str, required=True, help="Nombre del programa")
    add_program.add_argument(
        "--scope",
        type=str,
        required=True,
        help="Scope (ej: example.com,api.example.com)",
    )
    add_program.add_argument("--rules", type=str, help="Reglas del programa")
    add_program.add_argument(
        "--platform",
        type=str,
        choices=["hackerone", "bugcrowd", "intigriti", "other"],
        help="Plataforma de Bug Bounty",
    )
    add_program.add_argument("--api-token", type=str, help="API token para la plataforma")

    # Add finding
    add_finding = bugbounty_sub.add_parser("add-finding", help="Agregar un hallazgo a un programa")
    add_finding.add_argument("--program", type=str, required=True, help="Nombre del programa")
    add_finding.add_argument("--file", type=Path, required=True, help="Archivo audit.json con hallazgos")
    add_finding.add_argument("--finding-id", type=str, help="ID específico del hallazgo")
    add_finding.add_argument(
        "--severity",
        type=str,
        choices=["info", "low", "medium", "high", "critical"],
        help="Severidad del hallazgo",
    )

    # List programs
    bugbounty_sub.add_parser("list-programs", help="Listar programas configurados")

    # List findings
    list_findings = bugbounty_sub.add_parser("list-findings", help="Listar hallazgos de un programa")
    list_findings.add_argument("--program", type=str, help="Nombre del programa (opcional)")

    # Generate report
    gen_report = bugbounty_sub.add_parser("generate-report", help="Generar reporte para Bug Bounty")
    gen_report.add_argument("--finding-id", type=str, required=True, help="ID del hallazgo")
    gen_report.add_argument(
        "--format",
        type=str,
        default="markdown",
        choices=["markdown", "html", "json"],
        help="Formato del reporte",
    )
    gen_report.add_argument("--output", type=Path, help="Archivo de salida")
    gen_report.add_argument(
        "--platform",
        type=str,
        choices=["hackerone", "bugcrowd", "generic"],
        help="Formato específico de la plataforma",
    )

    # Submit to platform
    submit = bugbounty_sub.add_parser("submit", help="Enviar reporte a plataforma de Bug Bounty")
    submit.add_argument("--finding-id", type=str, required=True, help="ID del hallazgo")
    submit.add_argument(
        "--platform",
        type=str,
        required=True,
        choices=["hackerone", "bugcrowd"],
        help="Plataforma de destino",
    )
    submit.add_argument("--program-handle", type=str, required=True, help="Handle del programa")
    submit.add_argument("--api-token", type=str, required=True, help="API token")
    submit.add_argument("--dry-run", action="store_true", help="Simular envío sin enviar")

    # ========================================================================
    # IDOR COMMAND - Detección Diferencial IDOR/BOLA (M15)
    # ========================================================================
    idor = commands.add_parser("idor", help="Detección de IDOR/BOLA mediante testing diferencial")
    idor.add_argument("target", type=str, help="URL base del objetivo")
    idor.add_argument(
        "--session1",
        type=str,
        required=True,
        help="Nombre de la primera sesión (ej: admin)",
    )
    idor.add_argument(
        "--session2",
        type=str,
        required=True,
        help="Nombre de la segunda sesión (ej: user)",
    )
    idor.add_argument(
        "--endpoints",
        type=str,
        help="Lista de endpoints a probar (separados por comas)",
    )
    idor.add_argument(
        "--methods",
        type=str,
        default="GET,POST,PUT,DELETE",
        help="Métodos HTTP a probar (ej: GET,POST)",
    )
    idor.add_argument("--output", type=Path, required=True, help="Directorio de salida")
    idor.add_argument("--timeout", type=int, default=30, help="Timeout en segundos")
    idor.add_argument("--delay", type=float, default=0.5, help="Retraso entre requests (segundos)")
    idor.add_argument(
        "--max-endpoints",
        type=int,
        default=50,
        help="Máximo número de endpoints a probar",
    )

    # ========================================================================
    # CVSS COMMAND - Calculadora CVSS 3.1 (M16)
    # ========================================================================
    cvss = commands.add_parser("cvss", help="Calculadora CVSS 3.1")
    cvss.add_argument(
        "vector",
        type=str,
        nargs="?",
        default="",
        help='Vector CVSS (ej: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")',
    )
    cvss.add_argument(
        "--av",
        type=str,
        default="N",
        choices=["N", "A", "L", "P"],
        help="Attack Vector (N, A, L, P)",
    )
    cvss.add_argument(
        "--ac",
        type=str,
        default="L",
        choices=["L", "H"],
        help="Attack Complexity (L, H)",
    )
    cvss.add_argument(
        "--pr",
        type=str,
        default="N",
        choices=["N", "L", "H"],
        help="Privileges Required (N, L, H)",
    )
    cvss.add_argument(
        "--ui",
        type=str,
        default="N",
        choices=["N", "R"],
        help="User Interaction (N, R)",
    )
    cvss.add_argument("--s", type=str, default="U", choices=["U", "C"], help="Scope (U, C)")
    cvss.add_argument(
        "--c",
        type=str,
        default="N",
        choices=["N", "L", "H"],
        help="Confidentiality (N, L, H)",
    )
    cvss.add_argument(
        "--i",
        type=str,
        default="N",
        choices=["N", "L", "H"],
        help="Integrity (N, L, H)",
    )
    cvss.add_argument(
        "--a",
        type=str,
        default="N",
        choices=["N", "L", "H"],
        help="Availability (N, L, H)",
    )
    cvss.add_argument("--vuln-type", type=str, help="Tipo de vulnerabilidad (sqli, xss, idor, etc.)")
    cvss.add_argument("--json", action="store_true", help="Salida en formato JSON")

    # ========================================================================
    # IAC COMMAND - Análisis de Infraestructura como Código (M13)
    # ========================================================================
    iac = commands.add_parser("iac", help="Análisis de IaC: Dockerfile, K8s, Terraform, GitHub Actions")
    iac.add_argument("target", type=str, help="Directorio a escanear")
    iac.add_argument("--output", type=Path, required=True, help="Directorio de salida")
    iac.add_argument(
        "--format",
        type=str,
        default="json",
        choices=["json", "markdown"],
        help="Formato de salida",
    )

    # ========================================================================
    # OOB COMMAND - Canal out-of-band para vulnerabilidades ciegas (M11)
    # ========================================================================
    oob = commands.add_parser("oob", help="Servidor OOB para callbacks de vulnerabilidades ciegas")
    oob.add_argument("--output", type=Path, help="Directorio de salida para callbacks")
    oob.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="Timeout en segundos para esperar callbacks",
    )

    # ========================================================================
    # SCA COMMAND - Software Composition Analysis (M12)
    # ========================================================================
    sca = commands.add_parser("sca", help="SCA: SBOM CycloneDX + advisories OSV")
    sca.add_argument(
        "--requirements",
        type=Path,
        default=Path("requirements.txt"),
        help="Archivo requirements.txt a auditar",
    )
    sca.add_argument("--output", type=Path, required=True, help="Directorio de salida")
    sca.add_argument(
        "--online",
        action="store_true",
        help="Consultar OSV.dev online (requiere alcance autorizado)",
    )

    # ========================================================================
    # AI-DEFENSE COMMAND - Detección de ataques de IA adversaria
    # ========================================================================
    ai_defense = commands.add_parser("ai-defense", help="Detección de ataques de IA adversaria")
    ai_defense.add_argument(
        "text",
        type=str,
        nargs="?",
        default="",
        help="Texto a analizar para detectar patrones de IA adversaria",
    )
    ai_defense.add_argument("--input-file", type=str, help="Archivo de entrada con texto a analizar")
    ai_defense.add_argument(
        "--monitor",
        action="store_true",
        help="Modo monitor: analizar múltiples requests (para integración con APIs)",
    )
    ai_defense.add_argument(
        "--block-severity",
        type=str,
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Severidad mínima para bloquear (CRITICAL, HIGH, MEDIUM, LOW, INFO)",
    )
    ai_defense.add_argument(
        "--list-patterns",
        action="store_true",
        help="Listar todos los patrones de detección",
    )
    ai_defense.add_argument(
        "--pattern-type",
        type=str,
        choices=[
            "PROMPT_INJECTION",
            "JAILBREAK",
            "DATA_EXFILTRATION",
            "CODE_INJECTION",
            "MODEL_MANIPULATION",
            "DENIAL_OF_SERVICE",
        ],
        help="Filtrar patrones por tipo de amenaza",
    )
    ai_defense.add_argument(
        "--output",
        type=str,
        default="./ai-defense-results",
        help="Directorio de salida para reportes",
    )
    ai_defense.add_argument("--json", action="store_true", help="Salida en formato JSON")

    # ========================================================================
    # AUTH COMMAND - Gestión de autenticación
    # ========================================================================
    auth = commands.add_parser("auth", help="Gestión de autenticación")
    auth_sub = auth.add_subparsers(dest="auth_command", required=True)

    # Add session
    add_session = auth_sub.add_parser("add-session", help="Agregar una sesión autenticada")
    add_session.add_argument("--name", type=str, required=True, help="Nombre de la sesión")
    add_session.add_argument("--cookies", type=str, help='Cookies (ej: "session=abc; auth=xyz")')
    add_session.add_argument("--headers", type=str, help="Headers (JSON)")
    add_session.add_argument("--token", type=str, help="Bearer token")
    add_session.add_argument("--username", type=str, help="Usuario para Basic Auth")
    add_session.add_argument("--password", type=str, help="Contraseña para Basic Auth")
    add_session.add_argument("--base-url", type=str, help="URL base del objetivo")
    add_session.add_argument(
        "--auth-type",
        type=str,
        default="cookie",
        choices=["cookie", "bearer", "basic", "oauth2"],
        help="Tipo de autenticación",
    )

    # List sessions
    auth_sub.add_parser("list-sessions", help="Listar sesiones guardadas")

    # Remove session
    remove_session = auth_sub.add_parser("remove-session", help="Eliminar una sesión")
    remove_session.add_argument("--name", type=str, required=True, help="Nombre de la sesión")

    # OAuth2 token
    oauth_token = auth_sub.add_parser("oauth2-token", help="Obtener token OAuth2")
    oauth_token.add_argument("--token-url", type=str, required=True, help="URL del endpoint de token")
    oauth_token.add_argument("--client-id", type=str, required=True, help="Client ID")
    oauth_token.add_argument("--client-secret", type=str, required=True, help="Client secret")
    oauth_token.add_argument("--scope", type=str, help="Scope solicitado")
    oauth_token.add_argument("--grant-type", type=str, default="client_credentials", help="Tipo de grant")

    # ========================================================================
    # REPORT COMMAND - Reportes avanzados
    # ========================================================================
    report = commands.add_parser("report", help="Generación de reportes avanzados")
    report.add_argument("input", type=Path, help="Archivo audit.json de entrada")
    report.add_argument("--output", type=Path, required=True, help="Directorio o archivo de salida")
    report.add_argument(
        "--format",
        type=str,
        default="json",
        choices=["markdown", "html", "pdf", "json", "sarif"],
        help="Formato del reporte",
    )
    report.add_argument("--template", type=str, help="Plantilla personalizada")
    report.add_argument(
        "--include-false-positives",
        action="store_true",
        help="Incluir falsos positivos",
    )
    report.add_argument("--severity-filter", type=str, help="Filtrar por severidad (ej: high,critical)")

    # ========================================================================
    # POC COMMAND - Generación de PoCs
    # ========================================================================
    poc = commands.add_parser("poc", help="Generación de Proof of Concepts")
    poc.add_argument("finding-id", type=str, help="ID del hallazgo")
    poc.add_argument("--input", type=Path, required=True, help="Archivo audit.json")
    poc.add_argument("--output", type=Path, help="Archivo de salida (default: poc_{finding-id}.py)")
    poc.add_argument(
        "--language",
        type=str,
        default="python",
        choices=["python", "bash", "curl"],
        help="Lenguaje del PoC",
    )
    poc.add_argument("--target", type=str, help="URL del objetivo (sobreescribe el del hallazgo)")

    # ========================================================================
    # Original commands (backward compatibility)
    # ========================================================================
    validate = commands.add_parser("validate-skill", help="Validar skill")
    validate.add_argument("skill", type=Path)

    extract = commands.add_parser("extract-zip", help="Extraer archivo ZIP")
    extract.add_argument("archive", type=Path)
    extract.add_argument("--output", type=Path, required=True)

    # ========================================================================
    # VERIFY-EVIDENCE COMMAND - Verificacion de cadena de evidencias (M19)
    # ========================================================================
    verify_evidence = commands.add_parser("verify-evidence", help="Verificar cadena de hash de evidencias (M19)")
    verify_evidence.add_argument("storage", type=Path, help="Archivo JSON de evidencias a verificar")
    verify_evidence.add_argument("--json", action="store_true", help="Salida en formato JSON")

    # ========================================================================
    # THREAT-MODEL COMMAND - Threat modeling STRIDE (M20)
    # ========================================================================
    threat_model = commands.add_parser(
        "threat-model",
        help="Threat modeling STRIDE: inventar componentes y mapear amenazas a checks",
    )
    threat_model.add_argument("target", type=str, help="Directorio del objetivo a analizar")
    threat_model.add_argument("--output", type=Path, help="Directorio de salida para el reporte")
    threat_model.add_argument("--json", action="store_true", help="Salida en formato JSON")

    # ========================================================================
    # OWASP-COVERAGE COMMAND - Coverage OWASP Top 10 + ASVS (M17)
    # ========================================================================
    owasp_coverage = commands.add_parser(
        "owasp-coverage",
        help="Reporte de coverage OWASP Top 10 + ASVS desde findings JSON (M17)",
    )
    owasp_coverage.add_argument("findings", type=Path, help="Archivo JSON con findings a analizar")
    owasp_coverage.add_argument("--output", type=Path, help="Directorio de salida para el reporte")
    owasp_coverage.add_argument("--json", action="store_true", help="Salida en formato JSON")

    # ========================================================================
    # JS-HARVEST COMMAND - Descubrimiento de endpoints desde bundles JS (M18)
    # ========================================================================
    js_harvest = commands.add_parser("js-harvest", help="Extraer endpoints de bundles .js y .js.map (M18)")
    js_harvest.add_argument("target", type=str, help="Archivo .js, .js.map o directorio a analizar")
    js_harvest.add_argument("--output", type=Path, help="Directorio de salida para el reporte")
    js_harvest.add_argument("--base-url", type=str, help="URL base para filtrar por scope")
    js_harvest.add_argument("--json", action="store_true", help="Salida en formato JSON")

    # ========================================================================
    # DOM-VERIFY COMMAND - Verificacion XSS en DOM con Playwright (M14)
    # ========================================================================
    dom_verify = commands.add_parser(
        "dom-verify",
        help="Verificar XSS en DOM real con Playwright headless (M14, opcional)",
    )
    dom_verify.add_argument("url", type=str, help="URL a verificar")
    dom_verify.add_argument("--param", type=str, help="Parametro vulnerable para reflexion XSS")
    dom_verify.add_argument(
        "--payload",
        type=str,
        default="<script>alert('XSS')</script>",
        help="Payload a inyectar (para reflexion)",
    )
    dom_verify.add_argument("--output", type=Path, help="Directorio de salida para el reporte")
    dom_verify.add_argument("--json", action="store_true", help="Salida en formato JSON")

    # ========================================================================
    # PURPLE-LOOP COMMAND - Ciclo Red->Blue->Red automatizado
    # ========================================================================
    purple_loop = commands.add_parser(
        "purple-loop",
        help="Ciclo Purple Team: Red encuentra, Blue genera reglas, Red valida bloqueo",
    )
    purple_loop.add_argument("findings", type=Path, help="Archivo JSON con findings de Red Team")
    purple_loop.add_argument("--output", type=Path, help="Directorio de salida para reglas y reporte")
    purple_loop.add_argument(
        "--iterative",
        action="store_true",
        help="Modo iterativo: ajusta reglas que no bloquean",
    )
    purple_loop.add_argument("--json", action="store_true", help="Salida en formato JSON")

    # ========================================================================
    # SCAN-DIFF COMMAND - Comparar dos escaneos (detectar regresiones)
    # ========================================================================
    scan_diff = commands.add_parser(
        "scan-diff",
        help="Comparar dos reportes audit.json: nuevos, cerrados, persistentes",
    )
    scan_diff.add_argument("old", type=Path, help="Reporte audit.json mas viejo (baseline)")
    scan_diff.add_argument("new", type=Path, help="Reporte audit.json mas nuevo")
    scan_diff.add_argument("--output", type=Path, help="Directorio de salida para el reporte de diff")
    scan_diff.add_argument("--json", action="store_true", help="Salida en formato JSON")

    # ========================================================================
    # PLUGINS COMMAND - Gestion de plugins de reglas custom
    # ========================================================================
    plugins_cmd = commands.add_parser("plugins", help="Gestion de plugins de reglas custom")
    plugins_sub = plugins_cmd.add_subparsers(dest="plugins_command", required=True)

    plugins_list = plugins_sub.add_parser("list", help="Listar plugins cargados")
    plugins_list.add_argument("--plugins-dir", type=str, required=True, help="Directorio de plugins")
    plugins_list.add_argument("--json", action="store_true", help="Salida en formato JSON")

    plugins_example = plugins_sub.add_parser("create-example", help="Crear plugin de ejemplo")
    plugins_example.add_argument("path", type=Path, help="Ruta donde crear el plugin de ejemplo")

    # ========================================================================
    # COMPLIANCE COMMAND - Reportes de cumplimiento (PCI-DSS, HIPAA, GDPR, SOC2)
    # ========================================================================
    compliance = commands.add_parser(
        "compliance",
        help="Reportes de cumplimiento: mapea findings a controles PCI-DSS/HIPAA/GDPR/SOC2",
    )
    compliance.add_argument("findings", type=Path, help="Archivo JSON con findings")
    compliance.add_argument(
        "--standard",
        type=str,
        default="pci-dss",
        choices=["pci-dss", "hipaa", "gdpr", "soc2", "all"],
        help="Estandar de cumplimiento (default: pci-dss, all = todos)",
    )
    compliance.add_argument("--output", type=Path, help="Directorio de salida para el reporte")
    compliance.add_argument("--json", action="store_true", help="Salida en formato JSON")

    # ========================================================================
    # THREAT-INTEL COMMAND - Priorizacion con CISA KEV
    # ========================================================================
    threat_intel = commands.add_parser(
        "threat-intel",
        help="Priorizar findings con CISA KEV (vulnerabilidades explotadas activamente)",
    )
    threat_intel.add_argument("findings", type=Path, help="Archivo JSON con findings")
    threat_intel.add_argument("--kev-file", type=str, help="Archivo JSON local del catalogo CISA KEV")
    threat_intel.add_argument(
        "--online",
        action="store_true",
        help="Descargar catalogo KEV desde CISA (requiere red)",
    )
    threat_intel.add_argument("--output", type=Path, help="Directorio de salida para el reporte")
    threat_intel.add_argument("--json", action="store_true", help="Salida en formato JSON")

    # ========================================================================
    # PI-SCAN COMMAND - Detección de prompt injection en codigo fuente
    # ========================================================================
    pi_scan = commands.add_parser("pi-scan", help="Detectar prompt injection embebida en codigo fuente")
    pi_scan.add_argument("target", type=str, help="Archivo o directorio a escanear")
    pi_scan.add_argument("--output", type=Path, help="Directorio de salida para el reporte")
    pi_scan.add_argument("--json", action="store_true", help="Salida en formato JSON")
    pi_scan.add_argument("--list-patterns", action="store_true", help="Listar patrones de deteccion")

    # ========================================================================
    # GIT-SECRETS COMMAND - Detección de secrets en git history
    # ========================================================================
    git_secrets = commands.add_parser("git-secrets", help="Escanear git history en busca de secrets commitados")
    git_secrets.add_argument("repo", type=str, help="Ruta al repositorio git")
    git_secrets.add_argument("--max-commits", type=int, default=500, help="Maximo de commits a escanear")
    git_secrets.add_argument("--output", type=Path, help="Directorio de salida para el reporte")
    git_secrets.add_argument("--json", action="store_true", help="Salida en formato JSON")
    git_secrets.add_argument("--list-patterns", action="store_true", help="Listar patrones de deteccion")

    # ========================================================================
    # OPENAPI-SCAN COMMAND - Análisis de specs OpenAPI/Swagger
    # ========================================================================
    openapi_scan = commands.add_parser(
        "openapi-scan",
        help="Analizar specs OpenAPI/Swagger en busca de problemas de seguridad",
    )
    openapi_scan.add_argument("target", type=str, help="Archivo de spec o directorio")
    openapi_scan.add_argument("--output", type=Path, help="Directorio de salida para el reporte")
    openapi_scan.add_argument("--json", action="store_true", help="Salida en formato JSON")

    commands.add_parser("tools", help="Herramientas disponibles")

    # ========================================================================
    # Parse arguments and execute
    # ========================================================================
    args = parser.parse_args(argv)

    # Initialize i18n language
    try:
        from scripts.core.i18n import set_language

        set_language(getattr(args, "lang", "es"))
    except ImportError as exc:
        logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)

    # Initialize security components
    scope_manager = None
    engagement_manager = None
    network_scan = args.command in ("fuzz", "exploit", "idor") or (
        args.command == "scan" and args.target.startswith(("http://", "https://"))
    )
    if not SCOPE_AVAILABLE and (
        args.engagement_id or args.engagement_file or (network_scan and not args.no_scope_validation)
    ):
        print("Security controls unavailable; install requirements.txt.", file=sys.stderr)
        return 2
    if not args.no_scope_validation:
        if SCOPE_AVAILABLE:
            try:
                if args.scope_config:
                    with open(args.scope_config, encoding="utf-8") as scope_file:
                        scope_config = ScopeConfig.from_dict(json.load(scope_file))
                    scope_manager = ScopeManager(scope_config)
                else:
                    # Create default scope manager with basic protections
                    scope_manager = ScopeManager(ScopeConfig())
            except Exception as e:
                print(
                    "Could not initialize ScopeManager (" + type(e).__name__ + ").",
                    file=sys.stderr,
                )
                return 2

    # Explicit authorization remains enforced even if scope checks are disabled.
    try:
        if args.engagement_file:
            engagement_manager = EngagementManager(args.engagement_file)
        elif args.engagement_id:
            engagement_manager = EngagementManager()
    except Exception as e:
        print(
            "Could not initialize EngagementManager (" + type(e).__name__ + ").",
            file=sys.stderr,
        )
        return 2

    try:
        if args.command == "scan":
            # Handle both file paths and URLs
            if args.target.startswith(("http://", "https://")):
                # Active scanning for URLs
                _handle_active_scan(args, scope_manager, engagement_manager, args.engagement_id)
            else:
                # Static analysis for file paths
                _handle_static_scan(args)

        elif args.command == "fuzz":
            _handle_fuzzing(args, scope_manager, engagement_manager, args.engagement_id)

        elif args.command == "exploit":
            _handle_exploitation(args, scope_manager, engagement_manager, args.engagement_id)

        elif args.command == "bugbounty":
            _handle_bugbounty(args)

        elif args.command == "auth":
            _handle_auth(args)

        elif args.command == "report":
            _handle_report(args)

        elif args.command == "poc":
            _handle_poc(args)

        elif args.command == "idor":
            _handle_idor(args, scope_manager, engagement_manager, args.engagement_id)

        elif args.command == "cvss":
            _handle_cvss(args)

        elif args.command == "iac":
            _handle_iac(args)

        elif args.command == "oob":
            _handle_oob(args)

        elif args.command == "sca":
            _handle_sca(args)

        elif args.command == "verify-evidence":
            return _handle_verify_evidence(args)

        elif args.command == "threat-model":
            _handle_threat_model(args)

        elif args.command == "owasp-coverage":
            _handle_owasp_coverage(args)

        elif args.command == "js-harvest":
            _handle_js_harvest(args)

        elif args.command == "dom-verify":
            _handle_dom_verify(args)

        elif args.command == "purple-loop":
            _handle_purple_loop(args)

        elif args.command == "scan-diff":
            _handle_scan_diff(args)

        elif args.command == "plugins":
            _handle_plugins(args)

        elif args.command == "compliance":
            _handle_compliance(args)

        elif args.command == "threat-intel":
            _handle_threat_intel(args)

        elif args.command == "pi-scan":
            return _handle_pi_scan(args)

        elif args.command == "git-secrets":
            return _handle_git_secrets(args)

        elif args.command == "openapi-scan":
            return _handle_openapi_scan(args)

        elif args.command == "ai-defense":
            _handle_ai_defense(args)

        elif args.command == "validate-skill":
            with project_source(args.skill) as root:
                print(json.dumps(validate_skill(root), ensure_ascii=False))

        elif args.command == "extract-zip":
            extract_zip(args.archive, args.output)
            print("Extracción completada en destino nuevo")

        elif args.command == "tools":
            print(json.dumps(plans(), ensure_ascii=False, indent=2))

    except (
        ValueError,
        OSError,
        RuntimeError,
        KeyError,
        TypeError,
        zipfile.BadZipFile,
    ) as exc:
        # Do not echo source data, paths or malformed JSON that might contain secrets.
        print(
            "Operación rechazada (" + type(exc).__name__ + "). Comprueba formato, permisos, límites y destino nuevo.",
            file=sys.stderr,
        )
        return 2

    return 0


def _handle_static_scan(args: argparse.Namespace) -> None:
    """Handle static code analysis (original functionality)."""
    from pathlib import Path

    repository = Path(args.target)
    if not repository.is_dir():
        raise ValueError(f"El objetivo debe ser un directorio: {args.target}")

    data = analyze(
        repository,
        args.max_file_bytes,
        args.max_files,
        args.max_total_bytes,
        mode=args.mode,
        max_depth=args.max_depth,
        max_seconds=args.max_seconds,
        max_memory_bytes=args.max_memory_bytes,
        max_findings=args.max_findings,
        max_ast_nodes=args.max_ast_nodes,
        max_call_depth=args.max_call_depth,
    )

    if args.legacy_report:
        data = legacy_report(data)

    write_outputs(data, args.output, repository)
    print(f"Informe generado; observaciones registradas: {len(data['findings'])}")

    # Execute additional analyzers if requested
    if args.with_analyzers:
        _run_additional_analyzers(repository, args.output)

    # Run custom plugins if requested
    if getattr(args, "plugins_dir", None):
        _run_plugins(repository, args.output, args.plugins_dir)

    # Scan for prompt injection in source code if requested
    if getattr(args, "pi_scan", False):
        _run_pi_scan(repository, args.output)


def _run_additional_analyzers(repository: Any, output_dir: Any) -> None:
    """Run JS/TS/PHP/IaC analyzers and save results separately."""
    results = {}

    # IaC Analyzer
    try:
        from scripts.static_analysis.iac_analyzer import IaCAnalyzer

        iac = IaCAnalyzer()
        iac_result = iac.analyze_directory(repository)
        if iac_result.findings:
            results["iac"] = iac_result.to_dict()
            print(f"  [IaC] {len(iac_result.findings)} findings")
    except Exception as e:
        print(f"  [IaC] Error: {type(e).__name__}")

    # JS Analyzer
    try:
        from scripts.static_analysis.js_analyzer import JavaScriptAnalyzer

        js = JavaScriptAnalyzer()
        js_result = js.analyze_directory(repository)
        if js_result.findings:
            results["javascript"] = js_result.to_dict()
            print(f"  [JS] {len(js_result.findings)} findings")
    except Exception as e:
        print(f"  [JS] Error: {type(e).__name__}")

    # TS Analyzer
    try:
        from scripts.static_analysis.ts_analyzer import TypeScriptAnalyzer

        ts = TypeScriptAnalyzer()
        ts_result = ts.analyze_directory(repository)
        if ts_result.findings:
            results["typescript"] = ts_result.to_dict()
            print(f"  [TS] {len(ts_result.findings)} findings")
    except Exception as e:
        print(f"  [TS] Error: {type(e).__name__}")

    # PHP Analyzer
    try:
        from scripts.static_analysis.php_analyzer import PHPAnalyzer

        php = PHPAnalyzer()
        php_result = php.analyze_directory(repository)
        if php_result.findings:
            results["php"] = php_result.to_dict()
            print(f"  [PHP] {len(php_result.findings)} findings")
    except Exception as e:
        print(f"  [PHP] Error: {type(e).__name__}")

    # Go Analyzer
    try:
        from scripts.static_analysis.go_analyzer import GoAnalyzer

        go = GoAnalyzer()
        go_result = go.analyze_directory(repository)
        if go_result.findings:
            results["go"] = go_result.to_dict()
            print(f"  [Go] {len(go_result.findings)} findings")
    except Exception as e:
        print(f"  [Go] Error: {type(e).__name__}")

    # Enrich findings with OWASP/ASVS mapping (M17)
    try:
        from scripts.core.owasp_mapper import OwaspMapper

        mapper = OwaspMapper()
        for tool_key, tool_result in results.items():
            if isinstance(tool_result, dict) and "findings" in tool_result:
                enriched = mapper.enrich_findings_list(tool_result["findings"])
                tool_result["findings"] = enriched
                # Add coverage summary per tool
                tool_result["owasp_coverage"] = mapper.get_coverage_summary(enriched)
    except Exception as e:
        print(f"  [OWASP] Error enriqueciendo: {type(e).__name__}")

    # Save results
    if results:
        analyzers_path = output_dir / "analyzers-results.json"
        with open(analyzers_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        print(f"[+] Resultados de analizadores guardados en {analyzers_path}")


def _run_plugins(repository: Any, output_dir: Any, plugins_dir: Any) -> None:
    """Run custom rule plugins and save results."""
    from scripts.core.plugins import PluginManager
    from scripts.static_analysis.regex_rules import RuleEngine

    manager = PluginManager()
    infos = manager.load_from_directory(plugins_dir)
    loaded = [i for i in infos if i.loaded]

    if not loaded:
        print(f"  [Plugins] Ningun plugin cargado de {plugins_dir}")
        return

    all_rules = manager.get_all_rules()
    print(f"  [Plugins] {len(loaded)} plugins, {len(all_rules)} reglas cargadas")

    # Escanear con las reglas de plugins
    engine = RuleEngine("custom_plugins", "custom", all_rules)
    plugin_findings = []

    for fp in sorted(repository.rglob("*")):
        if not fp.is_file():
            continue
        if fp.suffix not in (".py", ".js", ".ts", ".php", ".go", ".rs", ".java", ".rb"):
            continue
        try:
            content = fp.read_text(encoding="utf-8", errors="replace")
            plugin_findings.extend(engine.scan_code(content, file_path=str(fp)))
        except OSError as exc:
            logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)

    if plugin_findings:
        results = {
            "tool": "custom_plugins",
            "plugins_loaded": [i.name for i in loaded],
            "findings": [f.to_dict() for f in plugin_findings],
        }
        plugins_path = output_dir / "plugins-results.json"
        with open(plugins_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        print(f"  [Plugins] {len(plugin_findings)} findings -> {plugins_path}")
    else:
        print("  [Plugins] Sin findings de plugins")


def _run_pi_scan(repository: Any, output_dir: Any) -> None:
    """Scan for prompt injection in source code."""
    from scripts.ai_defense.prompt_injection_scanner import PromptInjectionScanner

    scanner = PromptInjectionScanner()
    result = scanner.scan_directory(str(repository))

    if result.findings:
        pi_path = output_dir / "pi-scan-results.json"
        with open(pi_path, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)
        print(f"  [PI-Scan] {len(result.findings)} prompt injection findings -> {pi_path}")
    else:
        print("  [PI-Scan] Sin prompt injection detectada")


def _handle_active_scan(
    args: argparse.Namespace,
    scope_manager: Optional[Any] = None,
    engagement_manager: Optional[Any] = None,
    engagement_id: Optional[Any] = None,
) -> None:
    """Handle active scanning for URLs."""
    from pentesting.scanner import ActiveScanner, ScanConfig
    from pentesting.fuzzer import Fuzzer, FuzzConfig
    from pentesting.nuclei_integration import get_nuclei_runner
    from pentesting.auth import get_auth_manager
    import json

    # Create output directory
    args.output.mkdir(parents=True, exist_ok=True)

    results = {
        "target": args.target,
        "scan_results": {},
        "fuzz_results": [],
        "nuclei_results": [],
        "findings": [],
        "statistics": {},
    }

    # Initialize auth manager
    get_auth_manager()

    # 1. Active scanning
    if args.active:
        print(f"[*] Iniciando escaneo activo de {args.target}")

        scan_config = ScanConfig(
            target=args.target,
            session_name=args.session,
            scan_js=args.scan_js,
            scan_forms=args.scan_forms,
            scan_headers=args.scan_headers,
            scan_cookies=args.scan_cookies,
        )

        scanner = ActiveScanner(
            scan_config,
            scope_manager=scope_manager,
            engagement_manager=engagement_manager,
            engagement_id=engagement_id,
        )
        scan_results = scanner.scan()
        results["scan_results"] = scan_results

        print(f"[+] Escaneo activo completado: {len(scan_results.get('endpoints', []))} endpoints descubiertos")

    # 2. Fuzzing
    if args.fuzz:
        print(f"[*] Iniciando fuzzing de {args.target}")

        # Parse parameters
        params = [value.strip() for value in (args.fuzz_params or "").split(",") if value.strip()]

        fuzz_config = FuzzConfig(
            target=args.target,
            parameters=params,
            session_name=args.session,
            detect_xxe=False,
        )

        fuzzer = Fuzzer(
            fuzz_config,
            scope_manager=scope_manager,
            engagement_manager=engagement_manager,
            engagement_id=engagement_id,
        )
        fuzz_results = fuzzer.fuzz()
        results["fuzz_results"] = [r.to_dict() for r in fuzz_results]

        print(
            f"[+] Fuzzing completado: {len(fuzz_results)} pruebas, {len(fuzzer.get_vulnerable_results())} vulnerables"
        )

    # 3. Nuclei scanning
    if args.nuclei:
        print(f"[*] Iniciando escaneo con Nuclei de {args.target}")

        try:
            nuclei_runner = get_nuclei_runner()

            # Parse templates
            templates = []
            if args.nuclei_templates:
                templates = args.nuclei_templates.split(",")

            if templates:
                nuclei_results = nuclei_runner.scan_with_templates(args.target, templates)
            else:
                nuclei_results = nuclei_runner.scan_common_vulnerabilities(args.target)

            results["nuclei_results"] = [r.to_dict() for r in nuclei_results]
            print(f"[+] Nuclei completado: {len(nuclei_results)} hallazgos")
        except RuntimeError as e:
            print(f"[!] Nuclei no disponible: {e}")
            results["nuclei_results"] = []

    # 4. Save results
    # Combine all findings
    all_findings = []

    # From active scan
    if "scan_results" in results and "vulnerabilities" in results["scan_results"]:
        for vuln in results["scan_results"]["vulnerabilities"]:
            all_findings.append({"type": "vulnerability", "source": "active_scan", "data": vuln})

    # From fuzzing
    for fuzz_result in results["fuzz_results"]:
        if fuzz_result.get("is_vulnerable"):
            all_findings.append({"type": "vulnerability", "source": "fuzzing", "data": fuzz_result})

    # From Nuclei
    for nuclei_result in results["nuclei_results"]:
        all_findings.append({"type": "vulnerability", "source": "nuclei", "data": nuclei_result})

    results["findings"] = all_findings
    results["statistics"] = {
        "total_findings": len(all_findings),
        "scan_endpoints": len(results["scan_results"].get("endpoints", [])),
        "fuzz_tests": len(results["fuzz_results"]),
        "fuzz_vulnerable": len([r for r in results["fuzz_results"] if r.get("is_vulnerable")]),
        "nuclei_findings": len(results["nuclei_results"]),
    }

    # Save JSON
    json_path = args.output / "active-scan-results.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    # Save summary
    summary = {
        "target": args.target,
        "scan_time": results.get("scan_results", {}).get("statistics", {}).get("scan_duration", 0),
        "statistics": results["statistics"],
        "technologies": results.get("scan_results", {}).get("technologies", []),
        "waf": results.get("scan_results", {}).get("waf"),
        "cms": results.get("scan_results", {}).get("cms"),
    }

    summary_path = args.output / "active-scan-summary.json"
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print(f"[+] Resultados guardados en {args.output}")
    print(f"    - {json_path}")
    print(f"    - {summary_path}")


def _handle_fuzzing(
    args: argparse.Namespace,
    scope_manager: Optional[Any] = None,
    engagement_manager: Optional[Any] = None,
    engagement_id: Optional[Any] = None,
) -> None:
    """Handle fuzzing command."""
    from pentesting.fuzzer import Fuzzer, FuzzConfig
    import json

    # Create output directory
    args.output.mkdir(parents=True, exist_ok=True)

    # Parse parameters
    params = []
    if args.param:
        params.extend(args.param)
    if args.params:
        params.extend(args.params.split(","))

    # Parse methods
    methods = args.methods.split(",") if args.methods else ["GET", "POST"]

    # Parse vulnerability types
    vuln_types = args.vuln_types.split(",") if args.vuln_types else []

    fuzz_config = FuzzConfig(
        target=args.target,
        parameters=params,
        wordlist=args.wordlist,
        methods=methods,
        session_name=args.session,
        detect_sqli="sqli" in vuln_types,
        detect_xss="xss" in vuln_types,
        detect_ssrf="ssrf" in vuln_types,
        detect_rce="rce" in vuln_types,
        detect_lfi="lfi" in vuln_types,
        detect_idor="idor" in vuln_types,
        detect_xxe="xxe" in vuln_types,
        max_threads=args.threads,
        timeout=args.timeout,
        delay=args.delay,
    )

    fuzzer = Fuzzer(
        fuzz_config,
        scope_manager=scope_manager,
        engagement_manager=engagement_manager,
        engagement_id=engagement_id,
    )
    results = fuzzer.fuzz()

    # Save results
    json_path = args.output / "fuzz-results.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump([r.to_dict() for r in results], f, indent=2, ensure_ascii=False)

    # Save summary
    summary = fuzzer.get_summary()
    summary_path = args.output / "fuzz-summary.json"
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print(f"[+] Fuzzing completado: {len(results)} pruebas")
    print(f"[+] Vulnerables: {len(fuzzer.get_vulnerable_results())}")
    print(f"[+] Resultados guardados en {json_path}")


def _handle_exploitation(
    args: argparse.Namespace,
    scope_manager: Optional[Any] = None,
    engagement_manager: Optional[Any] = None,
    engagement_id: Optional[Any] = None,
) -> None:
    """Handle exploitation command."""
    from pentesting.exploit import ExploitManager, ExploitConfig
    from pentesting.auth import PermissionManager
    import json

    # Check permission file exists
    if not os.path.exists(args.permission_file):
        raise ValueError(f"Archivo de permisos no encontrado: {args.permission_file}")

    # Load permission manager
    perm_manager = PermissionManager(args.permission_file)

    # Check permission
    if not perm_manager.check_permission(args.target, args.vuln):
        raise PermissionError(
            f"Explotación de {args.vuln} en {args.target} no está permitida. Agregue permiso con: auth add-permission"
        )

    # Create output directory if specified
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)

    # Configure exploitation
    exploit_config = ExploitConfig(
        target=args.target,
        vulnerability_type=args.vuln,
        parameter=args.param,
        payload=args.payload,
        method=args.method,
        session_name=args.session,
        permission_required=True,
        permission_file=args.permission_file,
    )

    # Execute exploitation
    manager = ExploitManager(
        exploit_config,
        scope_manager=scope_manager,
        engagement_manager=engagement_manager,
        engagement_id=engagement_id,
    )
    results = manager.exploit()

    # Save results
    if args.output:
        json_path = args.output / "exploit-results.json"
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump([r.to_dict() for r in results], f, indent=2, ensure_ascii=False)

        print(f"[+] Resultados guardados en {json_path}")

    # Generate PoC if requested
    if args.generate_poc and results:
        poc_path = (
            args.output
            / f"poc_{args.vuln}_{args.target.replace('https://', '').replace('http://', '').replace('/', '_')}.py"
        )
        _generate_poc(results[0], poc_path)
        print(f"[+] PoC generado en {poc_path}")

    # Print summary
    successful = len([r for r in results if r.success])
    print(f"[+] Explotación completada: {successful}/{len(results)} exitosa")

    for result in results:
        status = "[+]" if result.success else "[-]"
        print(f"{status} {args.vuln} en {args.target}: {result.evidence or result.error}")


def _handle_bugbounty(args: argparse.Namespace) -> None:
    """Handle bug bounty commands."""
    from bugbounty.manager import BugBountyManager
    from bugbounty.platforms import HackerOneIntegration, BugcrowdIntegration
    import json

    # Initialize manager
    manager = BugBountyManager()

    if args.bb_command == "add-program":
        manager.add_program(name=args.name, scope=args.scope, rules=args.rules or "")
        print(f"[+] Programa '{args.name}' agregado")

    elif args.bb_command == "add-finding":
        # Load findings from file
        with open(args.file, "r", encoding="utf-8") as f:
            findings = json.load(f)

        # Add finding
        if args.finding_id:
            # Find specific finding
            finding = next(
                (f for f in findings.get("findings", []) if f.get("id") == args.finding_id),
                None,
            )
            if finding:
                manager.add_finding(args.program, finding)
                print(f"[+] Hallazgo '{args.finding_id}' agregado al programa '{args.program}'")
            else:
                print(f"[-] Hallazgo '{args.finding_id}' no encontrado")
        else:
            # Add all findings
            for finding in findings.get("findings", []):
                manager.add_finding(args.program, finding)
            print(f"[+] {len(findings.get('findings', []))} hallazgos agregados al programa '{args.program}'")

    elif args.bb_command == "list-programs":
        programs = manager.list_programs()
        if programs:
            print("Programas de Bug Bounty:")
            for program in programs:
                print(f"  - {program}")
        else:
            print("No hay programas configurados")

    elif args.bb_command == "list-findings":
        findings = manager.list_findings(args.program) if args.program else manager.list_all_findings()
        if findings:
            print(f"Hallazgos {'para ' + args.program if args.program else ''}:")
            for finding in findings:
                severity = finding.get("severity", "unknown").upper()
                print(f"  [{severity}] {finding.get('id', 'unknown')}: {finding.get('title', 'Sin título')}")
        else:
            print(f"No hay hallazgos {'para ' + args.program if args.program else ''}")

    elif args.bb_command == "generate-report":
        report = manager.generate_report(args.finding_id, format=args.format)

        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(report)
            print(f"[+] Reporte guardado en {args.output}")
        else:
            print(report)

    elif args.bb_command == "submit":
        # Get finding
        finding = manager.get_finding(args.finding_id)
        if not finding:
            print(f"[-] Hallazgo '{args.finding_id}' no encontrado")
            return

        # Submit based on platform
        if args.platform == "hackerone":
            integration = HackerOneIntegration(args.api_token)
            result = integration.submit_report(args.program_handle, finding)
        elif args.platform == "bugcrowd":
            integration = BugcrowdIntegration(args.api_token)
            result = integration.submit_report(args.program_handle, finding)
        else:
            print(f"[-] Plataforma '{args.platform}' no soportada")
            return

        if args.dry_run:
            print("[!] DRY RUN: Reporte que se enviaría:")
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(f"[+] Reporte enviado a {args.platform}")
            print(f"    ID: {result.get('id', 'unknown')}")
            print(f"    Estado: {result.get('state', 'unknown')}")


def _handle_auth(args: argparse.Namespace) -> None:
    """Handle auth commands."""
    from pentesting.auth import get_auth_manager
    import json

    auth_manager = get_auth_manager()

    if args.auth_command == "add-session":
        # Parse cookies
        cookies = {}
        if args.cookies:
            for cookie in args.cookies.split(";"):
                cookie = cookie.strip()
                if "=" in cookie:
                    key, value = cookie.split("=", 1)
                    cookies[key.strip()] = value.strip()

        # Parse headers
        headers = {}
        if args.headers:
            try:
                headers = json.loads(args.headers)
            except json.JSONDecodeError:
                print("[-] Headers inválidos (debe ser JSON)")
                return

        # Add session
        auth_manager.add_session(
            name=args.name,
            cookies=cookies,
            headers=headers,
            token=args.token,
            username=args.username,
            password=args.password,
            base_url=args.base_url,
            auth_type=args.auth_type,
        )
        print(f"[+] Sesión '{args.name}' agregada")

    elif args.auth_command == "list-sessions":
        sessions = auth_manager.list_sessions()
        if sessions:
            print("Sesiones guardadas:")
            for session in sessions:
                print(f"  - {session}")
        else:
            print("No hay sesiones guardadas")

    elif args.auth_command == "remove-session":
        if auth_manager.remove_session(args.name):
            print(f"[+] Sesión '{args.name}' eliminada")
        else:
            print(f"[-] Sesión '{args.name}' no encontrada")

    elif args.auth_command == "oauth2-token":
        try:
            token_data = auth_manager.oauth2_token(
                token_url=args.token_url,
                client_id=args.client_id,
                client_secret=args.client_secret,
                scope=args.scope or "",
                grant_type=args.grant_type,
            )
            print("[+] Token OAuth2 obtenido:")
            print(f"    Access Token: {token_data.get('access_token', 'N/A')[:20]}...")
            print(f"    Token Type: {token_data.get('token_type', 'N/A')}")
            print(f"    Expires In: {token_data.get('expires_in', 'N/A')} segundos")
        except Exception as e:
            print(f"[-] Error obteniendo token: {e}")


def _handle_report(args: argparse.Namespace) -> None:
    """Handle report generation command."""
    from reporting.advanced import ProfessionalReporter
    import json

    # Load input
    with open(args.input, "r", encoding="utf-8") as f:
        data = json.load(f)

    # Create reporter
    reporter = ProfessionalReporter()

    # Generate report
    # For JSON format, always create a directory with audit.json inside
    # For other formats, create the file directly
    if args.format == "json":
        # Create directory if it doesn't exist
        if not args.output.exists():
            args.output.mkdir(parents=True, exist_ok=True)
        elif not args.output.is_dir():
            # If it exists but is not a directory, this is an error
            print(
                f"[-] Error: {args.output} existe pero no es un directorio",
                file=sys.stderr,
            )
            return
        output_path = args.output / "audit.json"
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    else:
        # For other formats, output is a file
        if args.output.exists() and args.output.is_dir():
            extension = "html" if args.format == "html" else "md"
            output_path = args.output / f"report.{extension}"
        else:
            output_path = args.output
            args.output.parent.mkdir(parents=True, exist_ok=True)

        report = reporter.generate_report(data, format=args.format)
        with open(output_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(report)

    print(f"[+] Reporte generado en {output_path}")


def _handle_poc(args: argparse.Namespace) -> None:
    """Handle PoC generation command."""
    import json

    # Load input
    with open(args.input, "r", encoding="utf-8") as f:
        data = json.load(f)

    # Find the specific finding
    finding = None
    for item in data.get("findings", []):
        if item.get("id") == args.finding_id:
            finding = item
            break

    if not finding:
        print(f"[-] Hallazgo '{args.finding_id}' no encontrado")
        return

    # Determine output path
    if args.output:
        output_path = args.output
    else:
        # Create a safe filename
        target = finding.get("target", "unknown")
        safe_target = target.replace("https://", "").replace("http://", "").replace("/", "_").replace(".", "_")
        output_path = Path(f"poc_{safe_target}_{args.finding_id}.{args.language}")

    # Generate PoC
    _generate_poc(finding, output_path, language=args.language, target_override=args.target)
    print(f"[+] PoC generado en {output_path}")


def _handle_idor(
    args: argparse.Namespace,
    scope_manager: Optional[Any] = None,
    engagement_manager: Optional[Any] = None,
    engagement_id: Optional[Any] = None,
) -> None:
    """Handle IDOR differential testing command (M15)."""
    from pentesting.differential import DifferentialTester, DifferentialConfig
    from pentesting.auth import get_auth_manager
    import json

    # Create output directory
    args.output.mkdir(parents=True, exist_ok=True)

    # Initialize auth manager
    auth_manager = get_auth_manager()

    # Create differential tester
    tester = DifferentialTester(
        auth_manager=auth_manager,
        scope_manager=scope_manager,
        engagement_manager=engagement_manager,
        engagement_id=engagement_id,
        storage_path=str(args.output / "idor-sessions.json"),
    )

    # Parse endpoints
    endpoints = []
    if args.endpoints:
        endpoints = [e.strip() for e in args.endpoints.split(",") if e.strip()]

    # Parse methods
    methods = [m.strip() for m in args.methods.split(",") if m.strip()]

    # Create config
    config = DifferentialConfig(
        session1_name=args.session1,
        session2_name=args.session2,
        target=args.target,
        endpoints=endpoints if endpoints else None,
        methods=methods,
        max_concurrent=args.max_endpoints,
        timeout=args.timeout,
        delay_between_requests=args.delay,
    )

    # Run differential test
    print("[*] Iniciando prueba diferencial IDOR/BOLA")
    print(f"[*] Sesión 1: {args.session1}")
    print(f"[*] Sesión 2: {args.session2}")
    print(f"[*] Target: {args.target}")

    findings = tester.run_differential_test(config)

    # Save results
    results = {
        "target": args.target,
        "session1": args.session1,
        "session2": args.session2,
        "findings": [f.to_dict() for f in findings],
        "statistics": {
            "total_findings": len(findings),
            "idor_vulnerabilities": len([f for f in findings if f.vulnerability_type == "idor"]),
            "bola_vulnerabilities": len([f for f in findings if f.vulnerability_type == "bola"]),
        },
    }

    # Save JSON
    json_path = args.output / "idor-results.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    # Save SARIF
    if findings:
        from reporting.sarif import SarifExporter

        exporter = SarifExporter()
        sarif_log = exporter.export_findings(findings)
        sarif_path = args.output / "idor-results.sarif.json"
        with open(sarif_path, "w", encoding="utf-8") as f:
            f.write(sarif_log.to_json())
        print(f"[+] SARIF exportado a {sarif_path}")

    # Print summary
    print("[+] Prueba diferencial completada")
    print(f"[+] Hallazgos: {len(findings)}")
    print(f"[+] IDOR: {len([f for f in findings if f.vulnerability_type == 'idor'])}")
    print(f"[+] BOLA: {len([f for f in findings if f.vulnerability_type == 'bola'])}")
    print(f"[+] Resultados guardados en {json_path}")

    if findings:
        print("\n[!] Vulnerabilidades detectadas:")
        for finding in findings:
            print(f"  - [{finding.severity.upper()}] {finding.name} en {finding.endpoint}")


def _handle_cvss(args: argparse.Namespace) -> None:
    """Handle CVSS calculation command (M16)."""
    from scripts.core.cvss import (
        CVSSCalculator,
        get_cvss_vector,
        calculate_cvss,
        calculate_cvss_from_metrics,
    )
    import json

    calculator = CVSSCalculator()

    # Check if vector string is provided
    if args.vector:
        score = calculate_cvss(args.vector)

    # Check if vulnerability type is provided
    elif args.vuln_type:
        vector = get_cvss_vector(args.vuln_type)
        if vector:
            score = calculator.calculate(vector)
        else:
            print(f"[-] Tipo de vulnerabilidad desconocido: {args.vuln_type}")
            print("Tipos soportados: sqli, xss, idor, bola, ssrf, rce, lfi, command_injection, xxe")
            return

    # Otherwise, use individual metrics
    else:
        score = calculate_cvss_from_metrics(
            av=args.av,
            ac=args.ac,
            pr=args.pr,
            ui=args.ui,
            s=args.s,
            c=args.c,
            i=args.i,
            a=args.a,
        )

    # Output result
    if args.json:
        # Output as JSON
        result = {
            "vector": score.vector.to_vector_string(),
            "base_score": score.base_score,
            "impact_score": score.impact_score,
            "exploitability_score": score.exploitability_score,
            "severity": score.severity,
        }
        print(json.dumps(result, indent=2))
    else:
        # Output as text
        print("CVSS v3.1 Calculator")
        print("=" * 40)
        print(f"Vector: {score.vector.to_vector_string()}")
        print(f"Base Score: {score.base_score}")
        print(f"Impact Score: {score.impact_score}")
        print(f"Exploitability Score: {score.exploitability_score}")
        print(f"Severity: {score.severity}")
        print("=" * 40)


def _handle_iac(args: argparse.Namespace) -> None:
    """Handle IaC scanning command (M13)."""
    from scripts.static_analysis.iac_analyzer import IaCAnalyzer
    import json

    args.output.mkdir(parents=True, exist_ok=True)

    analyzer = IaCAnalyzer()
    result = analyzer.analyze_directory(args.target)

    # Save JSON result
    json_path = args.output / "iac-results.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)

    # Save Markdown report if requested
    if args.format == "markdown":
        md_path = args.output / "iac-report.md"
        with open(md_path, "w", encoding="utf-8") as f:
            f.write("# IaC Security Report\n\n")
            f.write(f"**Target:** {result.target}\n\n")
            f.write(f"**Files scanned:** {result.statistics.get('files_scanned', 0)}\n\n")
            f.write(f"## Findings ({len(result.findings)})\n\n")
            for finding in result.findings:
                f.write(f"### [{finding.severity.upper()}] {finding.title}\n\n")
                f.write(f"- **File:** {finding.file}\n")
                f.write(f"- **Rule:** {finding.id}\n")
                f.write(f"- **Message:** {finding.message}\n")
                f.write(f"- **Remediation:** {finding.remediation}\n\n")
        print(f"[+] Reporte Markdown: {md_path}")

    print("[+] Escaneo IaC completado")
    print(f"[+] Archivos escaneados: {result.statistics.get('files_scanned', 0)}")
    print(f"[+] Findings: {len(result.findings)}")
    print(f"[+] Resultados guardados en {json_path}")

    if result.findings:
        print("\n[!] Vulnerabilidades detectadas:")
        for finding in result.findings:
            print(f"  - [{finding.severity.upper()}] {finding.title} en {finding.file}")


def _handle_oob(args: argparse.Namespace) -> None:
    """Handle OOB server command (M11)."""
    from scripts.core.oob import OOBServer
    import json
    import time

    server = OOBServer()
    url = server.start()
    interaction_id = server.new_interaction()
    callback_url = server.url_for(interaction_id)

    print(f"[+] Servidor OOB iniciado en {url}")
    print(f"[+] Interaction ID: {interaction_id}")
    print(f"[+] URL de callback: {callback_url}")
    print(f"[+] Esperando callbacks durante {args.timeout} segundos... (Ctrl+C para salir)")
    print("[+] Inyecta esta URL en tus payloads para recibir callbacks")

    callbacks = []
    try:
        end_time = time.time() + args.timeout
        while time.time() < end_time:
            time.sleep(1)
            new_cbs = server.get_callbacks(interaction_id)
            for cb in new_cbs:
                if cb not in callbacks:
                    callbacks.append(cb)
                    print(f"\n[!] Callback recibido: {cb.interaction_id} desde {cb.remote_addr}")
                    print(f"    Method: {cb.method} | Path: {cb.path}")

    except KeyboardInterrupt:
        print("\n[+] Interrumpido por el usuario")
    finally:
        server.stop()

    # Save callbacks if output directory specified
    if args.output and callbacks:
        args.output.mkdir(parents=True, exist_ok=True)
        json_path = args.output / "oob-callbacks.json"
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump([cb.to_dict() for cb in callbacks], f, indent=2, ensure_ascii=False)
        print(f"[+] Callbacks guardados en {json_path}")

    print(f"\n[+] Total callbacks recibidos: {len(callbacks)}")


def _handle_sca(args: argparse.Namespace) -> None:
    """Handle SCA scanning command (M12)."""
    from scripts.sca.sbom import SBOMGenerator, parse_requirements
    from scripts.sca.osv_client import OSVClient
    from scripts.sca.scanner import SCAScanner
    import json

    args.output.mkdir(parents=True, exist_ok=True)

    scope_manager = None
    if args.online:
        try:
            from scripts.core.scope_manager import ScopeManager, ScopeConfig

            scope_manager = ScopeManager(ScopeConfig())
        except Exception as exc:
            print(f"[!] ScopeManager no disponible: {exc}", file=sys.stderr)

    sbom_gen = SBOMGenerator().from_requirements(args.requirements)
    entries = parse_requirements(args.requirements)

    osv = OSVClient(offline=not args.online, scope_manager=scope_manager)
    scanner = SCAScanner(osv_client=osv)
    results = scanner.scan_requirements(entries)

    # Save SBOM
    sbom_gen.to_json(args.output / "sbom.json")

    # Save report
    report = {
        "tool": "SCAScanner",
        "requirements": str(args.requirements),
        "mode": "online" if args.online else "offline",
        "dependencies": len(entries),
        "vulnerable": [r.to_dict() for r in results],
    }
    report_path = args.output / "sca-report.json"
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    print(f"[+] SBOM: {args.output / 'sbom.json'}")
    print(f"[+] Reporte: {report_path}")
    print(f"[+] Dependencias: {len(entries)} | vulnerables: {len(results)}")
    for item in results:
        adv = item.advisory
        print(f"    [{adv.severity.upper()}] {item.package}@{item.version} {adv.advisory_id} -> fix: {adv.fixed}")


def _handle_verify_evidence(args: argparse.Namespace) -> Any:
    """Handle verify-evidence command (M19)."""
    from scripts.core.evidence_chain import EvidenceChain
    import json

    if not args.storage.exists():
        print(f"[-] Archivo no encontrado: {args.storage}", file=sys.stderr)
        return 2

    try:
        chain = EvidenceChain.load(str(args.storage))
    except Exception as e:
        print(f"[-] Error cargando cadena: {type(e).__name__}: {e}", file=sys.stderr)
        return 2

    result = chain.verify_chain()

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        if result.valid:
            print(f"[+] Cadena integra: {result.total_evidences} evidencias verificadas")
            summary = chain.get_chain_summary()
            print(f"    Genesis: {summary['genesis_hash']}")
            print(f"    Head: {summary['head_hash'][:32]}...")
        else:
            print("[!] CADENA COMPROMETIDA")
            print(f"    Total evidencias: {result.total_evidences}")
            print(f"    Rota en posicion: {result.broken_at}")
            print(f"    Evidencia: {result.broken_evidence_id}")
            print(f"    Razon: {result.reason}")
            for error in result.errors:
                print(f"    - {error}")

    return 0 if result.valid else 1


def _handle_threat_model(args: argparse.Namespace) -> None:
    """Handle threat-model command (M20)."""
    from scripts.threat_model.stride import StrideAnalyzer
    import json

    analyzer = StrideAnalyzer()
    result = analyzer.analyze_directory(args.target)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print("=" * 60)
        print("THREAT MODELING - STRIDE")
        print("=" * 60)
        print(f"\nComponentes detectados: {len(result.components)}")
        for comp in result.components:
            print(f"  - [{comp.component_type}] ({comp.confidence}) en {len(comp.evidence_files)} archivos")

        print(f"\nAmenazas STRIDE generadas: {len(result.threats)}")
        print(f"  Cubiertas por checks: {len(result.covered)}")
        print(f"  Brechas (sin check): {len(result.gaps)}")

        if result.covered:
            print("\n--- Amenazas con check disponible ---")
            for t in result.covered:
                print(f"  [{t.stride}] {t.name}")
                print(f"      Check: {t.check} ({t.check_module}) rules={t.check_rules}")

        if result.gaps:
            print("\n--- Brechas: amenazas sin check disponible ---")
            for t in result.gaps:
                print(f"  [{t.stride}] {t.name} ({t.component_type})")
                print(f"      Descripción: {t.description}")

        if result.limitations:
            print("\n--- Limitaciones ---")
            for lim in result.limitations:
                print(f"  - {lim}")

    # Save to output if specified
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        report_path = args.output / "threat-model.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)
        print(f"\n[+] Reporte guardado en {report_path}")


def _handle_owasp_coverage(args: argparse.Namespace) -> Any:
    """Handle owasp-coverage command (M17)."""
    from scripts.core.owasp_mapper import OwaspMapper
    import json

    if not args.findings.exists():
        print(f"[-] Archivo no encontrado: {args.findings}", file=sys.stderr)
        return 2

    try:
        with open(args.findings, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[-] Error cargando findings: {type(e).__name__}: {e}", file=sys.stderr)
        return 2

    # Extraer lista de findings desde el JSON
    if isinstance(data, dict):
        findings = data.get("findings", data.get("vulnerable", []))
        if not findings and "evidences" in data:
            findings = data["evidences"]
    elif isinstance(data, list):
        findings = data
    else:
        findings = []

    mapper = OwaspMapper()

    # Enriquecer findings
    enriched = mapper.enrich_findings_list(cast(list[dict[str, Any]], findings))

    # Generar resumen de coverage
    summary = mapper.get_coverage_summary(enriched)

    if args.json:
        output = {
            "summary": summary,
            "enriched_findings": enriched,
        }
        print(json.dumps(output, indent=2, ensure_ascii=False))
    else:
        print("=" * 60)
        print("OWASP TOP 10 + ASVS COVERAGE REPORT")
        print("=" * 60)
        print(f"\nTotal findings: {summary['total_findings']}")
        print(f"Mapeados: {summary['mapped_findings']}")
        print(f"Sin mapear: {len(summary['unmapped_findings'])}")

        owasp_cov = summary.get("owasp_coverage", {})
        if owasp_cov:
            print("\n--- Coverage OWASP Top 10 ---")
            mapper_obj = OwaspMapper()
            for cat, info in sorted(owasp_cov.items()):
                name = mapper_obj.get_owasp_name(cat)
                print(f"  [{cat}] {name}: {info['count']} findings")

        asvs_cov = summary.get("asvs_coverage", {})
        if asvs_cov:
            print("\n--- Coverage ASVS 4.0 ---")
            for ref, info in sorted(asvs_cov.items()):
                print(f"  [{ref}]: {info['count']} findings")

        if summary["unmapped_findings"]:
            print(f"\n--- Findings sin mapeo CWE ({len(summary['unmapped_findings'])}) ---")
            for fid in summary["unmapped_findings"][:10]:
                print(f"  - {fid}")

    # Save to output if specified
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        report_path = args.output / "owasp-coverage.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(
                {"summary": summary, "enriched_findings": enriched},
                f,
                indent=2,
                ensure_ascii=False,
            )
        print(f"\n[+] Reporte guardado en {report_path}")

    return 0


def _handle_js_harvest(args: argparse.Namespace) -> Any:
    """Handle js-harvest command (M18)."""
    from scripts.pentesting.js_harvest import JSHarvester
    from pathlib import Path
    import json

    target = Path(args.target)
    harvester = JSHarvester()

    if target.is_dir():
        result = harvester.harvest_directory(str(target))
    elif target.is_file():
        result = harvester.harvest_file(str(target))
    else:
        print(f"[-] Objetivo no encontrado: {args.target}", file=sys.stderr)
        return 2

    # Filtrar por scope si se proporciona base_url
    if args.base_url:
        result.endpoints = harvester.filter_by_scope(result.endpoints, args.base_url)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print("=" * 60)
        print("JS BUNDLE ENDPOINT HARVEST (M18)")
        print("=" * 60)
        summary = result.to_dict()["summary"]
        print(f"\nArchivos escaneados: {summary['files_scanned']}")
        print(f"Endpoints>Total: {summary['total_endpoints']}")
        print(f"Rutas unicas: {summary['unique_paths']}")
        print(f"Source maps expuestos: {summary['source_maps_exposed']}")

        if result.endpoints:
            print("\n--- Endpoints descubiertos ---")
            for ep in result.endpoints[:20]:
                params = f" (params: {', '.join(ep.parameters)})" if ep.parameters else ""
                print(f"  {ep.path}{params}  [{ep.source_type}]")
            if len(result.endpoints) > 20:
                print(f"  ... y {len(result.endpoints) - 20} mas")

        if result.source_map_exposures:
            print("\n--- Source maps expuestos (Information Disclosure) ---")
            for sme in result.source_map_exposures:
                print(f"  {sme.source_file} -> {sme.map_file}")
                print(f"      sources: {sme.sources_count}, sourcesContent: {sme.has_sources_content}")

        if result.errors:
            print("\n--- Errores ---")
            for err in result.errors:
                print(f"  - {err}")

    # Save to output if specified
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        report_path = args.output / "js-harvest.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)
        print(f"\n[+] Reporte guardado en {report_path}")

    return 0


def _handle_dom_verify(args: argparse.Namespace) -> Any:
    """Handle dom-verify command (M14)."""
    from scripts.pentesting.dom_verify import DOMVerifier, PLAYWRIGHT_AVAILABLE
    import json

    verifier = DOMVerifier()

    if not PLAYWRIGHT_AVAILABLE:
        print("[!] Playwright no instalado. Resultado: PROBABLE (sin verificacion DOM).")
        print("    Instalar con: pip install playwright && playwright install chromium")

    if args.param:
        result = verifier.verify_reflection(args.url, args.param, args.payload)
    else:
        result = verifier.verify_dom_xss(args.url)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print("=" * 60)
        print("DOM XSS VERIFICATION (M14)")
        print("=" * 60)
        print(f"\nURL: {result.url}")
        print(f"Playwright usado: {result.playwright_used}")
        print(f"Estado: {result.status}")
        print(f"Ejecutado: {result.executed}")
        if result.detection_method:
            print(f"Metodo de deteccion: {result.detection_method}")
        if result.error:
            print(f"Error: {result.error}")
        if result.evidence:
            print(f"Evidencia: {json.dumps(result.evidence, indent=2, ensure_ascii=False)}")

    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        report_path = args.output / "dom-verify.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)
        print(f"\n[+] Reporte guardado en {report_path}")

    return 0 if result.status == "CONFIRMED" else 1


def _handle_purple_loop(args: argparse.Namespace) -> Any:
    """Handle purple-loop command - Red->Blue->Red cycle."""
    from scripts.integrations.purple_team import PurpleTeamLoop
    import json

    if not args.findings.exists():
        print(f"[-] Archivo no encontrado: {args.findings}", file=sys.stderr)
        return 2

    try:
        with open(args.findings, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[-] Error cargando findings: {type(e).__name__}: {e}", file=sys.stderr)
        return 2

    # Extraer lista de findings
    if isinstance(data, dict):
        findings = data.get("findings", data.get("vulnerable", []))
    elif isinstance(data, list):
        findings = data
    else:
        findings = []

    loop = PurpleTeamLoop()

    if args.iterative:
        result = loop.run_iterative_cycle(cast(list[dict[str, Any]], findings))
    else:
        result = loop.run_cycle(cast(list[dict[str, Any]], findings))

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print("=" * 60)
        print("PURPLE TEAM LOOP - Red -> Blue -> Red")
        print("=" * 60)
        print(f"\nCycle ID: {result.cycle_id}")
        print(f"Findings procesados: {result.findings_processed}")
        print(f"Reglas generadas: {result.rules_generated}")
        print(f"Ataques bloqueados: {result.rules_blocked_attacks}")
        print(f"Ataques no bloqueados: {result.rules_failed_to_block}")

        if result.iterations:
            print("\n--- Iteraciones ---")
            for it in result.iterations:
                status = "[BLOCKED]" if it.get("blocked") else "[ALLOWED]"
                print(f"  {status} {it.get('finding_id', 'N/A')} -> {it.get('waf_action', 'N/A')}")

        if result.rules:
            print("\n--- Reglas generadas ---")
            for r in result.rules:
                print(f"  [{r.rule_id}] {r.name} (action={r.action}, hits={r.hit_count})")

        print("\n--- WAF Stats ---")
        for k, v in result.waf_stats.items():
            print(f"  {k}: {v}")

    # Save to output if specified
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        # Save cycle result
        report_path = args.output / "purple-cycle.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)
        # Save WAF rules
        rules_path = args.output / "waf-rules.json"
        loop.save_rules(str(rules_path))
        print(f"\n[+] Reporte guardado en {report_path}")
        print(f"[+] Reglas WAF guardadas en {rules_path}")

    return 0


def _handle_scan_diff(args: argparse.Namespace) -> Any:
    """Handle scan-diff command - compare two scan reports."""
    from scripts.core.scan_diff import ScanDiffer
    import json

    for label, path in (("viejo", args.old), ("nuevo", args.new)):
        if not path.exists():
            print(f"[-] Reporte {label} no encontrado: {path}", file=sys.stderr)
            return 2

    differ = ScanDiffer()
    result = differ.compare(str(args.old), str(args.new))

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print("=" * 60)
        print("SCAN DIFF - Comparacion de escaneos")
        print("=" * 60)
        print(f"\nBaseline: {args.old}")
        print(f"Nuevo:    {args.new}")
        summary = result.to_dict()["summary"]
        print(
            f"\nNuevos: {summary['total_new']} | Cerrados: {summary['total_closed']} | Persistentes: {summary['total_persistent']}"
        )

        if result.new_findings:
            print("\n--- Findings NUEVOS ---")
            for e in result.new_findings:
                print(f"  [+] [{e.severity.upper()}] {e.title} en {e.file}:{e.line}")

        if result.closed_findings:
            print("\n--- Findings CERRADOS ---")
            for e in result.closed_findings:
                print(f"  [-] [{e.severity.upper()}] {e.title} en {e.file}:{e.line}")

        if result.persistent_findings:
            print(f"\n--- Findings PERSISTENTES ({len(result.persistent_findings)}) ---")
            for e in result.persistent_findings[:10]:
                print(f"  [~] [{e.severity.upper()}] {e.title} en {e.file}:{e.line}")
            if len(result.persistent_findings) > 10:
                print(f"  ... y {len(result.persistent_findings) - 10} mas")

    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        report_path = args.output / "scan-diff.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)
        print(f"\n[+] Reporte guardado en {report_path}")

    return 0


def _handle_plugins(args: argparse.Namespace) -> Any:
    """Handle plugins command - manage custom rule plugins."""
    from scripts.core.plugins import PluginManager, create_example_plugin
    import json

    if args.plugins_command == "list":
        manager = PluginManager()
        manager.load_from_directory(args.plugins_dir)
        plugins = manager.list_plugins()

        if args.json:
            print(json.dumps(plugins, indent=2, ensure_ascii=False))
        else:
            print("=" * 60)
            print("PLUGINS CARGADOS")
            print("=" * 60)
            if not plugins:
                print("No hay plugins cargados")
            for p in plugins:
                status = "[OK]" if p["loaded"] else "[ERROR]"
                print(f"  {status} {p['name']}: {p['rules_count']} reglas" + (f" ({p['error']})" if p["error"] else ""))
        return 0

    elif args.plugins_command == "create-example":
        create_example_plugin(str(args.path))
        print(f"[+] Plugin de ejemplo creado en {args.path}")
        return 0

    return 2


def _handle_compliance(args: argparse.Namespace) -> Any:
    """Handle compliance command - generate compliance reports."""
    from scripts.reporting.compliance import ComplianceReporter
    import json

    if not args.findings.exists():
        print(f"[-] Archivo no encontrado: {args.findings}", file=sys.stderr)
        return 2

    try:
        with open(args.findings, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[-] Error cargando findings: {type(e).__name__}: {e}", file=sys.stderr)
        return 2

    # Extraer lista de findings
    if isinstance(data, dict):
        findings = data.get("findings", data.get("vulnerable", []))
    elif isinstance(data, list):
        findings = data
    else:
        findings = []

    reporter = ComplianceReporter()

    if args.standard == "all":
        reports = reporter.generate_all_standards(cast(list[dict[str, Any]], findings))
        if args.json:
            output = {std: r.to_dict() for std, r in reports.items()}
            print(json.dumps(output, indent=2, ensure_ascii=False))
        else:
            print("=" * 60)
            print("COMPLIANCE REPORTS - Todos los estandares")
            print("=" * 60)
            for std, report in reports.items():
                print(f"\n--- {report.standard_name} ---")
                print(f"  Findings mapeados: {report.mapped_findings}/{report.total_findings}")
                print(f"  Controles cubiertos: {len(report.controls_covered)}")

        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
            for std, report in reports.items():
                path = args.output / f"compliance-{std}.json"
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(report.to_dict(), f, indent=2, ensure_ascii=False)
            print(f"\n[+] Reportes guardados en {args.output}")
    else:
        report = reporter.generate_report(cast(list[dict[str, Any]], findings), args.standard)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        else:
            print("=" * 60)
            print(f"COMPLIANCE REPORT - {report.standard_name}")
            print("=" * 60)
            print(f"\nTotal findings: {report.total_findings}")
            print(f"Mapeados: {report.mapped_findings}")
            print(f"Sin mapear: {report.unmapped_findings}")
            print(f"\n--- Controles cubiertos ({len(report.controls_covered)}) ---")
            for ctrl, fids in sorted(report.controls_covered.items()):
                print(f"  [{ctrl}]: {len(fids)} findings")

        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
            path = args.output / f"compliance-{args.standard}.json"
            with open(path, "w", encoding="utf-8") as f:
                json.dump(report.to_dict(), f, indent=2, ensure_ascii=False)
            print(f"\n[+] Reporte guardado en {path}")

    return 0


def _handle_threat_intel(args: argparse.Namespace) -> Any:
    """Handle threat-intel command - prioritize findings with CISA KEV."""
    from scripts.core.threat_intel import ThreatIntel
    import json

    if not args.findings.exists():
        print(f"[-] Archivo no encontrado: {args.findings}", file=sys.stderr)
        return 2

    try:
        with open(args.findings, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[-] Error cargando findings: {type(e).__name__}: {e}", file=sys.stderr)
        return 2

    # Extraer lista de findings
    if isinstance(data, dict):
        findings = data.get("findings", data.get("vulnerable", []))
    elif isinstance(data, list):
        findings = data
    else:
        findings = []

    ti = ThreatIntel(kev_file=args.kev_file, online=args.online)
    prioritized = ti.prioritize_findings(cast(list[dict[str, Any]], findings))

    if args.json:
        output = {
            "kev_stats": ti.get_stats(),
            "prioritized": [p.to_dict() for p in prioritized],
        }
        print(json.dumps(output, indent=2, ensure_ascii=False))
    else:
        print("=" * 60)
        print("THREAT INTELLIGENCE - Priorizacion CISA KEV")
        print("=" * 60)
        stats = ti.get_stats()
        print(f"\nCVE en KEV cargados: {stats['total_kev_entries']}")
        print(f"Con mapping CWE: {stats['with_cwe_mapping']}")
        print(f"Con campana ransomware: {stats['ransomware_count']}")

        kev_count = len([p for p in prioritized if p.is_kev])
        print(f"\nFindings con match KEV: {kev_count}/{len(prioritized)}")

        if prioritized:
            print("\n--- Findings priorizados ---")
            for p in prioritized[:15]:
                badge = "[KEV]" if p.is_kev else "[   ]"
                rw = " [RANSOMWARE]" if p.ransomware else ""
                print(f"  {badge} [{p.priority_score}] {p.severity.upper()}: {p.title}{rw}")
                if p.is_kev:
                    print(f"         -> {p.kev_cve}: {p.kev_name}")
            if len(prioritized) > 15:
                print(f"  ... y {len(prioritized) - 15} mas")

    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        path = args.output / "threat-intel.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "kev_stats": ti.get_stats(),
                    "prioritized": [p.to_dict() for p in prioritized],
                },
                f,
                indent=2,
                ensure_ascii=False,
            )
        print(f"\n[+] Reporte guardado en {path}")

    return 0


def _handle_pi_scan(args: argparse.Namespace) -> Any:
    """Handle pi-scan command - detect prompt injection in source code."""
    from scripts.ai_defense.prompt_injection_scanner import PromptInjectionScanner
    from pathlib import Path
    import json

    if args.list_patterns:
        scanner = PromptInjectionScanner()
        patterns = scanner.get_patterns()
        if args.json:
            print(json.dumps(patterns, indent=2, ensure_ascii=False))
        else:
            print("=" * 60)
            print("PROMPT INJECTION PATTERNS (source code)")
            print("=" * 60)
            for p in patterns:
                print(f"  [{p['id']}] [{p['severity'].upper()}] {p['name']}")
                print(f"      {p['description']}")
        return 0

    scanner = PromptInjectionScanner()
    target = Path(args.target)

    if target.is_dir():
        result = scanner.scan_directory(str(target))
    elif target.is_file():
        result = scanner.scan_file(str(target))
    else:
        print(f"[-] Objetivo no encontrado: {args.target}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print("=" * 60)
        print("PROMPT INJECTION SCAN - Codigo fuente")
        print("=" * 60)
        summary = result.to_dict()["summary"]
        print(f"\nArchivos escaneados: {summary['files_scanned']}")
        print(f"Findings: {summary['total_findings']}")
        for sev, count in summary["by_severity"].items():
            print(f"  {sev.upper()}: {count}")

        if result.findings:
            print("\n--- Findings ---")
            for f in result.findings:
                print(f"  [{f.severity.upper()}] {f.pattern_id}: {f.name}")
                print(f"      {f.file}:{f.line}")
                print(f"      Texto: {f.matched_text[:60]}...")

    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        path = args.output / "pi-scan.json"
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(result.to_dict(), fh, indent=2, ensure_ascii=False)
        print(f"\n[+] Reporte guardado en {path}")

    return 0 if len(result.findings) == 0 else 1


def _handle_git_secrets(args: argparse.Namespace) -> Any:
    """Handle git-secrets command - scan git history for secrets."""
    from scripts.core.git_secrets import GitSecretsScanner
    import json

    if args.list_patterns:
        scanner = GitSecretsScanner()
        patterns = scanner.get_patterns()
        if args.json:
            print(json.dumps(patterns, indent=2, ensure_ascii=False))
        else:
            print("=" * 60)
            print("GIT SECRETS PATTERNS")
            print("=" * 60)
            for p in patterns:
                print(f"  [{p['id']}] [{p['severity'].upper()}] {p['name']}")
        return 0

    scanner = GitSecretsScanner(max_commits=args.max_commits)
    result = scanner.scan_repo(args.repo)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print("=" * 60)
        print("GIT HISTORY SECRETS SCAN")
        print("=" * 60)
        summary = result.to_dict()["summary"]
        print(f"\nCommits escaneados: {summary['commits_scanned']}")
        print(f"Secrets encontrados: {summary['total_findings']}")
        print(f"Aun presentes en HEAD: {summary['still_present']}")
        for sev, count in summary["by_severity"].items():
            print(f"  {sev.upper()}: {count}")

        if result.findings:
            print("\n--- Findings ---")
            for f in result.findings[:20]:
                status = "[ACTIVO]" if f.is_still_present else "[ELIMINADO]"
                print(f"  {status} [{f.severity.upper()}] {f.name}")
                print(f"      Commit: {f.commit_hash} | Archivo: {f.file_path}")
                print(f"      Texto: {f.matched_text[:50]}...")
            if len(result.findings) > 20:
                print(f"  ... y {len(result.findings) - 20} mas")

        if result.errors:
            print("\n--- Errores ---")
            for err in result.errors:
                print(f"  - {err}")

    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        path = args.output / "git-secrets.json"
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(result.to_dict(), fh, indent=2, ensure_ascii=False)
        print(f"\n[+] Reporte guardado en {path}")

    return 0 if len(result.findings) == 0 else 1


def _handle_openapi_scan(args: argparse.Namespace) -> Any:
    """Handle openapi-scan command - analyze OpenAPI/Swagger specs."""
    from scripts.static_analysis.openapi_analyzer import OpenAPIAnalyzer
    from pathlib import Path
    import json

    analyzer = OpenAPIAnalyzer()
    target = Path(args.target)

    if target.is_dir():
        results = analyzer.analyze_directory(str(target))
        all_findings = []
        for r in results:
            all_findings.extend(r.findings)
        total_endpoints = sum(r.total_endpoints for r in results)
        total_no_auth = sum(r.endpoints_without_auth for r in results)

        output = {
            "specs_analyzed": len(results),
            "total_endpoints": total_endpoints,
            "endpoints_without_auth": total_no_auth,
            "findings": [f.to_dict() for f in all_findings],
        }

        if args.json:
            print(json.dumps(output, indent=2, ensure_ascii=False))
        else:
            print("=" * 60)
            print("OPENAPI/SCAFFOLD SECURITY SCAN")
            print("=" * 60)
            print(f"\nSpecs analizadas: {len(results)}")
            print(f"Total endpoints: {total_endpoints}")
            print(f"Endpoints sin auth: {total_no_auth}")
            print(f"Findings: {len(all_findings)}")
            if all_findings:
                print("\n--- Findings ---")
                for f in all_findings[:20]:
                    print(f"  [{f.severity.upper()}] {f.rule_id}: {f.name}")
                    print(f"      {f.method} {f.path} — {f.description[:60]}")

    elif target.is_file():
        result = analyzer.analyze_file(str(target))

        if args.json:
            print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        else:
            print("=" * 60)
            print("OPENAPI SPEC SECURITY SCAN")
            print("=" * 60)
            print(f"\nAPI: {result.info_title} (v{result.api_version})")
            print(f"Total endpoints: {result.total_endpoints}")
            print(f"Endpoints sin auth: {result.endpoints_without_auth}")
            print(f"Findings: {len(result.findings)}")
            if result.findings:
                print("\n--- Findings ---")
                for f in result.findings:
                    print(f"  [{f.severity.upper()}] {f.rule_id}: {f.name}")
                    print(f"      {f.method} {f.path} — {f.description[:60]}")

    else:
        print(f"[-] Objetivo no encontrado: {args.target}", file=sys.stderr)
        return 2

    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        path = args.output / "openapi-scan.json"
        if target.is_dir():
            data = output
        else:
            data = result.to_dict()
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        print(f"\n[+] Reporte guardado en {path}")

    total_f = len(all_findings) if target.is_dir() else len(result.findings)
    return 0 if total_f == 0 else 1


def _handle_ai_defense(args: argparse.Namespace) -> None:
    """Handle AI defense command - Detect adversarial AI attack patterns."""
    from scripts.ai_defense.ai_detection import (
        AIDetectionEngine,
        AIThreatType,
        AIThreatSeverity,
        detect_ai_threats,
    )
    from scripts.ai_defense.ai_monitor import create_ai_monitor
    import json

    # Create output directory
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Map string severity to enum
    severity_map = {
        "CRITICAL": AIThreatSeverity.CRITICAL,
        "HIGH": AIThreatSeverity.HIGH,
        "MEDIUM": AIThreatSeverity.MEDIUM,
        "LOW": AIThreatSeverity.LOW,
        "INFO": AIThreatSeverity.INFO,
    }
    block_severity = severity_map.get(args.block_severity, AIThreatSeverity.HIGH)

    # List patterns mode
    if args.list_patterns:
        engine = AIDetectionEngine()

        # Filter by type if specified
        if args.pattern_type:
            pattern_type = getattr(AIThreatType, args.pattern_type, None)
            if pattern_type:
                patterns = engine.get_patterns_by_type(pattern_type)
            else:
                patterns = []
                print(f"[-] Tipo de patrón desconocido: {args.pattern_type}")
        else:
            patterns = engine.patterns

        if args.json:
            output = [p.to_dict() for p in patterns]
            print(json.dumps(output, indent=2))
        else:
            print("=" * 80)
            print("PATRONES DE DETECCIÓN DE IA ADVERSARIA")
            print("=" * 80)
            for pattern in patterns:
                print(f"\n[ID: {pattern.pattern_id}] {pattern.name}")
                print(f"  Tipo: {pattern.threat_type.value}")
                print(f"  Severidad: {pattern.severity.value}")
                print(f"  Descripción: {pattern.description}")
                if pattern.examples:
                    print(f"  Ejemplos: {', '.join(pattern.examples[:2])}")
        return

    # Single text analysis mode
    if args.text:
        results = detect_ai_threats(args.text)

        if args.json:
            output = [r.to_dict() for r in results]
            print(json.dumps(output, indent=2))
        else:
            if not results:
                print("[+] No se detectaron amenazas de IA en el texto")
            else:
                print("=" * 80)
                print("DETECCIÓN DE ATAQUES DE IA ADVERSARIA")
                print("=" * 80)
                for result in results:
                    print(f"\n[!] Amenaza detectada: {result.pattern.name}")
                    print(f"  ID: {result.pattern.pattern_id}")
                    print(f"  Tipo: {result.pattern.threat_type.value}")
                    print(f"  Severidad: {result.pattern.severity.value}")
                    print(f"  Confianza: {result.confidence * 100:.1f}%")
                    print(f"  Texto coincidente: {result.matched_text[:100]}...")
        return

    # Input file mode
    if args.input_file:
        try:
            with open(args.input_file, "r", encoding="utf-8") as f:
                text = f.read()

            results = detect_ai_threats(text)

            # Save results to file
            output_file = output_dir / f"ai-defense-{Path(args.input_file).stem}.json"
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump([r.to_dict() for r in results], f, indent=2, ensure_ascii=False)

            print(f"[+] Análisis completado: {len(results)} amenazas detectadas")
            print(f"[+] Resultados guardados en: {output_file}")

            if results:
                print("\nAmenazas detectadas:")
                for result in results:
                    print(f"  - {result.pattern.name} ({result.pattern.severity.value})")
        except Exception as e:
            print(f"[-] Error al leer el archivo: {e}")
        return

    # Monitor mode (for API integration)
    if args.monitor:
        print("[+] Modo monitor activado (Ctrl+C para salir)")
        print("[+] Ingrese texto para analizar (línea vacía para salir):")

        monitor = create_ai_monitor(block_severity=block_severity)

        # Register alert callback
        def alert_callback(alert: Any) -> None:
            print(f"\n[!] ALERTA: {alert.detection.pattern.name}")
            print(f"  Severidad: {alert.severity.value}")
            print(f"  Acción: {alert.action}")

        monitor.on_alert(alert_callback)

        try:
            while True:
                try:
                    text = input("\n> ")
                    if not text.strip():
                        break

                    log_entry = monitor.check_request(input_text=text, model="user-input", user_id="console")

                    if log_entry.is_blocked:
                        print(f"[BLOCKED] Texto bloqueado: {len(log_entry.detections)} amenazas")
                    elif log_entry.detections:
                        print(f"[WARNING] Amenazas detectadas: {len(log_entry.detections)}")
                    else:
                        print("[OK] No se detectaron amenazas")

                except KeyboardInterrupt:
                    break
        except Exception as e:
            print(f"\n[-] Error: {e}")

        # Print stats
        stats = monitor.get_stats()
        print(
            f"\n[+] Estadísticas: {stats['total_requests']} requests, "
            f"{stats['blocked_requests']} bloqueados, "
            f"{stats['threats_detected']} amenazas detectadas"
        )
        return

    # Default: show help
    print("Uso: python scripts/audit.py ai-defense [OPCIONES]")
    print("\nOpciones:")
    print("  --text TEXT              Analizar texto directamente")
    print("  --input-file FILE        Analizar archivo de texto")
    print("  --list-patterns          Listar todos los patrones de detección")
    print("  --pattern-type TYPE      Filtrar patrones por tipo")
    print("  --monitor                Modo monitor interactivo")
    print("  --block-severity LEVEL   Severidad mínima para bloquear (CRITICAL, HIGH, MEDIUM, LOW, INFO)")
    print("  --json                   Salida en formato JSON")
    print("  --output DIR             Directorio de salida")


def _generate_poc(
    finding: Any, output_path: Any, language: str = "python", target_override: Optional[Any] = None
) -> None:
    """Generate a Proof of Concept for a finding."""
    target = target_override or finding.get("target", "http://example.com")
    vuln_type = finding.get("type", finding.get("vulnerability_type", "unknown"))
    parameter = finding.get("parameter", finding.get("location", {}).get("parameter", ""))
    payload = finding.get("payload", finding.get("evidence", {}).get("payload", ""))
    method = finding.get("method", "GET").upper()

    if language == "python":
        poc = f'''#!/usr/bin/env python3
"""
Proof of Concept for {vuln_type.upper()} vulnerability
Target: {target}
Parameter: {parameter}
Payload: {payload}
"""

import requests
import sys

def exploit():
    url = "{target}"

    # Vulnerable parameter
    param = "{parameter}"
    payload = "{payload}"

    # Build request
    params = {{param: payload}} if param else {{}}

    # For POST requests
    data = {{param: payload}} if param else {{}}

    print(f"[*] Testing {vuln_type.upper()} on {{url}}")
    print(f"[*] Parameter: {{param}}")
    print(f"[*] Payload: {{payload}}")

    try:
        if "{method}" == "GET":
            response = requests.get(url, params=params, timeout=10)
        elif "{method}" == "POST":
            response = requests.post(url, data=data, timeout=10)
        else:
            response = requests.request("{method}", url, data=data, params=params, timeout=10)

        print(f"[+] Status Code: {{response.status_code}}")
        print(f"[+] Response Length: {{len(response.text)}} bytes")

        # Check for evidence
        if "{payload}" in response.text:
            print("[+] Payload reflected in response!")

        # For SQLi, check for errors
        error_patterns = ['sql syntax', 'mysql', 'postgresql', 'oracle', 'syntax error']
        if any(pattern in response.text.lower() for pattern in error_patterns):
            print("[+] SQL error detected!")

        # Save response
        with open("response.html", "w") as f:
            f.write(response.text)
        print("[+] Response saved to response.html")

    except Exception as e:
        print(f"[-] Error: {{e}}")
        sys.exit(1)

if __name__ == "__main__":
    exploit()
'''

    elif language == "bash":
        poc = f"""#!/bin/bash
# Proof of Concept for {vuln_type.upper()} vulnerability
# Target: {target}
# Parameter: {parameter}
# Payload: {payload}

URL="{target}"
PARAM="{parameter}"
PAYLOAD="{payload}"

# URL encode the payload
ENCODED_PAYLOAD=$(python3 -c "import urllib.parse; print(urllib.parse.quote('{payload}'))" 2>/dev/null || echo "{payload}")

echo "[*] Testing {vuln_type.upper()} on $URL"
echo "[*] Parameter: $PARAM"
echo "[*] Payload: $PAYLOAD"

if [ "{method}" = "GET" ]; then
    if [ -n "$PARAM" ]; then
        curl -v "$URL?$PARAM=$ENCODED_PAYLOAD" 2>&1 | tee response.txt
    else
        curl -v "$URL" 2>&1 | tee response.txt
    fi
elif [ "{method}" = "POST" ]; then
    if [ -n "$PARAM" ]; then
        curl -v -X POST -d "$PARAM=$ENCODED_PAYLOAD" "$URL" 2>&1 | tee response.txt
    else
        curl -v -X POST "$URL" 2>&1 | tee response.txt
    fi
else
    curl -v -X {method} -d "$PARAM=$ENCODED_PAYLOAD" "$URL" 2>&1 | tee response.txt
fi

echo ""
echo "[+] Response saved to response.txt"

# Check for evidence
if grep -q "$PAYLOAD" response.txt; then
    echo "[+] Payload reflected in response!"
fi

# Check for SQL errors
if grep -qi "sql syntax\\|mysql\\|postgresql\\|oracle\\|syntax error" response.txt; then
    echo "[+] SQL error detected!"
fi
"""

    elif language == "curl":
        poc = f"""#!/bin/bash
# Proof of Concept using curl for {vuln_type.upper()}
# Target: {target}
# Parameter: {parameter}
# Payload: {payload}

# URL encode the payload
ENCODED_PAYLOAD="{payload}"

# For GET requests
if [ "{method}" = "GET" ]; then
    if [ -n "{parameter}" ]; then
        curl -v "{target}?{parameter}=$ENCODED_PAYLOAD"
    else
        curl -v "{target}"
    fi
# For POST requests
elif [ "{method}" = "POST" ]; then
    if [ -n "{parameter}" ]; then
        curl -v -X POST -d "{parameter}=$ENCODED_PAYLOAD" "{target}"
    else
        curl -v -X POST "{target}"
    fi
# For other methods
else
    curl -v -X {method} -d "{parameter}=$ENCODED_PAYLOAD" "{target}"
fi
"""
    else:
        poc = f"# Unsupported language: {language}"

    # Write PoC to file
    with open(output_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(poc)

    # Make executable if bash
    if language in ["bash", "curl"]:
        try:
            output_path.chmod(0o755)
        except (OSError, AttributeError) as exc:
            logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)


if __name__ == "__main__":
    raise SystemExit(main())
