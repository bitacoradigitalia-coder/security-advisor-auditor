"""
Native Go Analyzer para Security Advisor Auditor.
Mejoras A11: analizador Go offline basado en el motor de reglas compartido
(regex_rules.RuleEngine), sin dependencias externas (no requiere Go ni
go vet). GoAnalyzer hereda de JavaScriptAnalyzer reutilizando la
infraestructura; el motor se configura con reglas Go.
"""

from pathlib import Path
from typing import List, Optional, Union

from .base_analyzer import Finding, ScanResult
from .js_analyzer import JavaScriptAnalyzer
from .regex_rules import Rule, RuleEngine

# Reglas para Go (offline)
GO_RULES: List[Rule] = [
    Rule(
        rule_id="GO001",
        title="Uso de exec.Command con entrada no confiable",
        category="command_injection",
        severity="critical",
        confidence="high",
        pattern=r"exec\.Command\([^)]*(r\.|req\.|c\.|input|param|query|form)",
        message="exec.Command con variables de request: posible command injection",
        remediation="Validar y sanitizar entrada antes de pasarla a exec.Command; usar exec.CommandContext con argumentos fijos",
        tags=["owasp:a03", "cwe:78"],
    ),
    Rule(
        rule_id="GO002",
        title="TLS verification desactivada",
        category="tls_verification",
        severity="high",
        confidence="high",
        pattern=r"InsecureSkipVerify\s*:\s*true",
        message="InsecureSkipVerify: true desactiva la validacion de certificados TLS",
        remediation="No usar InsecureSkipVerify en produccion; configurar RootCAs adecuadamente",
        tags=["owasp:a02", "cwe:295"],
    ),
    Rule(
        rule_id="GO003",
        title="SQL query con concatenacion de strings",
        category="sqli",
        severity="critical",
        confidence="high",
        pattern=r"(SELECT|INSERT|UPDATE|DELETE|DROP)\s+[^\"']*[\"']\s*\+\s*\w+",
        message="Query SQL con concatenacion de strings: posible SQL injection",
        remediation='Usar placeholders (?) con parameters: db.Query("SELECT * FROM users WHERE id = ?", userId)',
        tags=["owasp:a03", "cwe:89"],
    ),
    Rule(
        rule_id="GO004",
        title="File path con variable de request",
        category="path_traversal",
        severity="high",
        confidence="medium",
        pattern=r"(os\.Open|os\.ReadFile|ioutil\.ReadFile|filepath\.Join)\([^)]*(r\.|req\.|c\.|input|param|query|form)",
        message="File operation con variable de request: posible path traversal",
        remediation="Validar que la ruta este dentro de un directorio permitido; usar filepath.Clean y verificar prefijo",
        tags=["owasp:a01", "cwe:22"],
    ),
    Rule(
        rule_id="GO005",
        title="Hardcoded secret o password",
        category="hardcoded_secret",
        severity="critical",
        confidence="medium",
        pattern=r"(?i)(password|secret|api[_-]?key|token)\s*(?::=|=)\s*[\"'][^\"']{8,}[\"']",
        message="Posible credencial hardcodeada en el codigo",
        remediation="Mover las credenciales a variables de entorno o un gestor de secretos",
        tags=["owasp:a07", "cwe:798"],
    ),
    Rule(
        rule_id="GO006",
        title="HTTP client sin timeout",
        category="dos",
        severity="medium",
        confidence="high",
        pattern=r"http\.(Get|Post)\([^)]*\)(?!\s*,)",
        message="http.Get/http.Post sin timeout: posible DoS si el servidor no responde",
        remediation="Usar http.Client con Timeout configurado: client := &http.Client{Timeout: 10 * time.Second}",
        tags=["owasp:a10", "cwe:400"],
    ),
    Rule(
        rule_id="GO007",
        title="Deserializacion unsafe (gob/json con tipos no confiables)",
        category="deserialization",
        severity="high",
        confidence="medium",
        pattern=r"gob\.NewDecoder\([^)]*\)\.Decode\([^)]*(r\.|req\.|c\.|input|body)",
        message="gob.Decode con entrada no confiable: posible deserializacion peligrosa",
        remediation="Validar el tipo de datos antes de deserializar; Preferir JSON con validación de esquema",
        tags=["owasp:a08", "cwe:502"],
    ),
    Rule(
        rule_id="GO008",
        title="Usage de math/rand para seguridad",
        category="weak_random",
        severity="medium",
        confidence="high",
        pattern=r"\brand\.(Int|Intn|Int31|Int63|Float32|Float64|Read|Seed|Shuffle)\s*\(",
        message="math/rand no es criptograficamente seguro: no usar para tokens, passwords o keys",
        remediation="Usar crypto/rand para operaciones de seguridad: crypto/rand.Read()",
        tags=["owasp:a02", "cwe:330"],
    ),
    Rule(
        rule_id="GO009",
        title="Log de información sensible",
        category="information_exposure",
        severity="medium",
        confidence="medium",
        pattern=r"(log\.|fmt\.Print)\([^)]*(password|secret|token|api[_-]?key|credential)",
        message="Posible log de informacion sensible (password, token, etc.)",
        remediation="No loggear credenciales; redactar valores sensibles antes de loggear",
        tags=["owasp:a09", "cwe:200"],
    ),
    Rule(
        rule_id="GO010",
        title="HTTP server sin timeouts",
        category="dos",
        severity="medium",
        confidence="high",
        pattern=r"http\.ListenAndServe\([^)]*\)",
        message="http.ListenAndServe sin ReadTimeout/WriteTimeout: vulnerable a Slowloris",
        remediation="Usar http.Server con ReadTimeout, WriteTimeout e IdleTimeout configurados",
        tags=["owasp:a10", "cwe:400"],
    ),
]


class GoAnalyzer(JavaScriptAnalyzer):
    """Analizador nativo Go: offline, sin dependencias externas."""

    TOOL_NAME = "go_native"
    SUPPORTED_LANGUAGES = ["go"]
    LANGUAGE = "go"

    def __init__(self) -> None:
        super().__init__()
        self.engine = RuleEngine(self.TOOL_NAME, self.LANGUAGE, GO_RULES)

    @classmethod
    def default_rules(cls) -> List[Rule]:
        return list(GO_RULES)

    def analyze_file(self, file_path: Union[str, Path], language: Optional[str] = "") -> ScanResult:
        path = Path(file_path)
        if not path.exists():
            return ScanResult(
                target=str(path),
                tool=self.TOOL_NAME,
                language=self.LANGUAGE,
                findings=[],
                errors=["Archivo no encontrado: " + str(path)],
                success=False,
            )
        if path.suffix != ".go":
            return ScanResult(
                target=str(path),
                tool=self.TOOL_NAME,
                language=self.LANGUAGE,
                findings=[],
                errors=[],
                success=True,
            )
        findings = self.engine.scan_file(str(path))
        return ScanResult(
            target=str(path),
            tool=self.TOOL_NAME,
            language=self.LANGUAGE,
            findings=findings,
            statistics={
                "by_severity": self._count_by_severity(findings),
                "by_category": self._count_by_category(findings),
            },
            errors=[],
            success=True,
        )

    def analyze_directory(self, dir_path: Union[str, Path], languages: Optional[List[str]] = None) -> ScanResult:
        root = Path(dir_path)
        if not root.exists():
            return ScanResult(
                target=str(root),
                tool=self.TOOL_NAME,
                language=self.LANGUAGE,
                findings=[],
                errors=["Directorio no encontrado: " + str(root)],
                success=False,
            )
        all_findings: List[Finding] = []
        errors: List[str] = []
        scanned = 0
        for path in sorted(root.rglob("*.go")):
            scanned += 1
            try:
                all_findings.extend(self.engine.scan_file(str(path)))
            except OSError as exc:
                errors.append("Error leyendo " + str(path) + ": " + str(exc))
        return ScanResult(
            target=str(root),
            tool=self.TOOL_NAME,
            language=self.LANGUAGE,
            findings=all_findings,
            statistics={
                "files_scanned": scanned,
                "by_severity": self._count_by_severity(all_findings),
            },
            errors=errors,
            success=True,
        )
