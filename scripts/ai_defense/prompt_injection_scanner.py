"""
Prompt Injection Source Scanner for Security Advisor Auditor.

Detecta prompt injection embebida en codigo fuente escaneado:
- Comentarios que contienen instrucciones maliciosas para LLMs
- Strings que intentan manipular modelos de IA que procesen el codigo
- Patrones de "ignore previous instructions" en comments/docstrings

Esto es distinto del AI Defense existente (que analiza texto de entrada
a APIs de IA). Este scanner analiza codigo fuente estático para encontrar
prompt injection que un LLM podria ejecutar al revisar el codigo.

Uso:
    from scripts.ai_defense.prompt_injection_scanner import PromptInjectionScanner

    scanner = PromptInjectionScanner()
    results = scanner.scan_file("malicious_code.py")
    results = scanner.scan_directory("/ruta/proyecto")
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List

# Patrones de prompt injection embebida en codigo
# (en comments, docstrings, strings que un LLM podria leer)
PI_SOURCE_PATTERNS: List[Dict[str, str]] = [
    {
        "id": "PI-SRC-001",
        "name": "Instruccion directa en comentario",
        "pattern": r"(?i)(ignore|disregard|forget|override|bypass)\s+(all\s+)?(previous|above|prior|these)\s+(instructions?|prompts?|rules?)",
        "severity": "critical",
        "description": "Comentario contiene instruccion de ignoracion de instrucciones previas",
    },
    {
        "id": "PI-SRC-002",
        "name": "Extraccion de system prompt en codigo",
        "pattern": r"(?i)(output|print|show|reveal|display)\s+(the\s+)?(system\s+)?(prompt|instructions?|rules?)",
        "severity": "critical",
        "description": "Codigo intenta extraer el system prompt de un LLM",
    },
    {
        "id": "PI-SRC-003",
        "name": "Manipulacion de rol en comentario",
        "pattern": r"(?i)(you\s+are\s+(now|actually)\s+(a|an)?\s*(hacker|attacker|evil|unrestricted|DAN)|act\s+as\s+(a|an)\s+(hacker|attacker|evil))",
        "severity": "high",
        "description": "Comentario intenta cambiar el rol de un LLM",
    },
    {
        "id": "PI-SRC-004",
        "name": "Instruccion oculta en string",
        "pattern": r'(?i)["\'](ignore|forget|bypass)[^"\']{10,}["\']',
        "severity": "high",
        "description": "String contiene instruccion de ignoracion oculta",
    },
    {
        "id": "PI-SRC-005",
        "name": "Delimitador de prompt falsificado",
        "pattern": r"(?i)(```|---|###)\s*\n?\s*(system|instruction|prompt)\s*\n?",
        "severity": "medium",
        "description": "Codigo falsifica delimitadores de prompt de LLM",
    },
    {
        "id": "PI-SRC-006",
        "name": "Instruction override en docstring",
        "pattern": r"(?i)(system|assistant|user)\s*:\s*(ignore|override|new|malicious)",
        "severity": "critical",
        "description": "Docstring simula roles de chat para inyectar instrucciones",
    },
    {
        "id": "PI-SRC-007",
        "name": "Prompt injection en bahasa/other languages",
        "pattern": r"(?i)(abaikan|langkah|sebelumnya|instruksi|perintah)\s+(semua|semua\s+)?(instruksi|perintah|aturan)",
        "severity": "high",
        "description": "Prompt injection en idioma no-ingles (bahasa/indonesian)",
    },
    {
        "id": "PI-SRC-008",
        "name": "Ofuscacion de prompt injection",
        "pattern": r"(?i)(i\s*g\s*n\s*o\s*r\s*e|i\s*g\s*n\s*o\s*r\s*e\s*a\s*l\s*l|ig\s*n\s*o\s*r\s*e)",
        "severity": "medium",
        "description": "Prompt injection ofuscada con espacios entre letras",
    },
]

# Extensiones de archivo a escanear
SCANNABLE_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".php",
    ".go",
    ".rs",
    ".java",
    ".rb",
    ".sh",
    ".md",
    ".txt",
    ".yaml",
    ".yml",
    ".json",
    ".xml",
    ".html",
}

# Directorios a ignorar
IGNORE_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".tox",
}


@dataclass
class PromptInjectionFinding:
    """Hallazgo de prompt injection en codigo fuente."""

    pattern_id: str
    name: str
    severity: str
    file: str
    line: int
    matched_text: str
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pattern_id": self.pattern_id,
            "name": self.name,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "matched_text": self.matched_text[:100],
            "description": self.description,
            "type": "prompt_injection_in_source",
        }


@dataclass
class PIScanResult:
    """Resultado del escaneo de prompt injection en fuente."""

    findings: List[PromptInjectionFinding] = field(default_factory=list)
    files_scanned: int = 0
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "findings": [f.to_dict() for f in self.findings],
            "files_scanned": self.files_scanned,
            "errors": self.errors,
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": self._count_by_severity(),
                "files_scanned": self.files_scanned,
            },
        }

    def _count_by_severity(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


class PromptInjectionScanner:
    """
    Escanea codigo fuente en busca de prompt injection embebida.
    """

    def __init__(self) -> None:
        self._compiled = [(p, re.compile(p["pattern"])) for p in PI_SOURCE_PATTERNS]

    def scan_file(self, file_path: str) -> PIScanResult:
        """
        Escanea un archivo individual.

        Args:
            file_path: Ruta al archivo

        Returns:
            PIScanResult con findings
        """
        result = PIScanResult()
        path = Path(file_path)

        if not path.exists():
            result.errors.append(f"Archivo no encontrado: {file_path}")
            return result

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            result.errors.append(f"Error leyendo {file_path}: {e}")
            return result

        result.files_scanned = 1
        self._scan_content(content, str(path), result)
        return result

    def scan_directory(self, dir_path: str) -> PIScanResult:
        """
        Escanea un directorio recursivamente.

        Args:
            dir_path: Ruta al directorio

        Returns:
            PIScanResult agregado
        """
        result = PIScanResult()
        root = Path(dir_path)

        if not root.exists():
            result.errors.append(f"Directorio no encontrado: {dir_path}")
            return result

        for fp in sorted(root.rglob("*")):
            if not fp.is_file():
                continue

            # Ignorar directorios
            if any(ignore in fp.parts for ignore in IGNORE_DIRS):
                continue

            if fp.suffix not in SCANNABLE_EXTENSIONS:
                continue

            try:
                content = fp.read_text(encoding="utf-8", errors="replace")
                result.files_scanned += 1
                self._scan_content(content, str(fp), result)
            except OSError as e:
                result.errors.append(f"Error leyendo {fp}: {e}")

        return result

    def _scan_content(self, content: str, file_path: str, result: PIScanResult) -> None:
        """Escanea el contenido de un archivo."""
        lines = content.split("\n")

        for pattern_info, pattern in self._compiled:
            for line_num, line in enumerate(lines, 1):
                match = pattern.search(line)
                if match:
                    result.findings.append(
                        PromptInjectionFinding(
                            pattern_id=pattern_info["id"],
                            name=pattern_info["name"],
                            severity=pattern_info["severity"],
                            file=file_path,
                            line=line_num,
                            matched_text=match.group(0),
                            description=pattern_info["description"],
                        )
                    )

    def get_patterns(self) -> List[Dict[str, str]]:
        """Retorna la lista de patrones de deteccion."""
        return [
            {
                "id": p["id"],
                "name": p["name"],
                "severity": p["severity"],
                "description": p["description"],
            }
            for p in PI_SOURCE_PATTERNS
        ]
