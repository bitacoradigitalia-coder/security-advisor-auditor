"""
Git History Secrets Scanner for Security Advisor Auditor.

Escanea el historial de git (git log -p) en busca de secrets que fueron
commitados y luego eliminados o rotados. Un secret en el historial de git
puede ser recuperado por anyone con acceso al repo, incluso si fue
"eliminado" en commits posteriores.

Patrones detectados:
- API keys (AWS, Stripe, GitHub, etc.)
- Private keys (RSA, SSH, etc.)
- Passwords en strings
- Tokens de acceso
- Credenciales en URLs (user:pass@host)

Uso:
    from scripts.core.git_secrets import GitSecretsScanner

    scanner = GitSecretsScanner()
    results = scanner.scan_repo("/ruta/repo")
    print(results.to_dict())
"""

import logging


import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Tuple

# Patrones de secrets comunes
SECRET_PATTERNS: List[Dict[str, str]] = [
    {
        "id": "GIT-SEC-001",
        "name": "AWS Access Key",
        "pattern": r"AKIA[0-9A-Z]{16}",
        "severity": "critical",
    },
    {
        "id": "GIT-SEC-002",
        "name": "AWS Secret Key",
        "pattern": r'(?i)aws_secret_access_key\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})',
        "severity": "critical",
    },
    {
        "id": "GIT-SEC-003",
        "name": "GitHub Token",
        "pattern": r"gh[pousr]_[A-Za-z0-9]{36,}",
        "severity": "critical",
    },
    {
        "id": "GIT-SEC-004",
        "name": "Stripe API Key",
        "pattern": r"sk_(live|test)_[A-Za-z0-9]{24,}",
        "severity": "critical",
    },
    {
        "id": "GIT-SEC-005",
        "name": "Private Key (RSA/SSH)",
        "pattern": r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        "severity": "critical",
    },
    {
        "id": "GIT-SEC-006",
        "name": "Password en assignment",
        "pattern": r'(?i)(password|passwd|pwd)\s*[:=]\s*["\'][^"\']{8,}["\']',
        "severity": "high",
    },
    {
        "id": "GIT-SEC-007",
        "name": "API Key generic",
        "pattern": r'(?i)api[_-]?key\s*[:=]\s*["\'][A-Za-z0-9_\-]{16,}["\']',
        "severity": "high",
    },
    {
        "id": "GIT-SEC-008",
        "name": "Token de acceso",
        "pattern": r'(?i)(access[_-]?token|auth[_-]?token)\s*[:=]\s*["\'][A-Za-z0-9_\-\.]{16,}["\']',
        "severity": "high",
    },
    {
        "id": "GIT-SEC-009",
        "name": "Credenciales en URL",
        "pattern": r"https?://[^:\s]+:[^@\s]+@[a-zA-Z0-9]",
        "severity": "critical",
    },
    {
        "id": "GIT-SEC-010",
        "name": "JWT Token",
        "pattern": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        "severity": "high",
    },
]

# Patrones para filtrar falsos positivos (ejemplos, placeholders)
FALSE_POSITIVE_PATTERNS = [
    r"example",
    r"placeholder",
    r"changeme",
    r"your[_-]?key",
    r"test[_-]?key",
    r"<redacted>",
    r"\$\{",
    r"XXXX",
    r"xxxx",
    r"\*\*\*",
    r"replace[_-]?me",
    r"synthetic",
    r"fixture",
    r"test[_-]?data",
    r"sample",
]


@dataclass
class GitSecretFinding:
    """Hallazgo de secret en el historial de git."""

    pattern_id: str
    name: str
    severity: str
    commit_hash: str
    commit_date: str
    file_path: str
    line_number: int
    matched_text: str
    is_still_present: bool = True  # Si el secret aun esta en el HEAD

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pattern_id": self.pattern_id,
            "name": self.name,
            "severity": self.severity,
            "commit_hash": self.commit_hash[:12],
            "commit_date": self.commit_date,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "matched_text": self.matched_text[:60] + "..." if len(self.matched_text) > 60 else self.matched_text,
            "is_still_present": self.is_still_present,
            "type": "git_history_secret",
        }


@dataclass
class GitSecretsResult:
    """Resultado del escaneo de secrets en git history."""

    findings: List[GitSecretFinding] = field(default_factory=list)
    commits_scanned: int = 0
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "findings": [f.to_dict() for f in self.findings],
            "commits_scanned": self.commits_scanned,
            "errors": self.errors,
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": self._count_by_severity(),
                "commits_scanned": self.commits_scanned,
                "still_present": len([f for f in self.findings if f.is_still_present]),
            },
        }

    def _count_by_severity(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


class GitSecretsScanner:
    """
    Escanea el historial de git en busca de secrets commitados.
    """

    def __init__(self, max_commits: int = 500) -> None:
        self.max_commits = max_commits
        self._compiled = [(p, re.compile(p["pattern"])) for p in SECRET_PATTERNS]
        self._compiled_fp = [re.compile(p) for p in FALSE_POSITIVE_PATTERNS]

    def _is_false_positive(self, text: str) -> bool:
        """Verifica si el texto coincide con patrones de falso positivo."""
        text_lower = text.lower()
        for fp in self._compiled_fp:
            if fp.search(text_lower):
                return True
        return False

    def scan_repo(self, repo_path: str) -> GitSecretsResult:
        """
        Escanea el historial de git de un repo.

        Args:
            repo_path: Ruta al repositorio git

        Returns:
            GitSecretsResult con findings
        """
        result = GitSecretsResult()
        repo = Path(repo_path)

        if not (repo / ".git").exists():
            result.errors.append(f"No es un repositorio git: {repo_path}")
            return result

        try:
            # Obtener la lista de commits (mas recientes primero)
            proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo),
                    "log",
                    "--format=%H|%ad",
                    "--date=iso",
                    f"-{self.max_commits}",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode != 0:
                result.errors.append(f"Error git log: {proc.stderr[:200]}")
                return result

            commits = []
            for line in proc.stdout.strip().split("\n"):
                if not line:
                    continue
                parts = line.split("|", 1)
                if len(parts) == 2:
                    commits.append((parts[0], parts[1]))

            result.commits_scanned = len(commits)

            # Escanear el diff de cada commit
            for commit_hash, commit_date in commits:
                self._scan_commit(repo, commit_hash, commit_date, result)

            # Marcar cuales secrets estan todavia en HEAD
            self._mark_current_secrets(repo, result)

        except subprocess.TimeoutExpired:
            result.errors.append("Timeout escaneando git log")
        except Exception as e:
            result.errors.append(f"Error: {type(e).__name__}: {e}")

        return result

    def _scan_commit(self, repo: Path, commit_hash: str, commit_date: str, result: GitSecretsResult) -> None:
        """Escanea el diff de un commit individual."""
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo), "show", "--format=", commit_hash],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode != 0:
                return

            diff_content = proc.stdout

            for pattern_info, pattern in self._compiled:
                for match in pattern.finditer(diff_content):
                    matched = match.group(0)
                    if self._is_false_positive(matched):
                        continue

                    # Intentar encontrar el archivo y linea
                    file_path, line_num = self._find_location(diff_content, match.start())

                    result.findings.append(
                        GitSecretFinding(
                            pattern_id=pattern_info["id"],
                            name=pattern_info["name"],
                            severity=pattern_info["severity"],
                            commit_hash=commit_hash,
                            commit_date=commit_date,
                            file_path=file_path,
                            line_number=line_num,
                            matched_text=matched,
                        )
                    )
        except subprocess.TimeoutExpired as exc:
            logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)
        except Exception as exc:
            logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)

    def _find_location(self, diff_content: str, match_pos: int) -> Tuple[str, int]:
        """Encuentra el archivo y linea de una coincidencia en el diff."""
        # Buscar el ultimo "diff --git" o "+++ b/" antes de la posicion
        before = diff_content[:match_pos]

        file_match = None
        for m in re.finditer(r"\+\+\+ b/(.+)", before):
            file_match = m

        file_path = file_match.group(1) if file_match else "unknown"

        # Contar lineas hasta la posicion
        line_num = before.count("\n") + 1

        return file_path, line_num

    def _mark_current_secrets(self, repo: Path, result: GitSecretsResult) -> None:
        """Marca cuales findings siguen presentes en el HEAD actual."""
        try:
            # Obtener el contenido actual de todos los archivos trackeados
            proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo),
                    "grep",
                    "-l",
                    "-I",
                    "-E",
                    "AKIA|gh[pousr]_|sk_live|sk_test|BEGIN.*PRIVATE KEY",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            current_files = set(proc.stdout.strip().split("\n")) if proc.returncode == 0 else set()

            for finding in result.findings:
                if finding.file_path in current_files or finding.file_path in str(current_files):
                    finding.is_still_present = True
                else:
                    # Verificar si el archivo existe en HEAD
                    check = subprocess.run(
                        [
                            "git",
                            "-C",
                            str(repo),
                            "cat-file",
                            "-e",
                            f"HEAD:{finding.file_path}",
                        ],
                        capture_output=True,
                        timeout=5,
                    )
                    finding.is_still_present = check.returncode == 0
        except Exception as exc:
            logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)

    def get_patterns(self) -> List[Dict[str, str]]:
        """Retorna la lista de patrones de deteccion."""
        return [{"id": p["id"], "name": p["name"], "severity": p["severity"]} for p in SECRET_PATTERNS]
