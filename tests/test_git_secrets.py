"""
Tests del modulo GitSecretsScanner.

Cubre: escaneo de git history, deteccion de secrets, filtrado de
falsos positivos, y marcacion de secrets actuales.

Los tests crean repos git temporales con secrets en el historial.
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from core.git_secrets import GitSecretsScanner, SECRET_PATTERNS


def init_test_repo(path: str) -> None:
    """Inicializa un repo git de prueba."""
    subprocess.run(["git", "init", path], capture_output=True)
    subprocess.run(
        ["git", "-C", path, "config", "user.email", "test@test.com"],
        capture_output=True,
    )
    subprocess.run(["git", "-C", path, "config", "user.name", "Test"], capture_output=True)


def commit_file(repo: str, filename: str, content: str, message: str = "commit") -> None:
    """Agrega y commitea un archivo."""
    filepath = Path(repo) / filename
    filepath.write_text(content)
    subprocess.run(["git", "-C", repo, "add", filename], capture_output=True)
    subprocess.run(["git", "-C", repo, "commit", "-m", message], capture_output=True)


class TestGitSecretsScanner(unittest.TestCase):
    """GitSecretsScanner: escaneo de git history."""

    def setUp(self):
        self.scanner = GitSecretsScanner(max_commits=50)
        self.tmpdir = tempfile.mkdtemp()
        init_test_repo(self.tmpdir)

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_detects_aws_key_in_history(self):
        """Detecta AWS access key commitada en el historial."""
        # Commit 1: con secret (clave de prueba que no matchea false positives)
        commit_file(self.tmpdir, "config.py", 'AWS_KEY = "AKIA7GK2M9QX4ZB8W3NR"\n')
        # Commit 2: secret eliminado
        commit_file(self.tmpdir, "config.py", 'AWS_KEY = "[REDACTED]"\n', "remove secret")

        result = self.scanner.scan_repo(self.tmpdir)
        aws_findings = [f for f in result.findings if f.pattern_id == "GIT-SEC-001"]
        self.assertGreater(len(aws_findings), 0)

    def test_detects_github_token(self):
        """Detecta GitHub token en el historial."""
        commit_file(
            self.tmpdir,
            "app.py",
            'TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"\n',
        )

        result = self.scanner.scan_repo(self.tmpdir)
        gh_findings = [f for f in result.findings if f.pattern_id == "GIT-SEC-003"]
        self.assertGreater(len(gh_findings), 0)

    def test_detects_private_key(self):
        """Detecta private key en el historial."""
        commit_file(
            self.tmpdir,
            "key.pem",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----\n",
        )

        result = self.scanner.scan_repo(self.tmpdir)
        key_findings = [f for f in result.findings if f.pattern_id == "GIT-SEC-005"]
        self.assertGreater(len(key_findings), 0)

    def test_false_positive_filtering(self):
        """Filtra falsos positivos (ejemplos, placeholders)."""
        commit_file(self.tmpdir, "config.py", 'API_KEY = "your_api_key_here"\n')
        commit_file(self.tmpdir, "config2.py", 'KEY = "example_key_12345"\n')

        result = self.scanner.scan_repo(self.tmpdir)
        # No deberia detectar "your_api_key_here" como secret real
        real_findings = [f for f in result.findings if "your_api_key" not in f.matched_text.lower()]
        self.assertEqual(len(real_findings), 0)
        # Al menos no debe haber findings de GIT-SEC-007 para placeholders
        fp_findings = [
            f for f in result.findings if f.pattern_id == "GIT-SEC-007" and "example" in f.matched_text.lower()
        ]
        self.assertEqual(len(fp_findings), 0)

    def test_not_a_git_repo(self):
        """Repo que no es git genera error."""
        with tempfile.TemporaryDirectory() as tmpdir:
            result = self.scanner.scan_repo(tmpdir)
            self.assertGreater(len(result.errors), 0)

    def test_result_summary(self):
        """El resumen del resultado tiene contadores correctos."""
        commit_file(self.tmpdir, "secret.txt", 'key = "AKIA7GK2M9QX4ZB8W3NR"\n')
        result = self.scanner.scan_repo(self.tmpdir)
        d = result.to_dict()
        self.assertIn("summary", d)
        self.assertIn("total_findings", d["summary"])
        self.assertIn("commits_scanned", d["summary"])
        self.assertGreater(d["summary"]["commits_scanned"], 0)

    def test_patterns_list(self):
        """get_patterns retorna la lista de patrones."""
        patterns = self.scanner.get_patterns()
        self.assertEqual(len(patterns), len(SECRET_PATTERNS))
        for p in patterns:
            self.assertIn("id", p)
            self.assertIn("name", p)
            self.assertIn("severity", p)

    def test_finding_to_dict(self):
        """GitSecretFinding.to_dict tiene todos los campos."""
        commit_file(self.tmpdir, "secret.txt", 'key = "AKIA7GK2M9QX4ZB8W3NR"\n')
        result = self.scanner.scan_repo(self.tmpdir)
        if result.findings:
            d = result.findings[0].to_dict()
            for key in (
                "pattern_id",
                "name",
                "severity",
                "commit_hash",
                "commit_date",
                "file_path",
                "line_number",
                "matched_text",
                "is_still_present",
                "type",
            ):
                self.assertIn(key, d)

    def test_multiple_commits_scanned(self):
        """Scanea multiples commits."""
        for i in range(3):
            commit_file(self.tmpdir, f"file{i}.py", f"VALUE = {i}\n", f"commit {i}")
        result = self.scanner.scan_repo(self.tmpdir)
        self.assertGreaterEqual(result.commits_scanned, 3)


if __name__ == "__main__":
    unittest.main()
