"""E2E real de GhIDRA con el adaptador SAA (requiere GhIDRA + JDK + gcc).

Se salta si no hay ``GHIDRA_HOME`` (directorio GhIDRA), ``JAVA_HOME`` (JDK
compatible) y ``gcc``. En CI queda skip salvo que se instale GhIDRA.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.pentesting.advanced.ghidra import GhidraAdapter

GHIDRA_HOME = os.environ.get("GHIDRA_HOME", "")
JAVA_HOME = os.environ.get("JAVA_HOME", "")
POST_SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "scripts"
    / "pentesting"
    / "advanced"
    / "ghidra_scripts"
    / "SaaVulnScript.java"
)
VULN_C = Path(__file__).resolve().parent / "fixtures" / "ghidra" / "vuln.c"

READY = (
    bool(GHIDRA_HOME and JAVA_HOME and shutil.which("gcc")) and Path(GHIDRA_HOME, "support", "analyzeHeadless").exists()
)


@unittest.skipUnless(READY, "requiere GHIDRA_HOME, JAVA_HOME compatible y gcc")
class TestGhidraReal(unittest.TestCase):
    def test_analyze_vulnerable_binary_with_post_script(self):
        os.environ["JAVA_HOME"] = JAVA_HOME
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "vuln"
            subprocess.run(["gcc", "-o", str(binary), str(VULN_C)], check=True, capture_output=True)
            adapter = GhidraAdapter(
                post_script=POST_SCRIPT,
                binary=str(Path(GHIDRA_HOME) / "support" / "analyzeHeadless"),
            )
            result = adapter.run(str(binary))
        self.assertTrue(result.ok, result.error)
        names = " ".join(str(f.get("name")) for f in result.findings)
        self.assertIn("strcpy", names)
        self.assertIn("system", names)


if __name__ == "__main__":
    unittest.main()
