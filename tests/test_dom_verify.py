"""
Tests del modulo DOMVerifier (mejora M14).

Cubre: deteccion de Playwright, resultado PROBABLE sin Playwright,
y verificacion real con Playwright (skipped si no esta instalado).
"""

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from pentesting.dom_verify import (
    DOMVerifier,
    PLAYWRIGHT_AVAILABLE,
    DOMVerificationResult,
)


class TestDOMVerifierAvailability(unittest.TestCase):
    """Deteccion de disponibilidad de Playwright."""

    def test_playwright_availability_detected(self):
        """PLAYWRIGHT_AVAILABLE es booleano."""
        self.assertIsInstance(PLAYWRIGHT_AVAILABLE, bool)

    def test_verifier_has_playwright_flag(self):
        """DOMVerifier expone playwright_available."""
        v = DOMVerifier()
        self.assertEqual(v.playwright_available, PLAYWRIGHT_AVAILABLE)

    def test_without_playwright_returns_probable(self):
        """Sin Playwright, verify_dom_xss retorna PROBABLE sin ejecutar."""
        if PLAYWRIGHT_AVAILABLE:
            self.skipTest("Playwright esta instalado")

        v = DOMVerifier()
        result = v.verify_dom_xss("http://localhost:8000/test")
        self.assertEqual(result.status, "PROBABLE")
        self.assertFalse(result.executed)
        self.assertFalse(result.playwright_used)
        self.assertEqual(result.detection_method, "playwright_not_installed")

    def test_without_playwright_reflection_returns_probable(self):
        """Sin Playwright, verify_reflection retorna PROBABLE."""
        if PLAYWRIGHT_AVAILABLE:
            self.skipTest("Playwright esta instalado")

        v = DOMVerifier()
        result = v.verify_reflection("http://localhost:8000/search", "q", "<script>alert('XSS')</script>")
        self.assertEqual(result.status, "PROBABLE")
        self.assertFalse(result.executed)
        self.assertFalse(result.playwright_used)

    def test_result_to_dict(self):
        """DOMVerificationResult.to_dict tiene todos los campos."""
        result = DOMVerificationResult(
            url="http://test.com",
            payload_id="abc123",
            playwright_used=False,
            status="PROBABLE",
        )
        d = result.to_dict()
        for key in (
            "url",
            "payload_id",
            "playwright_used",
            "status",
            "executed",
            "detection_method",
            "evidence",
            "error",
        ):
            self.assertIn(key, d)


@unittest.skipUnless(PLAYWRIGHT_AVAILABLE, "Playwright no instalado")
class TestDOMVerifierWithPlaywright(unittest.TestCase):
    """Verificacion real con Playwright (solo si esta instalado)."""

    def setUp(self):
        self.verifier = DOMVerifier()

    def test_verify_dom_xss_runs(self):
        """verify_dom_xss ejecuta con Playwright (resultado no es error)."""
        result = self.verifier.verify_dom_xss("about:blank")
        self.assertTrue(result.playwright_used)
        self.assertIn(result.status, ("CONFIRMED", "PROBABLE", "NOT_VERIFIED"))

    def test_verify_reflection_runs(self):
        """verify_reflection ejecuta con Playwright."""
        result = self.verifier.verify_reflection("about:blank", "q", "<script>alert(1)</script>")
        self.assertTrue(result.playwright_used)


class TestPayloadGeneration(unittest.TestCase):
    """Generacion de payloads canonicos."""

    def test_payload_contains_id(self):
        """El payload canonico contiene el ID unico."""
        v = DOMVerifier()
        payload = v.PAYLOAD_TEMPLATE.format(pid="test123")
        self.assertIn("test123", payload)

    def test_payload_is_img_onerror(self):
        """El payload usa img onerror (patron canonico XSS)."""
        v = DOMVerifier()
        payload = v.PAYLOAD_TEMPLATE.format(pid="test123")
        self.assertIn("<img", payload)
        self.assertIn("onerror", payload)


if __name__ == "__main__":
    unittest.main()
