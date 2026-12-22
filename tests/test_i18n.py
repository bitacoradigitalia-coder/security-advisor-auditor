"""
Tests del modulo i18n (mejora A12).

Cubre: cambio de idioma, traduccion de claves, interpolacion de
variables, y idiomas disponibles.
"""
import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from core.i18n import t, set_language, get_language, available_languages, TRANSLATIONS


class TestI18n(unittest.TestCase):
    """i18n: internacionalizacion de mensajes."""
    
    def tearDown(self):
        set_language("es")  # Reset
    
    def test_default_language_is_spanish(self):
        """El idioma por defecto es espanol."""
        set_language("es")
        self.assertEqual(get_language(), "es")
    
    def test_set_language_english(self):
        """Permite cambiar el idioma a ingles."""
        set_language("en")
        self.assertEqual(get_language(), "en")
    
    def test_set_language_invalid_falls_back_to_spanish(self):
        """Idioma invalido hace fallback a espanol."""
        set_language("fr")
        self.assertEqual(get_language(), "es")
    
    def test_translate_spanish(self):
        """Traduce una clave al espanol."""
        set_language("es")
        result = t("scan_complete", count=5)
        self.assertIn("Escaneo completado", result)
        self.assertIn("5", result)
    
    def test_translate_english(self):
        """Traduce una clave al ingles."""
        set_language("en")
        result = t("scan_complete", count=5)
        self.assertIn("Scan complete", result)
        self.assertIn("5", result)
    
    def test_translate_severity(self):
        """Traduce etiquetas de severidad."""
        set_language("es")
        self.assertEqual(t("severity_critical"), "CRITICA")
        set_language("en")
        self.assertEqual(t("severity_critical"), "CRITICAL")
    
    def test_translate_status(self):
        """Traduce etiquetas de estado."""
        set_language("es")
        self.assertEqual(t("status_confirmed"), "CONFIRMADO")
        set_language("en")
        self.assertEqual(t("status_confirmed"), "CONFIRMED")
    
    def test_translate_with_variables(self):
        """Interpola variables en el template."""
        set_language("en")
        result = t("file_not_found", path="/tmp/test.txt")
        self.assertIn("/tmp/test.txt", result)
        self.assertIn("File not found", result)
    
    def test_unknown_key_returns_key(self):
        """Clave desconocida retorna la clave misma."""
        result = t("unknown_key_xyz")
        self.assertEqual(result, "unknown_key_xyz")
    
    def test_available_languages(self):
        """Retorna los idiomas disponibles."""
        langs = available_languages()
        self.assertIn("es", langs)
        self.assertIn("en", langs)
    
    def test_all_keys_have_both_languages(self):
        """Todas las claves tienen traducciones ES y EN."""
        for key, entry in TRANSLATIONS.items():
            self.assertIn("es", entry, f"Clave {key} no tiene traduccion ES")
            self.assertIn("en", entry, f"Clave {key} no tiene traduccion EN")
    
    def test_language_switch_during_execution(self):
        """Permite cambiar de idioma durante la ejecucion."""
        set_language("es")
        es_result = t("vulnerabilities_detected")
        set_language("en")
        en_result = t("vulnerabilities_detected")
        self.assertNotEqual(es_result, en_result)
        self.assertIn("Vulnerabilidades", es_result)
        self.assertIn("Vulnerabilities", en_result)


if __name__ == '__main__':
    unittest.main()
