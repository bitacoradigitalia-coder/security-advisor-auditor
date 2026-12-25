"""
Internationalization (i18n) module for Security Advisor Auditor.

Proporciona soporte para multiples idiomas (ES, EN) para los mensajes
de salida del CLI. El idioma se selecciona con el flag --lang o la
variable de entorno SA_LANG.

Uso:
    from scripts.core.i18n import t, set_language

    set_language("en")
    print(t("scan_complete", count=5))
    # Output: "[+] Scan complete; 5 findings"

    set_language("es")
    print(t("scan_complete", count=5))
    # Output: "[+] Escaneo completado; 5 observaciones"
"""

import os
from typing import Any, Dict

# Diccionario de traducciones: key -> {lang -> template}
TRANSLATIONS: Dict[str, Dict[str, str]] = {
    # Messages generales
    "app_name": {"es": "Security Advisor Auditor", "en": "Security Advisor Auditor"},
    "error_generic": {"es": "Error", "en": "Error"},
    "output_saved": {
        "es": "[+] Resultados guardados en {path}",
        "en": "[+] Results saved to {path}",
    },
    # Scan messages
    "scan_complete": {
        "es": "[+] Escaneo completado; {count} observaciones registradas",
        "en": "[+] Scan complete; {count} findings recorded",
    },
    "scan_no_findings": {
        "es": "[+] No se detectaron problemas",
        "en": "[+] No issues detected",
    },
    "files_scanned": {
        "es": "Archivos escaneados: {count}",
        "en": "Files scanned: {count}",
    },
    "findings_count": {"es": "Findings: {count}", "en": "Findings: {count}"},
    # Severity labels
    "severity_critical": {"es": "CRITICA", "en": "CRITICAL"},
    "severity_high": {"es": "ALTA", "en": "HIGH"},
    "severity_medium": {"es": "MEDIA", "en": "MEDIUM"},
    "severity_low": {"es": "BAJA", "en": "LOW"},
    "severity_info": {"es": "INFO", "en": "INFO"},
    # Status labels
    "status_confirmed": {"es": "CONFIRMADO", "en": "CONFIRMED"},
    "status_probable": {"es": "PROBABLE", "en": "PROBABLE"},
    "status_not_verified": {"es": "NO VERIFICADO", "en": "NOT VERIFIED"},
    "status_false_positive": {"es": "FALSO POSITIVO", "en": "FALSE POSITIVE"},
    # Common actions
    "vulnerabilities_detected": {
        "es": "[!] Vulnerabilidades detectadas:",
        "en": "[!] Vulnerabilities detected:",
    },
    "no_vulnerabilities": {
        "es": "[+] No se detectaron vulnerabilidades",
        "en": "[+] No vulnerabilities detected",
    },
    # Error messages
    "file_not_found": {
        "es": "[-] Archivo no encontrado: {path}",
        "en": "[-] File not found: {path}",
    },
    "dir_not_found": {
        "es": "[-] Directorio no encontrado: {path}",
        "en": "[-] Directory not found: {path}",
    },
    "invalid_json": {
        "es": "[-] Error cargando JSON: {error}",
        "en": "[-] Error loading JSON: {error}",
    },
    # Tool-specific
    "iac_complete": {"es": "[+] Escaneo IaC completado", "en": "[+] IaC scan complete"},
    "sca_complete": {"es": "[+] Escaneo SCA completado", "en": "[+] SCA scan complete"},
    "pi_scan_complete": {
        "es": "[+] Escaneo de prompt injection completado",
        "en": "[+] Prompt injection scan complete",
    },
    # Help/text
    "usage": {"es": "Uso", "en": "Usage"},
    "options": {"es": "Opciones", "en": "Options"},
}

# Idioma actual (default: es)
_current_language: str = "es"


def set_language(lang: str) -> None:
    """Establece el idioma actual (es, en)."""
    global _current_language
    if lang in ("es", "en"):
        _current_language = lang
    else:
        _current_language = "es"


def get_language() -> str:
    """Retorna el idioma actual."""
    return _current_language


def init_from_env() -> None:
    """Inicializa el idioma desde la variable de entorno SA_LANG."""
    lang = os.environ.get("SA_LANG", "es").lower()
    set_language(lang)


def t(key: str, **kwargs: Any) -> str:
    """
    Traduce una clave al idioma actual.

    Args:
        key: Clave de traduccion
        **kwargs: Variables para interpolar en el template

    Returns:
        Texto traducido con variables interpoladas
    """
    entry = TRANSLATIONS.get(key)
    if not entry:
        return key

    template = entry.get(_current_language, entry.get("es", key))

    try:
        return template.format(**kwargs)
    except (KeyError, ValueError):
        return template


def available_languages() -> list[str]:
    """Retorna la lista de idiomas disponibles."""
    return ["es", "en"]
