"""
OWASP Mapping module for Security Advisor Auditor v2.3 (mejora M17).

Carga el mapa CWE -> OWASP Top 10 2021 -> ASVS 4.0 desde
references/owasp-mapping.json y proporciona funciones para enriquecer
findings con campos owasp_category y asvs_references.

Uso:
    from scripts.core.owasp_mapper import OwaspMapper

    mapper = OwaspMapper()
    info = mapper.map_cwe("CWE-89")
    # {'owasp': ['A03'], 'asvs': ['V5.1', 'V5.5'], ...}

    # Enriquecer un finding dict
    finding = mapper.enrich_finding(finding_dict)
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional


class OwaspMapper:
    """Mapeador CWE -> OWASP Top 10 -> ASVS 4.0."""

    _instance: Optional["OwaspMapper"] = None
    _mapping_data: Optional[Dict[str, Any]] = None

    # Mapping inverso: categoria -> CWE cuando el finding no tiene campo cwe
    CATEGORY_TO_CWE: Dict[str, str] = {
        "sqli": "CWE-89",
        "sql_injection": "CWE-89",
        "xss": "CWE-79",
        "cross_site_scripting": "CWE-79",
        "rce": "CWE-78",
        "command_injection": "CWE-78",
        "os_command_injection": "CWE-78",
        "path_traversal": "CWE-22",
        "lfi": "CWE-22",
        "ssrf": "CWE-918",
        "idor": "CWE-639",
        "bola": "CWE-639",
        "authorization_bypass": "CWE-639",
        "hardcoded_secret": "CWE-798",
        "hardcoded_credentials": "CWE-798",
        "secrets_exposure": "CWE-798",
        "code_injection": "CWE-95",
        "eval_injection": "CWE-95",
        "deserialization": "CWE-502",
        "pickle": "CWE-502",
        "tls_verification": "CWE-295",
        "weak_tls": "CWE-295",
        "jwt_weak": "CWE-347",
        "weak_signature": "CWE-347",
        "information_exposure": "CWE-200",
        "data_exposure": "CWE-200",
        "network_exposure": "CWE-200",
        "argument_injection": "CWE-88",
        "open_redirect": "CWE-601",
        "weak_random": "CWE-330",
        "suppressed_error": "CWE-252",
        "unsafe_cast": "CWE-843",
        "supply_chain": "CWE-494",
        "container_misconfiguration": "CWE-250",
        "ci_cd_hijacking": "CWE-78",
    }

    def __init__(self, mapping_path: Optional[str] = None) -> None:
        if mapping_path is None:
            # Buscar references/owasp-mapping.json relativo al repo root
            repo_root = Path(__file__).resolve().parents[2]
            mapping_path = str(repo_root / "references" / "owasp-mapping.json")

        self.mapping_path = mapping_path
        self._load()

    def _load(self) -> None:
        """Carga el archivo de mapping."""
        path = Path(self.mapping_path)
        if not path.exists():
            self._mapping_data = {
                "cwe_mapping": {},
                "owasp_top10": {},
                "asvs_chapters": {},
            }
            return
        with open(path, "r", encoding="utf-8") as f:
            self._mapping_data = json.load(f)

    @classmethod
    def get_instance(cls) -> "OwaspMapper":
        """Singleton para reutilizar el mapper."""
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def map_cwe(self, cwe: str) -> Optional[Dict[str, Any]]:
        """
        Obtiene el mapeo para un CWE dado.

        Args:
            cwe: Codigo CWE (ej: "CWE-89")

        Returns:
            Dict con owasp, asvs, description o None si no existe
        """
        if not self._mapping_data:
            return None
        cwe_upper = cwe.upper().replace("CWE-", "CWE-")
        mapping = self._mapping_data.get("cwe_mapping", {}).get(cwe_upper)
        return mapping if isinstance(mapping, dict) else None

    def get_owasp_category(self, cwe: str) -> List[str]:
        """Obtiene las categorias OWASP Top 10 para un CWE."""
        mapping = self.map_cwe(cwe)
        if mapping:
            owasp = mapping.get("owasp", [])
            return owasp if isinstance(owasp, list) else []
        return []

    def get_asvs_references(self, cwe: str) -> List[str]:
        """Obtiene las referencias ASVS 4.0 para un CWE."""
        mapping = self.map_cwe(cwe)
        if mapping:
            asvs = mapping.get("asvs", [])
            return asvs if isinstance(asvs, list) else []
        return []

    def get_owasp_name(self, category: str) -> str:
        """Obtiene el nombre de una categoria OWASP Top 10."""
        if not self._mapping_data:
            return category
        mapped = self._mapping_data.get("owasp_top10", {}).get(category.upper(), category)
        return mapped if isinstance(mapped, str) else category

    def get_asvs_chapter_name(self, chapter: str) -> str:
        """Obtiene el nombre de un capitulo ASVS."""
        if not self._mapping_data:
            return chapter
        # Extraer solo la parte del capitulo (ej: "V5.1" -> "V5")
        chapter_base = chapter.split(".")[0].upper()
        mapped = self._mapping_data.get("asvs_chapters", {}).get(chapter_base, chapter)
        return mapped if isinstance(mapped, str) else chapter

    def enrich_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Enriquece un finding dict con campos owasp_category y asvs_references.

        Retrocompatible: si el finding ya tiene estos campos, no se sobrescriben.
        Si no hay campo 'cwe', intenta derivarlo desde 'category'.

        Args:
            finding: Dict del finding (puede tener campo 'cwe' o 'category')

        Returns:
            Dict enriquecido (modifica en el lugar y retorna)
        """
        cwe = finding.get("cwe")

        # Si no hay cwe, intentar derivarlo desde category
        if not cwe:
            category = finding.get("category", "").lower()
            cwe = self.CATEGORY_TO_CWE.get(category)
            if cwe:
                finding["cwe"] = cwe

        if not cwe:
            return finding

        if "owasp_category" not in finding:
            owasp_cats = self.get_owasp_category(cwe)
            if owasp_cats:
                finding["owasp_category"] = owasp_cats

        if "asvs_references" not in finding:
            asvs_refs = self.get_asvs_references(cwe)
            if asvs_refs:
                finding["asvs_references"] = asvs_refs

        return finding

    def enrich_findings_list(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Enriquece una lista de findings."""
        return [self.enrich_finding(f) for f in findings]

    def get_coverage_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Genera un resumen de coverage OWASP/ASVS para una lista de findings.

        Returns:
            Dict con categorias OWASP cubiertas, ASVS referencias, etc.
        """
        owasp_covered: Dict[str, List[str]] = {}  # categoria -> [finding_ids]
        asvs_covered: Dict[str, List[str]] = {}  # referencia -> [finding_ids]
        unmapped: List[str] = []

        for f in findings:
            fid = f.get("id", f.get("finding_id", "unknown"))
            cwe = f.get("cwe")

            # Si no hay cwe, intentar derivarlo desde category
            if not cwe:
                category = f.get("category", "").lower()
                cwe = self.CATEGORY_TO_CWE.get(category)

            if not cwe:
                unmapped.append(fid)
                continue

            mapping = self.map_cwe(cwe)
            if not mapping:
                unmapped.append(fid)
                continue

            for cat in mapping.get("owasp", []):
                owasp_covered.setdefault(cat, []).append(fid)

            for ref in mapping.get("asvs", []):
                asvs_covered.setdefault(ref, []).append(fid)

        return {
            "owasp_coverage": {
                cat: {"count": len(fids), "finding_ids": fids} for cat, fids in sorted(owasp_covered.items())
            },
            "asvs_coverage": {
                ref: {"count": len(fids), "finding_ids": fids} for ref, fids in sorted(asvs_covered.items())
            },
            "unmapped_findings": unmapped,
            "total_findings": len(findings),
            "mapped_findings": len(findings) - len(unmapped),
        }
