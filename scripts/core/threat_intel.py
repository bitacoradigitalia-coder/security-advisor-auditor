"""
Threat Intelligence - CISA KEV integration for Security Advisor Auditor.

Conecta findings con el catalogo CISA Known Exploited Vulnerabilities (KEV)
para priorizar vulnerabilidades que tienen exploits activos en el mundo real.

El catalogo KEV es un JSON publico de CISA que lista CVEs explotados.
Este modulo:
- Descarga o carga el catalogo KEV
- Mapea CVEs a CWE
- Prioriza findings cuyos CWE corresponden a CVEs en KEV

Uso offline (con archivo local):
    from scripts.core.threat_intel import ThreatIntel
    ti = ThreatIntel(kev_file="./kev.json")
    prioritized = ti.prioritize_findings(findings)

Uso online (descarga el catalogo):
    ti = ThreatIntel(online=True)
"""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Mapeo CVE -> CWE (basado en информацня publica de NVD/CVE)
# En produccion esto se podria enriquecer desde la API de NVD
CVE_TO_CWE: Dict[str, str] = {
    # Ejemplos de CVEs comunes en KEV y sus CWE
    "CVE-2021-44228": "CWE-502",  # Log4Shell - deserializacion
    "CVE-2021-45046": "CWE-502",  # Log4Shell variant
    "CVE-2022-26134": "CWE-94",   # Confluence OGNL injection
    "CVE-2023-20198": "CWE-78",   # Cisco IOS command injection
    "CVE-2023-46805": "CWE-22",   # Ivanti path traversal
    "CVE-2024-21887": "CWE-78",   # Ivanti command injection
    "CVE-2021-40539": "CWE-22",   # Zoho path traversal
    "CVE-2022-30190": "CWE-94",   # Follina MSDT RCE
    "CVE-2023-4966": "CWE-200",   # Citrix Bleed info disclosure
    "CVE-2024-3400": "CWE-78",    # Palo Alto command injection
}


@dataclass
class KEVEntry:
    """Entrada del catalogo CISA KEV."""
    cve_id: str
    vendor_project: str = ""
    product: str = ""
    vulnerability_name: str = ""
    date_added: str = ""
    due_date: str = ""
    known_ransomware_campaign: bool = False
    cwe: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            'cve_id': self.cve_id,
            'vendor_project': self.vendor_project,
            'product': self.product,
            'vulnerability_name': self.vulnerability_name,
            'date_added': self.date_added,
            'due_date': self.due_date,
            'known_ransomware_campaign': self.known_ransomware_campaign,
            'cwe': self.cwe,
        }


@dataclass
class PrioritizedFinding:
    """Finding priorizado segun threat intelligence."""
    finding_id: str
    title: str
    severity: str
    cwe: Optional[str] = None
    is_kev: bool = False
    kev_cve: Optional[str] = None
    kev_name: Optional[str] = None
    ransomware: bool = False
    priority_score: int = 0  # 0-100, mas alto = mas urgente
    priority_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            'finding_id': self.finding_id,
            'title': self.title,
            'severity': self.severity,
            'cwe': self.cwe,
            'is_kev': self.is_kev,
            'kev_cve': self.kev_cve,
            'kev_name': self.kev_name,
            'ransomware': self.ransomware,
            'priority_score': self.priority_score,
            'priority_reason': self.priority_reason,
        }


class ThreatIntel:
    """
    Cliente de threat intelligence con integracion CISA KEV.
    """

    def __init__(self, kev_file: Optional[str] = None, online: bool = False) -> None:
        self.kev_entries: Dict[str, KEVEntry] = {}
        
        if kev_file:
            self.load_kev_file(kev_file)
        elif online:
            self.load_kev_online()
    
    def load_kev_file(self, path: str) -> None:
        """Carga el catalogo KEV desde un archivo JSON local."""
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        vulnerabilities = data.get('vulnerabilities', [])
        for v in vulnerabilities:
            cve_id = v.get('cveID', '')
            if not cve_id:
                continue
            entry = KEVEntry(
                cve_id=cve_id,
                vendor_project=v.get('vendorProject', ''),
                product=v.get('product', ''),
                vulnerability_name=v.get('vulnerabilityName', ''),
                date_added=v.get('dateAdded', ''),
                due_date=v.get('dueDate', ''),
                known_ransomware_campaign=v.get('knownRansomwareCampaignUse', '') == 'Known',
                cwe=CVE_TO_CWE.get(cve_id),
            )
            self.kev_entries[cve_id] = entry
    
    def load_kev_online(self) -> None:
        """Descarga el catalogo KEV desde CISA (requiere red)."""
        import urllib.request
        try:
            with urllib.request.urlopen(KEV_URL, timeout=30) as response:
                data = json.loads(response.read().decode('utf-8'))
            vulnerabilities = data.get('vulnerabilities', [])
            for v in vulnerabilities:
                cve_id = v.get('cveID', '')
                if not cve_id:
                    continue
                entry = KEVEntry(
                    cve_id=cve_id,
                    vendor_project=v.get('vendorProject', ''),
                    product=v.get('product', ''),
                    vulnerability_name=v.get('vulnerabilityName', ''),
                    date_added=v.get('dateAdded', ''),
                    due_date=v.get('dueDate', ''),
                    known_ransomware_campaign=v.get('knownRansomwareCampaignUse', '') == 'Known',
                    cwe=CVE_TO_CWE.get(cve_id),
                )
                self.kev_entries[cve_id] = entry
        except Exception:
            pass  # Fallar silenciosamente si no hay red
    
    def get_kev_by_cwe(self, cwe: str) -> List[KEVEntry]:
        """Retorna entradas KEV que corresponden a un CWE dado."""
        return [e for e in self.kev_entries.values() if e.cwe == cwe]
    
    def get_kev_by_cve(self, cve_id: str) -> Optional[KEVEntry]:
        """Retorna entrada KEV por CVE ID."""
        return self.kev_entries.get(cve_id)
    
    def prioritize_findings(self, findings: List[Dict[str, Any]]) -> List[PrioritizedFinding]:
        """
        Prioriza findings segun si sus CWE corresponden a CVEs en KEV.
        
        Args:
            findings: Lista de findings (dicts con id, cwe, title, severity)
        
        Returns:
            Lista de PrioritizedFinding ordenada por priority_score (desc)
        """
        # Derivar CWE desde category si falta
        from scripts.core.owasp_mapper import OwaspMapper
        mapper = OwaspMapper()
        
        # Indexar KEV por CWE para lookup rapido
        kev_by_cwe: Dict[str, List[KEVEntry]] = {}
        for entry in self.kev_entries.values():
            if entry.cwe:
                kev_by_cwe.setdefault(entry.cwe, []).append(entry)
        
        prioritized: List[PrioritizedFinding] = []
        
        severity_scores = {'critical': 40, 'high': 30, 'medium': 20, 'low': 10, 'info': 5}
        
        for fnd in findings:
            cwe = fnd.get('cwe', '')
            if not cwe:
                category = fnd.get('category', '').lower()
                cwe = mapper.CATEGORY_TO_CWE.get(category, '')
            
            fid = fnd.get('id', fnd.get('finding_id', 'unknown'))
            severity = fnd.get('severity', 'medium').lower()
            base_score = severity_scores.get(severity, 20)
            
            kev_matches = kev_by_cwe.get(cwe, []) if cwe else []
            
            if kev_matches:
                # Si hay match con KEV, aumentar score significativamente
                has_ransomware = any(e.known_ransomware_campaign for e in kev_matches)
                kev_cve = kev_matches[0].cve_id
                kev_name = kev_matches[0].vulnerability_name
                
                score = base_score + 40  # +40 por estar en KEV
                if has_ransomware:
                    score += 20  # +20 si hay campana de ransomware
                score = min(score, 100)
                
                reason = f"CWE {cwe} corresponde a {kev_cve} en CISA KEV"
                if has_ransomware:
                    reason += " (campana de ransomware conocida)"
                
                prioritized.append(PrioritizedFinding(
                    finding_id=fid,
                    title=fnd.get('title', ''),
                    severity=severity,
                    cwe=cwe,
                    is_kev=True,
                    kev_cve=kev_cve,
                    kev_name=kev_name,
                    ransomware=has_ransomware,
                    priority_score=score,
                    priority_reason=reason,
                ))
            else:
                prioritized.append(PrioritizedFinding(
                    finding_id=fid,
                    title=fnd.get('title', ''),
                    severity=severity,
                    cwe=cwe,
                    is_kev=False,
                    priority_score=base_score,
                    priority_reason=f"Severidad {severity} (sin match KEV)",
                ))
        
        # Ordenar por priority_score descendente
        prioritized.sort(key=lambda p: p.priority_score, reverse=True)
        return prioritized
    
    def get_stats(self) -> Dict[str, Any]:
        """Estadisticas del catalogo KEV cargado."""
        return {
            'total_kev_entries': len(self.kev_entries),
            'with_cwe_mapping': len([e for e in self.kev_entries.values() if e.cwe]),
            'ransomware_count': len([e for e in self.kev_entries.values() if e.known_ransomware_campaign]),
        }
