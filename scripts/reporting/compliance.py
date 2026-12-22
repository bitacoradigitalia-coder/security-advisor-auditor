"""
Compliance Reporting for Security Advisor Auditor v2.3.

Mapea findings (CWE) a controles de estandares de cumplimiento:
- PCI-DSS v4.0 (Payment Card Industry Data Security Standard)
- HIPAA (Health Insurance Portability and Accountability Act)
- GDPR (General Data Protection Regulation)
- SOC2 (System and Organization Controls 2)

Genera reportes de cumplimiento que muestran que controles del
estandar estan cubiertos por los findings detectados.

Uso:
    from scripts.reporting.compliance import ComplianceReporter

    reporter = ComplianceReporter()
    report = reporter.generate_report(findings, standard="pci-dss")
    print(report.to_dict())
"""

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

# =============================================================================
# MAPEO CWE -> CONTROLES DE CUMPLIMIENTO
# =============================================================================

COMPLIANCE_MAPPING: Dict[str, Dict[str, List[str]]] = {
    # CWE -> {standard: [controles]}
    "CWE-89": {  # SQL Injection
        "pci-dss": ["6.2.4", "6.5.1"],
        "hipaa": ["164.312(a)(1)", "164.312(b)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC7.2"],
    },
    "CWE-79": {  # XSS
        "pci-dss": ["6.2.4", "6.5.1"],
        "hipaa": ["164.312(a)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC6.6"],
    },
    "CWE-78": {  # Command Injection
        "pci-dss": ["6.2.4", "6.5.1"],
        "hipaa": ["164.312(a)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC7.2"],
    },
    "CWE-22": {  # Path Traversal
        "pci-dss": ["6.2.4", "6.5.1"],
        "hipaa": ["164.312(a)(1)", "164.312(b)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC6.6"],
    },
    "CWE-918": {  # SSRF
        "pci-dss": ["6.2.4", "6.5.1"],
        "hipaa": ["164.312(a)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC7.2"],
    },
    "CWE-639": {  # IDOR / Broken Access Control
        "pci-dss": ["7.2.1", "7.2.5"],
        "hipaa": ["164.312(a)(1)", "164.308(a)(4)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC6.2"],
    },
    "CWE-798": {  # Hardcoded Credentials
        "pci-dss": ["2.2.1", "7.2.1", "8.2.1"],
        "hipaa": ["164.312(a)(2)", "164.312(d)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC6.2"],
    },
    "CWE-295": {  # Improper Certificate Validation
        "pci-dss": ["4.1", "4.2"],
        "hipaa": ["164.312(e)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC6.6"],
    },
    "CWE-502": {  # Deserialization
        "pci-dss": ["6.2.4", "6.5.1"],
        "hipaa": ["164.312(a)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC7.2"],
    },
    "CWE-200": {  # Information Exposure
        "pci-dss": ["3.1", "3.2"],
        "hipaa": ["164.312(b)", "164.308(a)(1)"],
        "gdpr": ["Art. 5(1)(f)", "Art. 32"],
        "soc2": ["CC6.1", "CC7.2"],
    },
    "CWE-347": {  # Improper Signature Verification
        "pci-dss": ["4.1", "6.2.4"],
        "hipaa": ["164.312(e)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC6.6"],
    },
    "CWE-95": {  # Eval Injection
        "pci-dss": ["6.2.4", "6.5.1"],
        "hipaa": ["164.312(a)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC7.2"],
    },
    "CWE-88": {  # Argument Injection
        "pci-dss": ["6.2.4"],
        "hipaa": ["164.312(a)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1"],
    },
    "CWE-330": {  # Weak Random
        "pci-dss": ["4.1", "6.2.4"],
        "hipaa": ["164.312(e)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC6.6"],
    },
    "CWE-252": {  # Unchecked Return Value
        "pci-dss": ["6.2.4"],
        "hipaa": ["164.312(b)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC7.2"],
    },
    "CWE-843": {  # Type Confusion
        "pci-dss": ["6.2.4"],
        "hipaa": ["164.312(a)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1"],
    },
    "CWE-494": {  # Supply Chain / Download without integrity
        "pci-dss": ["6.2.4", "11.3"],
        "hipaa": ["164.312(a)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC8.1"],
    },
    "CWE-250": {  # Execution with Unnecessary Privileges
        "pci-dss": ["7.2.1", "2.2.1"],
        "hipaa": ["164.308(a)(4)", "164.312(a)(1)"],
        "gdpr": ["Art. 32"],
        "soc2": ["CC6.1", "CC6.2"],
    },
    "CWE-1336": {  # Bad Practices
        "pci-dss": ["6.1"],
        "hipaa": ["164.308(a)(1)"],
        "gdpr": ["Art. 25", "Art. 32"],
        "soc2": ["CC7.1"],
    },
}

# Descripciones de controles por estandar
STANDARD_INFO: Dict[str, Dict[str, str]] = {
    "pci-dss": {
        "name": "PCI-DSS v4.0",
        "description": "Payment Card Industry Data Security Standard",
    },
    "hipaa": {
        "name": "HIPAA Security Rule",
        "description": "Health Insurance Portability and Accountability Act",
    },
    "gdpr": {
        "name": "GDPR",
        "description": "General Data Protection Regulation (EU)",
    },
    "soc2": {
        "name": "SOC 2",
        "description": "System and Organization Controls 2 (Trust Services Criteria)",
    },
}


@dataclass
class ComplianceFinding:
    """Finding mapeado a controles de cumplimiento."""
    finding_id: str
    cwe: str
    title: str
    severity: str
    controls: Dict[str, List[str]] = field(default_factory=dict)  # standard -> [control_ids]

    def to_dict(self) -> Dict[str, Any]:
        return {
            'finding_id': self.finding_id,
            'cwe': self.cwe,
            'title': self.title,
            'severity': self.severity,
            'controls': self.controls,
        }


@dataclass
class ComplianceReport:
    """Reporte de cumplimiento."""
    standard: str = ""
    standard_name: str = ""
    total_findings: int = 0
    mapped_findings: int = 0
    unmapped_findings: int = 0
    controls_covered: Dict[str, List[str]] = field(default_factory=dict)  # control -> [finding_ids]
    findings: List[ComplianceFinding] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            'standard': self.standard,
            'standard_name': self.standard_name,
            'total_findings': self.total_findings,
            'mapped_findings': self.mapped_findings,
            'unmapped_findings': self.unmapped_findings,
            'controls_covered': self.controls_covered,
            'findings': [f.to_dict() for f in self.findings],
            'timestamp': self.timestamp,
        }


class ComplianceReporter:
    """
    Generador de reportes de cumplimiento.

    Mapea findings (CWE) a controles de estandares de cumplimiento
    y genera reportes que muestran cobertura de controles.
    """

    def __init__(self) -> None:
        self.standards = list(STANDARD_INFO.keys())
    
    def generate_report(self, findings: List[Dict[str, Any]], standard: str = "pci-dss") -> ComplianceReport:
        """
        Genera un reporte de cumplimiento para un estandar.
        
        Args:
            findings: Lista de findings (dicts con id, cwe, title, severity)
            standard: Estandar a reportar (pci-dss, hipaa, gdpr, soc2)
        
        Returns:
            ComplianceReport
        """
        if standard not in STANDARD_INFO:
            standard = "pci-dss"
        
        report = ComplianceReport(
            standard=standard,
            standard_name=STANDARD_INFO[standard]['name'],
            total_findings=len(findings),
        )
        
        controls_covered: Dict[str, List[str]] = {}
        
        for fnd in findings:
            cwe = fnd.get('cwe', '')
            fid = fnd.get('id', fnd.get('finding_id', 'unknown'))
            
            # Derivar CWE desde category si falta
            if not cwe:
                from scripts.core.owasp_mapper import OwaspMapper
                mapper = OwaspMapper()
                category = fnd.get('category', '').lower()
                cwe = mapper.CATEGORY_TO_CWE.get(category, '')
            
            if not cwe or cwe not in COMPLIANCE_MAPPING:
                report.unmapped_findings += 1
                continue
            
            mapping = COMPLIANCE_MAPPING[cwe]
            controls = mapping.get(standard, [])
            
            cf = ComplianceFinding(
                finding_id=fid,
                cwe=cwe,
                title=fnd.get('title', ''),
                severity=fnd.get('severity', ''),
                controls={standard: controls} if controls else {},
            )
            report.findings.append(cf)
            report.mapped_findings += 1
            
            for ctrl in controls:
                controls_covered.setdefault(ctrl, []).append(fid)
        
        report.controls_covered = controls_covered
        return report
    
    def generate_all_standards(self, findings: List[Dict[str, Any]]) -> Dict[str, ComplianceReport]:
        """Genera reportes para todos los estandares."""
        return {
            std: self.generate_report(findings, std)
            for std in self.standards
        }
    
    def get_standard_info(self, standard: str) -> Dict[str, str]:
        """Retorna info de un estandar."""
        return STANDARD_INFO.get(standard, {})
    
    def list_standards(self) -> List[Dict[str, str]]:
        """Lista todos los estandares disponibles."""
        return [
            {'id': k, 'name': v['name'], 'description': v['description']}
            for k, v in STANDARD_INFO.items()
        ]
