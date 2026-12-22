"""
Scan Diff for Security Advisor Auditor v2.3.

Compara dos reportes de escaneo (audit.json) para detectar:
- Findings NUEVOS (presentes en el escaneo nuevo, ausentes en el viejo)
- Findings CERRADOS (presentes en el viejo, ausentes en el nuevo)
- Findings PERSISTENTES (presentes en ambos)

Util para tracking de seguridad a lo largo del tiempo y deteccion
de regresiones.

Uso:
    from scripts.core.scan_diff import ScanDiffer

    differ = ScanDiffer()
    result = differ.compare("old-audit.json", "new-audit.json")
    print(result.to_dict())
"""

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass
class DiffEntry:
    """Entrada de diff para un finding."""
    finding_id: str
    status: str  # new, closed, persistent
    title: str = ""
    severity: str = ""
    file: str = ""
    line: int = 0
    cwe: Optional[str] = None
    old_data: Optional[Dict[str, Any]] = None
    new_data: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            'finding_id': self.finding_id,
            'status': self.status,
            'title': self.title,
            'severity': self.severity,
            'file': self.file,
            'line': self.line,
            'cwe': self.cwe,
        }


@dataclass
class ScanDiffResult:
    """Resultado de la comparacion de dos escaneos."""
    old_file: str = ""
    new_file: str = ""
    new_findings: List[DiffEntry] = field(default_factory=list)
    closed_findings: List[DiffEntry] = field(default_factory=list)
    persistent_findings: List[DiffEntry] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            'old_file': self.old_file,
            'new_file': self.new_file,
            'new_findings': [e.to_dict() for e in self.new_findings],
            'closed_findings': [e.to_dict() for e in self.closed_findings],
            'persistent_findings': [e.to_dict() for e in self.persistent_findings],
            'timestamp': self.timestamp,
            'summary': {
                'total_new': len(self.new_findings),
                'total_closed': len(self.closed_findings),
                'total_persistent': len(self.persistent_findings),
                'new_by_severity': self._count_by_severity(self.new_findings),
                'closed_by_severity': self._count_by_severity(self.closed_findings),
            },
        }
    
    def _count_by_severity(self, entries: List[DiffEntry]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for e in entries:
            sev = e.severity or 'unknown'
            counts[sev] = counts.get(sev, 0) + 1
        return counts


class ScanDiffer:
    """
    Compara dos reportes de escaneo para detectar cambios en findings.
    """

    def _load_findings(self, path: str) -> Dict[str, Dict[str, Any]]:
        """
        Carga findings desde un audit.json y los indexa por ID.
        
        Returns:
            Dict mapping finding_id -> finding_data
        """
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        findings = data.get('findings', [])
        indexed: Dict[str, Dict[str, Any]] = {}
        for fnd in findings:
            fid = fnd.get('id', '')
            if not fid:
                # Generar ID si falta: file:line:cwe
                loc = fnd.get('location', {})
                fid = f"{loc.get('file', '')}:{loc.get('line_start', 0)}:{fnd.get('cwe', '')}"
            indexed[fid] = fnd
        
        return indexed
    
    def _make_diff_entry(self, fid: str, status: str, finding: Dict[str, Any]) -> DiffEntry:
        """Crea una DiffEntry desde los datos de un finding."""
        loc = finding.get('location', {})
        return DiffEntry(
            finding_id=fid,
            status=status,
            title=finding.get('title', ''),
            severity=finding.get('severity', ''),
            file=loc.get('file', ''),
            line=loc.get('line_start', 0),
            cwe=finding.get('cwe'),
        )
    
    def compare(self, old_path: str, new_path: str) -> ScanDiffResult:
        """
        Compara dos archivos audit.json.
        
        Args:
            old_path: Ruta al escaneo mas viejo (baseline)
            new_path: Ruta al escaneo mas nuevo
        
        Returns:
            ScanDiffResult con findings nuevos, cerrados y persistentes
        """
        old_findings = self._load_findings(old_path)
        new_findings = self._load_findings(new_path)
        
        old_ids = set(old_findings.keys())
        new_ids = set(new_findings.keys())
        
        result = ScanDiffResult(
            old_file=old_path,
            new_file=new_path,
        )
        
        # Nuevos: en nuevo pero no en viejo
        for fid in sorted(new_ids - old_ids):
            result.new_findings.append(
                self._make_diff_entry(fid, 'new', new_findings[fid])
            )
        
        # Cerrados: en viejo pero no en nuevo
        for fid in sorted(old_ids - new_ids):
            result.closed_findings.append(
                self._make_diff_entry(fid, 'closed', old_findings[fid])
            )
        
        # Persistentes: en ambos
        for fid in sorted(old_ids & new_ids):
            result.persistent_findings.append(
                self._make_diff_entry(fid, 'persistent', new_findings[fid])
            )
        
        return result
    
    def compare_data(self, old_data: Dict[str, Any], new_data: Dict[str, Any]) -> ScanDiffResult:
        """
        Compara dos dicts de reporte ya cargados (en memoria).
        
        Args:
            old_data: Dict del escaneo viejo
            new_data: Dict del escaneo nuevo
        
        Returns:
            ScanDiffResult
        """
        old_findings: Dict[str, Dict[str, Any]] = {}
        for fnd in old_data.get('findings', []):
            fid = fnd.get('id', '')
            if not fid:
                loc = fnd.get('location', {})
                fid = f"{loc.get('file', '')}:{loc.get('line_start', 0)}:{fnd.get('cwe', '')}"
            old_findings[fid] = fnd
        
        new_findings: Dict[str, Dict[str, Any]] = {}
        for fnd in new_data.get('findings', []):
            fid = fnd.get('id', '')
            if not fid:
                loc = fnd.get('location', {})
                fid = f"{loc.get('file', '')}:{loc.get('line_start', 0)}:{fnd.get('cwe', '')}"
            new_findings[fid] = fnd
        
        old_ids = set(old_findings.keys())
        new_ids = set(new_findings.keys())
        
        result = ScanDiffResult()
        
        for fid in sorted(new_ids - old_ids):
            result.new_findings.append(self._make_diff_entry(fid, 'new', new_findings[fid]))
        for fid in sorted(old_ids - new_ids):
            result.closed_findings.append(self._make_diff_entry(fid, 'closed', old_findings[fid]))
        for fid in sorted(old_ids & new_ids):
            result.persistent_findings.append(self._make_diff_entry(fid, 'persistent', new_findings[fid]))
        
        return result
