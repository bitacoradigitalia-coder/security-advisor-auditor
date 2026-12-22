"""
Evidence Chain for Security Advisor Auditor v2.3 (mejora M19).

Sello criptografico encadenado para evidencias. Cada evidencia persistida
calcula sha256(prev_chain_hash + evidence_json_canonico) y guarda el
resultad como `chain_hash`. La primera evidencia (genesis) usa
prev_chain_hash = "GENESIS".

Si alguien modifica una evidencia, su chain_hash ya no coincide y ademas
rompe la cadena para todas las evidencias posteriores. Esto proporciona
defensabilidad legal: detecting manipulacion de reportes.

Uso:
    from scripts.core.evidence_chain import EvidenceChain

    chain = EvidenceChain()
    chain.add_evidence(evidence_dict)  # calcula chain_hash automaticamente
    chain.save("evidences.json")

    # Verificacion
    chain = EvidenceChain.load("evidences.json")
    result = chain.verify_chain()
    if result.valid:
        print("Cadena integra")
    else:
        print(f"Alterada en posicion {result.broken_at}: {result.reason}")
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

GENESIS_HASH = "GENESIS"


def _canonical_json(data: Dict[str, Any]) -> str:
    """JSON canonico: keys ordenadas, sin espacios, UTF-8."""
    return json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def compute_chain_hash(prev_hash: str, evidence: Dict[str, Any]) -> str:
    """
    Calcula el chain_hash de una evidencia.

    Args:
        prev_hash: Hash de la evidencia anterior (o "GENESIS" para la primera)
        evidence: Diccionario de la evidencia (sin chain_hash)

    Returns:
        SHA256 hex digest de prev_hash + evidence_json_canonico
    """
    # Remover chain_hash y prev_chain_hash si estan presentes (para recalculo)
    evidence_clean = {k: v for k, v in evidence.items() if k not in ('chain_hash', 'prev_chain_hash')}
    canonical = _canonical_json(evidence_clean)
    combined = prev_hash + canonical
    return hashlib.sha256(combined.encode('utf-8')).hexdigest()


@dataclass
class ChainVerificationResult:
    """Resultado de la verificacion de la cadena."""
    valid: bool
    total_evidences: int
    broken_at: Optional[int] = None  # Posicion (0-indexed) donde se rompio
    broken_evidence_id: Optional[str] = None
    reason: Optional[str] = None
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'valid': self.valid,
            'total_evidences': self.total_evidences,
            'broken_at': self.broken_at,
            'broken_evidence_id': self.broken_evidence_id,
            'reason': self.reason,
            'errors': self.errors,
        }


class EvidenceChain:
    """
    Cadena de evidencias con hash encadenado.

    Cada evidencia tiene un `chain_hash` que depende del hash de la
    evidencia anterior. Si se modifica cualquier evidencia, la cadena
    se rompe desde ese punto en adelante.
    """

    def __init__(self) -> None:
        self.evidences: List[Dict[str, Any]] = []
        self._chain_hashes: List[str] = []

    def add_evidence(self, evidence: Dict[str, Any]) -> str:
        """
        Agrega una evidencia a la cadena y calcula su chain_hash.

        Args:
            evidence: Diccionario de la evidencia

        Returns:
            El chain_hash calculado
        """
        prev_hash = self._chain_hashes[-1] if self._chain_hashes else GENESIS_HASH
        chain_hash = compute_chain_hash(prev_hash, evidence)
        
        evidence_with_hash = dict(evidence)
        evidence_with_hash['chain_hash'] = chain_hash
        evidence_with_hash['prev_chain_hash'] = prev_hash
        
        self.evidences.append(evidence_with_hash)
        self._chain_hashes.append(chain_hash)
        return chain_hash

    def save(self, path: str) -> None:
        """Guarda la cadena en un archivo JSON."""
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        data = {
            'chain_version': '1.0',
            'genesis_hash': GENESIS_HASH,
            'created_at': datetime.now(timezone.utc).isoformat(),
            'evidences': self.evidences,
        }
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    @classmethod
    def load(cls, path: str) -> 'EvidenceChain':
        """Carga una cadena desde un archivo JSON."""
        chain = cls()
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        for ev in data.get('evidences', []):
            chain.evidences.append(ev)
            chain._chain_hashes.append(ev.get('chain_hash', ''))
        
        return chain

    def verify_chain(self) -> ChainVerificationResult:
        """
        Verifica la integridad de la cadena.

        Recorre todas las evidencias y verifica que:
        1. Cada chain_hash coincida con el calculo desde prev_chain_hash
        2. El prev_chain_hash de cada evidencia coincida con el chain_hash
           de la evidencia anterior
        3. La primera evidencia use GENESIS_HASH como prev_chain_hash
        
        Returns:
            ChainVerificationResult con el resultado de la verificacion
        """
        errors: List[str] = []
        prev_hash = GENESIS_HASH
        
        for i, evidence in enumerate(self.evidences):
            evidence_id = evidence.get('evidence_id', f'pos_{i}')
            stored_chain_hash = evidence.get('chain_hash', '')
            stored_prev_hash = evidence.get('prev_chain_hash', '')
            
            # Verificar que prev_chain_hash coincida con el hash anterior
            if stored_prev_hash != prev_hash:
                errors.append(
                    f"Posicion {i} ({evidence_id}): prev_chain_hash no coincide. "
                    f"Esperado: {prev_hash[:16]}..., encontrado: {stored_prev_hash[:16]}..."
                )
                return ChainVerificationResult(
                    valid=False,
                    total_evidences=len(self.evidences),
                    broken_at=i,
                    broken_evidence_id=evidence_id,
                    reason='prev_chain_hash mismatch (orden alterado o evidencia insertada/eliminada)',
                    errors=errors,
                )
            
            # Recalcular chain_hash
            expected_hash = compute_chain_hash(prev_hash, evidence)
            if stored_chain_hash != expected_hash:
                errors.append(
                    f"Posicion {i} ({evidence_id}): chain_hash no coincide. "
                    f"Esperado: {expected_hash[:16]}..., encontrado: {stored_chain_hash[:16]}..."
                )
                return ChainVerificationResult(
                    valid=False,
                    total_evidences=len(self.evidences),
                    broken_at=i,
                    broken_evidence_id=evidence_id,
                    reason='chain_hash mismatch (evidencia manipulada)',
                    errors=errors,
                )
            
            prev_hash = stored_chain_hash
        
        return ChainVerificationResult(
            valid=True,
            total_evidences=len(self.evidences),
        )

    def get_chain_summary(self) -> Dict[str, Any]:
        """Resumen de la cadena para inclusion en reportes."""
        return {
            'total_evidences': len(self.evidences),
            'genesis_hash': GENESIS_HASH,
            'head_hash': self._chain_hashes[-1] if self._chain_hashes else None,
            'chain_version': '1.0',
        }
