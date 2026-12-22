"""
Tests del modulo EvidenceChain (mejora M19).

Cubre: calculo de chain_hash, verificacion de cadena integra,
deteccion de evidencia manipulada, y deteccion de orden alterado.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from core.evidence_chain import (
    EvidenceChain,
    GENESIS_HASH,
    compute_chain_hash,
)


def make_evidence(eid: str, content: str = "test") -> dict:
    """Crea un diccionario de evidencia de prueba."""
    return {
        'evidence_id': eid,
        'evidence_type': 'response',
        'finding_id': 'finding-1',
        'response': {'status_code': 200, 'text': content},
        'timestamp': '2026-11-11T00:00:00+00:00',
        'source': 'test',
    }


class TestComputeChainHash(unittest.TestCase):
    """Calculo del chain_hash."""

    def test_genesis_uses_genesis_hash(self):
        """La primera evidencia usa GENESIS_HASH como prev_hash."""
        chain = EvidenceChain()
        ev = make_evidence('ev-1')
        chain_hash = chain.add_evidence(ev)
        
        self.assertEqual(chain.evidences[0]['prev_chain_hash'], GENESIS_HASH)
        self.assertEqual(len(chain_hash), 64)  # SHA256 hex
        
    def test_chain_hash_is_deterministic(self):
        """El mismo input produce el mismo chain_hash."""
        ev = make_evidence('ev-1')
        h1 = compute_chain_hash(GENESIS_HASH, ev)
        h2 = compute_chain_hash(GENESIS_HASH, ev)
        self.assertEqual(h1, h2)
    
    def test_different_content_different_hash(self):
        """Contenido diferente produce hash diferente."""
        ev1 = make_evidence('ev-1', content='aaa')
        ev2 = make_evidence('ev-1', content='bbb')
        h1 = compute_chain_hash(GENESIS_HASH, ev1)
        h2 = compute_chain_hash(GENESIS_HASH, ev2)
        self.assertNotEqual(h1, h2)


class TestEvidenceChain(unittest.TestCase):
    """Cadena de evidencias."""

    def test_valid_chain(self):
        """Cadena de 3 evidencias validas pasa la verificacion."""
        chain = EvidenceChain()
        for i in range(3):
            chain.add_evidence(make_evidence(f'ev-{i}'))
        
        result = chain.verify_chain()
        self.assertTrue(result.valid)
        self.assertEqual(result.total_evidences, 3)
    
    def test_tampered_evidence_breaks_chain(self):
        """Modificar una evidencia rompe la cadena en esa posicion."""
        chain = EvidenceChain()
        for i in range(3):
            chain.add_evidence(make_evidence(f'ev-{i}'))
        
        # Manipular la evidencia del medio
        chain.evidences[1]['response']['text'] = 'MODIFICADO'
        
        result = chain.verify_chain()
        self.assertFalse(result.valid)
        self.assertEqual(result.broken_at, 1)
        self.assertEqual(result.broken_evidence_id, 'ev-1')
        self.assertIn('manipulada', result.reason)
    
    def test_reordered_evidences_detected(self):
        """Evidencias en orden alterado son detectadas."""
        chain = EvidenceChain()
        for i in range(3):
            chain.add_evidence(make_evidence(f'ev-{i}'))
        
        # Intercambiar las primeras dos evidencias
        chain.evidences[0], chain.evidences[1] = chain.evidences[1], chain.evidences[0]
        
        result = chain.verify_chain()
        self.assertFalse(result.valid)
        self.assertEqual(result.broken_at, 0)
        self.assertIn('orden', result.reason)
    
    def test_save_and_load(self):
        """Guardar y cargar preserva la cadena."""
        chain = EvidenceChain()
        for i in range(3):
            chain.add_evidence(make_evidence(f'ev-{i}'))
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            path = f.name
        
        try:
            chain.save(path)
            loaded = EvidenceChain.load(path)
            result = loaded.verify_chain()
            self.assertTrue(result.valid)
            self.assertEqual(result.total_evidences, 3)
        finally:
            Path(path).unlink()
    
    def test_get_chain_summary(self):
        """El resumen de cadena tiene los campos esperados."""
        chain = EvidenceChain()
        for i in range(2):
            chain.add_evidence(make_evidence(f'ev-{i}'))
        
        summary = chain.get_chain_summary()
        self.assertEqual(summary['total_evidences'], 2)
        self.assertEqual(summary['genesis_hash'], GENESIS_HASH)
        self.assertIsNotNone(summary['head_hash'])
        self.assertEqual(len(summary['head_hash']), 64)


if __name__ == '__main__':
    unittest.main()
