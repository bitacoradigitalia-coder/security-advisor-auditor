"""
Purple Team Loop for Security Advisor Auditor v2.3.

Implementa el ciclo Red Team -> Blue Team -> Red Team automatizado:
1. Red Team encuentra una vuln (usando el scanner)
2. Blue Team genera una regla de deteccion/bloqueo
3. Red Team re-escanea contra un WAF simulado para validar que la regla bloquea
4. Si bloquea -> la regla se "despliega"; si no -> se ajusta

Usa un WAF simulado local (no requiere APIs externas de Cloudflare/SIEM).
El WAF simulado puede aplicarse a requests HTTP locales.

Uso:
    from scripts.integrations.purple_team import PurpleTeamLoop

    loop = PurpleTeamLoop()
    result = loop.run_cycle(target_findings)
    print(result.to_dict())
"""

import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Callable


@dataclass
class DetectionRule:
    """Regla de deteccion/bloqueo generada por Blue Team."""
    rule_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    name: str = ""
    pattern: str = ""  # Regex para detectar el ataque
    action: str = "block"  # block, log, challenge
    severity: str = "high"
    source_finding_id: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    active: bool = True
    hit_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            'rule_id': self.rule_id,
            'name': self.name,
            'pattern': self.pattern,
            'action': self.action,
            'severity': self.severity,
            'source_finding_id': self.source_finding_id,
            'created_at': self.created_at,
            'active': self.active,
            'hit_count': self.hit_count,
        }

    def matches(self, text: str) -> bool:
        """Verifica si el texto coincide con el patron de la regla."""
        try:
            return bool(re.search(self.pattern, text, re.IGNORECASE))
        except re.error:
            return False


@dataclass
class WafEvent:
    """Evento registrado por el WAF simulado."""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    request_path: str = ""
    request_body: str = ""
    matched_rule_id: Optional[str] = None
    action_taken: str = "allow"  # allow, block, log

    def to_dict(self) -> Dict[str, Any]:
        return {
            'timestamp': self.timestamp,
            'request_path': self.request_path,
            'request_body': self.request_body[:200],
            'matched_rule_id': self.matched_rule_id,
            'action_taken': self.action_taken,
        }


class SimulatedWAF:
    """
    WAF simulado local. Aplica reglas de deteccion a requests.
    No requiere APIs externas; simula el comportamiento de un WAF.
    """

    def __init__(self) -> None:
        self.rules: List[DetectionRule] = []
        self.events: List[WafEvent] = []
    
    def add_rule(self, rule: DetectionRule) -> None:
        self.rules.append(rule)
    
    def remove_rule(self, rule_id: str) -> bool:
        original = len(self.rules)
        self.rules = [r for r in self.rules if r.rule_id != rule_id]
        return len(self.rules) < original
    
    def list_rules(self) -> List[DetectionRule]:
        return list(self.rules)
    
    def inspect(self, path: str, body: str = "") -> WafEvent:
        """
        Inspecciona un request contra las reglas activas.
        
        Returns:
            WafEvent con la accion tomada
        """
        combined = f"{path} {body}"
        event = WafEvent(request_path=path, request_body=body)
        
        for rule in self.rules:
            if not rule.active:
                continue
            if rule.matches(combined):
                rule.hit_count += 1
                event.matched_rule_id = rule.rule_id
                event.action_taken = rule.action
                break
        
        self.events.append(event)
        return event
    
    def get_stats(self) -> Dict[str, Any]:
        return {
            'total_rules': len(self.rules),
            'active_rules': len([r for r in self.rules if r.active]),
            'total_events': len(self.events),
            'blocked': len([e for e in self.events if e.action_taken == 'block']),
            'allowed': len([e for e in self.events if e.action_taken == 'allow']),
        }


# Mapeo de tipos de vulnerabilidad a patrones de deteccion
VULN_TO_RULE_PATTERN: Dict[str, Dict[str, str]] = {
    'sqli': {
        'pattern': r"('|\x27)\s*(or|AND)\s+('|\x27)?\s*\d+\s*=\s*\d+|union\s+select|drop\s+table|or\s+'1'='1",
        'name': 'SQL Injection detected',
    },
    'xss': {
        'pattern': r'<script|onerror\s*=|onload\s*=|javascript:|alert\s*\(|document\.cookie',
        'name': 'XSS detected',
    },
    'rce': {
        'pattern': r';\s*(rm|cat|ls|id|whoami|wget|curl)|\|\s*(sh|bash)|`[^`]+`|\$\([^)]+\)',
        'name': 'Command Injection detected',
    },
    'ssrf': {
        'pattern': r'169\.254\.169\.254|metadata\.google|localhost|127\.0\.0\.1|0\.0\.0\.0',
        'name': 'SSRF detected',
    },
    'path_traversal': {
        'pattern': r'\.\./|\.\.\\|%2e%2e|etc/passwd|etc/shadow',
        'name': 'Path Traversal detected',
    },
    'idor': {
        'pattern': r'(id|user|account|order)\s*=\s*\d+.*(admin|root|other)',
        'name': 'IDOR/BOLA detected',
    },
    'lfi': {
        'pattern': r'\.\./|file://|php://|data://|expect://',
        'name': 'LFI detected',
    },
}

DEFAULT_PATTERN = r"<script|union\s+select|\.\./|eval\(|exec\(|system\("


@dataclass
class PurpleCycleResult:
    """Resultado de un ciclo Purple Team."""
    cycle_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    findings_processed: int = 0
    rules_generated: int = 0
    rules_blocked_attacks: int = 0
    rules_failed_to_block: int = 0
    rules: List[DetectionRule] = field(default_factory=list)
    waf_stats: Dict[str, Any] = field(default_factory=dict)
    iterations: List[Dict[str, Any]] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            'cycle_id': self.cycle_id,
            'findings_processed': self.findings_processed,
            'rules_generated': self.rules_generated,
            'rules_blocked_attacks': self.rules_blocked_attacks,
            'rules_failed_to_block': self.rules_failed_to_block,
            'rules': [r.to_dict() for r in self.rules],
            'waf_stats': self.waf_stats,
            'iterations': self.iterations,
            'timestamp': self.timestamp,
        }


class PurpleTeamLoop:
    """
    Loop Purple Team: Red -> Blue -> Red automatizado.
    
    1. Recibe findings de Red Team
    2. Blue Team genera reglas de deteccion
    3. Red Team simula attacks contra el WAF para validar bloqueo
    4. Reporta cuales reglas bloquean y cuales fallan
    """
    
    def __init__(self, waf: Optional[SimulatedWAF] = None) -> None:
        self.waf = waf or SimulatedWAF()
    
    def generate_rule_from_finding(self, finding: Dict[str, Any]) -> DetectionRule:
        """
        Blue Team: genera una regla de deteccion desde un finding.
        
        Args:
            finding: Dict del finding (debe tener 'type' o 'vulnerability_type')
        
        Returns:
            DetectionRule generada
        """
        vuln_type = finding.get('type') or finding.get('vulnerability_type') or ''
        vuln_type = vuln_type.lower()
        
        rule_info = VULN_TO_RULE_PATTERN.get(vuln_type, {
            'pattern': DEFAULT_PATTERN,
            'name': f'Generic rule for {vuln_type or "unknown"}',
        })
        
        return DetectionRule(
            name=rule_info['name'],
            pattern=rule_info['pattern'],
            action='block',
            severity=finding.get('severity', 'high'),
            source_finding_id=finding.get('id', finding.get('finding_id', '')),
        )
    
    def simulate_red_team_attack(self, finding: Dict[str, Any]) -> str:
        """
        Red Team: simula un attack basado en el finding.
        
        Returns:
            Texto del attack simulado
        """
        vuln_type = (finding.get('type') or finding.get('vulnerability_type') or '').lower()
        
        attacks = {
            'sqli': "/api/users?id=1' OR '1'='1",
            'xss': "/search?q=<script>alert('xss')</script>",
            'rce': "/api/exec?cmd=id;whoami",
            'ssrf': "/api/fetch?url=http://169.254.169.254/latest/meta-data",
            'path_traversal': "/api/file?path=../../../etc/passwd",
            'lfi': "/api/include?file=../../etc/passwd",
            'idor': "/api/orders/123?user=admin",
        }
        
        return attacks.get(vuln_type, f"/api/test?payload={finding.get('id', 'test')}")
    
    def run_cycle(self, findings: List[Dict[str, Any]]) -> PurpleCycleResult:
        """
        Ejecuta un ciclo completo Purple Team.
        
        Args:
            findings: Lista de findings de Red Team
        
        Returns:
            PurpleCycleResult con las reglas generadas y resultados
        """
        result = PurpleCycleResult()
        result.findings_processed = len(findings)
        
        for finding in findings:
            # Paso 1-2: Blue Team genera regla
            rule = self.generate_rule_from_finding(finding)
            self.waf.add_rule(rule)
            result.rules.append(rule)
            result.rules_generated += 1
            
            # Paso 3: Red Team simula attack y verifica si el WAF bloquea
            attack_path = self.simulate_red_team_attack(finding)
            event = self.waf.inspect(attack_path, body=attack_path)
            
            iteration = {
                'finding_id': finding.get('id', finding.get('finding_id', '')),
                'vuln_type': finding.get('type', finding.get('vulnerability_type', '')),
                'rule_id': rule.rule_id,
                'rule_name': rule.name,
                'attack_path': attack_path,
                'waf_action': event.action_taken,
                'blocked': event.action_taken == 'block',
            }
            result.iterations.append(iteration)
            
            if event.action_taken == 'block':
                result.rules_blocked_attacks += 1
            else:
                result.rules_failed_to_block += 1
        
        result.waf_stats = self.waf.get_stats()
        return result
    
    def run_iterative_cycle(self, findings: List[Dict[str, Any]], max_iterations: int = 3) -> PurpleCycleResult:
        """
        Ejecuta el ciclo de forma iterativa: si una regla no bloquea,
        se ajusta el patron y se reintenta.
        
        Args:
            findings: Lista de findings
            max_iterations: Maximo de iteraciones por finding
        
        Returns:
            PurpleCycleResult
        """
        result = PurpleCycleResult()
        result.findings_processed = len(findings)
        
        for finding in findings:
            rule = self.generate_rule_from_finding(finding)
            self.waf.add_rule(rule)
            result.rules.append(rule)
            result.rules_generated += 1
            
            attack_path = self.simulate_red_team_attack(finding)
            blocked = False
            
            for attempt in range(max_iterations):
                event = self.waf.inspect(attack_path, body=attack_path)
                blocked = event.action_taken == 'block'
                
                result.iterations.append({
                    'finding_id': finding.get('id', ''),
                    'attempt': attempt + 1,
                    'rule_id': rule.rule_id,
                    'waf_action': event.action_taken,
                    'blocked': blocked,
                })
                
                if blocked:
                    result.rules_blocked_attacks += 1
                    break
                else:
                    # Blue Team ajusta: relajar el patron
                    rule.pattern = rule.pattern.replace('\\s+', '\\s*').replace('\\b', '')
            
            if not blocked:
                result.rules_failed_to_block += 1
        
        result.waf_stats = self.waf.get_stats()
        return result
    
    def save_rules(self, path: str) -> None:
        """Guarda las reglas del WAF en un archivo JSON."""
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        data = {
            'rules': [r.to_dict() for r in self.waf.rules],
            'stats': self.waf.get_stats(),
            'saved_at': datetime.now(timezone.utc).isoformat(),
        }
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    
    def load_rules(self, path: str) -> None:
        """Carga reglas desde un archivo JSON."""
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        for r in data.get('rules', []):
            rule = DetectionRule(
                rule_id=r.get('rule_id', ''),
                name=r.get('name', ''),
                pattern=r.get('pattern', ''),
                action=r.get('action', 'block'),
                severity=r.get('severity', 'high'),
                source_finding_id=r.get('source_finding_id', ''),
                active=r.get('active', True),
                hit_count=r.get('hit_count', 0),
            )
            self.waf.rules.append(rule)
