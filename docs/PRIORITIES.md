# Prioridades de Desarrollo

 roadmap priorizado para Security Advisor Auditor. Las prioridades P0 ya fueron completadas (ver CHANGELOG).

## Completadas ✅

| ID | Tarea | Descripción |
|----|-------|-------------|
| P0-1 | Refactor `audit.py` | Movido `import os` al top, eliminada línea duplicada en `_handle_idor`, header versionado corregido |
| P0-2 | Unificar versionado | README, audit.py, SKILL.md ahora dicen v2.3.0 |

---

## Próximas Prioridades

### P1 — Alta Prioridad

| ID | Tarea | Descripción | Issues relacionados |
|----|-------|-------------|---------------------|
| P1-1 | Integrar analizadores en `audit.py scan` | Conectar `static_analysis/` (JS, TS, PHP, IaC), SCA e IaC al motor principal `security_auditor/engine.py` para que `scan` los ejecute de forma unificada | roadmap item 2 |
| P1-2 | Subcommand `audit.py iac` | Exponer `IaCAnalyzer` como subcomando CLI en vez de solo API Python | roadmap |
| P1-3 | Subcommand `audit.py oob` | Exponer `OOBServer`/`OOBScanner` como subcomando CLI | roadmap |
| P1-4 | Subcommand `audit.py sca` | Migrar `scripts/sca/cli.py` a subcomando de `audit.py` | roadmap |
| P1-5 | Cerrar issues huérfanos | M15 y M16 están implementados pero issues #9 y #10 siguen abiertos | #9, #10 |

### P2 — Media Prioridad (Camino a Purple Team)

| ID | Tarea | Descripción | Issues relacionados |
|----|-------|-------------|---------------------|
| P2-1 | M19: Hash encadenado de evidencias | Sello criptográfico encadenado para detectar manipulacion de reportes. Base para el ciclo Purple Team | #13 |
| P2-2 | M20: Threat modeling STRIDE | Mapeo de findings a categorias STRIDE para priorizacion de defensas Blue Team | #14 |
| P2-3 | M17: Mapeo OWASP Top 10 + ASVS 4.0 | Mapear findings a controles OWASP ASVS para Blue Team | #11 |
| P2-4 | M18: Descubrimiento endpoints desde JS bundles | Red Team: descubrir endpoints ocultos en bundles JavaScript | #12 |
| P2-5 | M14: Verificación XSS en DOM con Playwright | Red Team: verificar XSS en DOM real (opcional, requiere Playwright) | #8 |
| P2-6 | Loop Red→Blue→Red automatizado | Cuando Red Team confirma vuln, genera regla WAF/SIEM, Blue Team la despliega en simulacion, Red Team re-escanea para validar. Si bloquea → producción | roadmap item 5 |

### P3 — Producto y Distribución

| ID | Tarea | Descripción |
|----|-------|-------------|
| P3-1 | Dashboard local con botón de escaneo | Selector de carpeta/ZIP, inicio/cancelación, progreso e informe |
| P3-2 | API REST con autenticación | Trabajos en segundo plano, persistencia y alertas |
| P3-3 | Empaquetado (pip, binarios) | Distribución y actualizaciones |
| P3-4 | Integraciones verificadas | Cloudflare WAF, SIEM, Hermes con contratos reales de API |

---

## Ciclo Purple Team 🟣

La vision de Purple Team combina Red Team (ofensivo) y Blue Team (defensivo) en un ciclo continuo:

```
Red Team encuentra vuln
  → Blue Team genera regla de deteccion
  → Red Team valida que la regla bloquea
  → Blue Team ajusta
  → Repetir
```

**Piezas existentes:**
- ✅ Red Team: pentesting, fuzzing, IDOR/BOLA, OOB, PoC generator
- ✅ Blue Team: AI Defense, Scope Manager, Verification Engine
- 🔄 En camino: M19 (hash encadenado), M20 (STRIDE), M17 (OWASP/ASVS)

**Falta para cerrar el ciclo:**
- Remediacion automatica con rollback
- Integracion operational con WAF/SIEM
- Alertas en tiempo real
