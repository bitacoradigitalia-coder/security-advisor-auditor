# Prioridades de Desarrollo

Roadmap priorizado para Security Advisor Auditor.

## Completadas ✅

### P0 — Fundaion
| ID | Tarea | Descripción |
|----|-------|-------------|
| P0-1 | Refactor `audit.py` | Movido `import os` al top, eliminada línea duplicada en `_handle_idor` |
| P0-2 | Unificar versionado | README, audit.py, SKILL.md ahora dicen v2.3.0 |

### P1 — CLI y integración
| ID | Tarea | Descripción |
|----|-------|-------------|
| P1-1 | Integrar analizadores en `scan` | Flag `--with-analyzers` ejecuta JS/TS/PHP/Go/IaC |
| P1-2 | Subcommand `audit.py iac` | `IaCAnalyzer` como CLI |
| P1-3 | Subcommand `audit.py oob` | `OOBServer` como CLI |
| P1-4 | Subcommand `audit.py sca` | SCA como subcomando |
| P1-5 | Cerrar issues huérfanos | #9 (M15) y #10 (M16) cerrados |

### P2 — Purple Team (completo)
| ID | Tarea | Descripción |
|----|-------|-------------|
| P2-1 | M19: Hash encadenado | `EvidenceChain` + CLI `verify-evidence` (#13) |
| P2-2 | M20: STRIDE | `StrideAnalyzer` + CLI `threat-model` (#14) |
| P2-3 | M17: OWASP/ASVS | `OwaspMapper` + CLI `owasp-coverage` (#11) |
| P2-4 | M18: JS endpoints | `JSHarvester` + CLI `js-harvest` (#12) |
| P2-5 | M14: XSS DOM | `DOMVerifier` + CLI `dom-verify` (#8) |
| P2-6 | Loop Red→Blue→Red | `PurpleTeamLoop` + CLI `purple-loop` |

### Mejoras Adicionales A1-A12
| ID | Tarea | Descripción |
|----|-------|-------------|
| A1 | Dogfooding | Workflow CI `.github/workflows/dogfood.yml` |
| A2 | GitHub Action | `action.yml` composite action |
| A3 | Diff de escaneos | `ScanDiffer` + CLI `scan-diff` |
| A4 | Sistema de plugins | `PluginManager` + CLI `plugins` |
| A5 | Coverage + linting CI | pytest-cov, ruff, Codecov, pre-commit |
| A6 | Reportes de cumplimiento | `ComplianceReporter` (PCI-DSS, HIPAA, GDPR, SOC2) |
| A7 | Threat intelligence KEV | `ThreatIntel` + CLI `threat-intel` |
| A8 | Anti prompt injection | `PromptInjectionScanner` + CLI `pi-scan` |
| A9 | Secrets en git history | `GitSecretsScanner` + CLI `git-secrets` |
| A10 | Analisis OpenAPI/Swagger | `OpenAPIAnalyzer` + CLI `openapi-scan` |
| A11 | Analizador Go | `GoAnalyzer` (10 reglas) |
| A12 | Multi-idioma i18n | Modulo i18n ES/EN + flag `--lang` |

---

## Pendientes — Mejoras Adicionales

Checklist de mejoras técnicas. Se marca [x] al completar cada una.

- [ ] **A13 — Manejo de errores y logging**: Reemplazar `except: pass` por logging estructurado (DEBUG/INFO/WARNING/ERROR).
- [ ] **A14 — Type hints strict (mypy)**: Endurecer `mypy.ini` a `strict = True` para todo el codigo.
- [ ] **A15 — Benchmark de precision**: Expandir `test_fp_benchmark.py` para medir falsos positivos/negativos con corpus versionado.
- [ ] **A16 — Escaneo de imagens Docker**: Analizar imagens Docker en busca de vulnerabilidades (similar a Trivy).
- [ ] **A17 — Deteccion de dependency confusion**: Detectar ataques de confusion de dependencias en registros publicos.
- [ ] **A18 — Exportacion a reglas YARA**: Convertir findings en reglas YARA/Sigma para herramientas de detection.
- [ ] **A19 — Webhooks de alerta**: Notificar findings criticos via webhook (Slack, Teams, Discord, email).
- [ ] **A20 — Mas formatos de reporte**: Agregar PDF y Excel ademas de JSON/Markdown/SARIF/HTML.
- [ ] **A21 — Dashboard de metricas**: Visualizacion de tendencias de findings a lo largo del tiempo.
- [ ] **A22 — Comparacion contra mas estandares**: Mapear a OWASP SAMM, NIST CSF, CIS Controls.

---

## P3 — Producto y Distribucion (para despues)

| ID | Tarea | Descripción |
|----|-------|-------------|
| P3-1 | Dashboard local | Selector de carpeta/ZIP, inicio/cancelación, progreso e informe |
| P3-2 | API REST | Trabajos en segundo plano, persistencia y alertas |
| P3-3 | Empaquetado (pip, binarios) | Distribucion y actualizaciones |
| P3-4 | Integraciones verificadas | Cloudflare WAF, SIEM, Hermes con contratos reales |

---

## Ciclo Purple Team 🟣 — COMPLETADO

```
Red Team encuentra vuln
  → Blue Team genera regla de deteccion
  → Red Team valida que la regla bloquea
  → Blue Team ajusta
  → Repetir
```

**Piezas existentes:**
- ✅ Red Team: pentesting, fuzzing, IDOR/BOLA, OOB, PoC, JS harvest, DOM verify
- ✅ Blue Team: AI Defense, Scope Manager, Verification Engine, Evidence Chain, STRIDE, OWASP/ASVS
- ✅ Loop automatizado: `PurpleTeamLoop` con WAF simulado

**El ciclo Purple Team esta completo.**

---

## Hoja de ruta ARTEX — Fases 1 a 6

Vision: llevar el proyecto de CLI batch (`scan -> reporte`) a plataforma
autonoma con grafos de conocimiento y agentes, tomando como referencia
arquitectura a [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) (AGPL-3.0)
**sin copiar su codigo** (reimplementacion propia MIT, ver clean room).

Detalle completo, componentes por fase y Definition of Done:
[docs/artex-roadmap.md](artex-roadmap.md).

| Fase | Nombre | Estado |
|------|--------|--------|
| 1 | Persistencia y grafos de conocimiento (SQLite, asset + exploration graph, CLI `graph`) | En implementacion |
| 2 | Motor multi-agente (planner / worker / retester con LLM opcional) | Implementada |
| 3 | Captura de trafic y evidencia vinculada a findings | Implementada |
| 4 | Approval gates human-in-the-loop (intercept, target gate, turbo) | Implementada |
| 5 | Web UI local y API REST | Implementada |
| 6 | Avanzado: sandbox por tarea, multi-LLM, retest autonomo, MCP | Implementada |
