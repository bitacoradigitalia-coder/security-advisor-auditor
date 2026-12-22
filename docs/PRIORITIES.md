# Prioridades de Desarrollo

Roadmap priorizado para Security Advisor Auditor.

## Completadas ✅

| ID | Tarea | Descripción |
|----|-------|-------------|
| P0-1 | Refactor `audit.py` | Movido `import os` al top, eliminada línea duplicada en `_handle_idor`, header versionado corregido |
| P0-2 | Unificar versionado | README, audit.py, SKILL.md ahora dicen v2.3.0 |
| P1-1 | Integrar analizadores en `audit.py scan` | Flag `--with-analyzers` ejecuta JS/TS/PHP/IaC y guarda resultados aparte |
| P1-2 | Subcommand `audit.py iac` | `IaCAnalyzer` expuesto como subcomando CLI |
| P1-3 | Subcommand `audit.py oob` | `OOBServer` expuesto como subcomando CLI |
| P1-4 | Subcommand `audit.py sca` | SCA migrado a subcomando de `audit.py` |
| P1-5 | Cerrar issues huérfanos | Issues #9 (M15) y #10 (M16) cerrados |
| P2-1 | M19: Hash encadenado de evidencias | `EvidenceChain` con `verify_chain()` y CLI `verify-evidence` (#13) |
| P2-2 | M20: Threat modeling STRIDE | `StrideAnalyzer` inventaria componentes y mapea amenazas STRIDE a checks (#14) |
| P2-3 | M17: Mapeo OWASP/ASVS | `OwaspMapper` enriquece findings con categoria OWASP y refs ASVS (#11) |
| P2-4 | M18: Endpoints desde JS bundles | `JSHarvester` extrae rutas de .js/.js.map y detecta source maps (#12) |
| P2-5 | M14: XSS en DOM con Playwright | `DOMVerifier` con Playwright headless opcional (#8) |
| P2-6 | Loop Red→Blue→Red automatizado | `PurpleTeamLoop` con WAF simulado: Red encuentra, Blue genera reglas, Red valida (# roadmap 5) |

---

## Mejoras Adicionales Recomendadas

Checklist de mejoras técnicas priorizadas por impacto. Se marca [x] al completar cada una.

- [x] **A1 — Dogfooding**: La herramienta se audita a sí misma (`audit.py scan .` sobre su propio código). Workflow CI en `.github/workflows/dogfood.yml`, docs en `docs/dogfooding.md`.
- [x] **A2 — GitHub Action para CI/CD**: Action oficial en `action.yml` con inputs mode/fail-on/with-analyzers. Docs en `docs/github-action.md`.
- [x] **A3 — Diff de escaneos**: `ScanDiffer` en `scripts/core/scan_diff.py` compara dos audit.json: nuevos, cerrados, persistentes. CLI `scan-diff`. Tests en `tests/test_scan_diff.py` (8 tests).
- [x] **A4 — Sistema de plugins**: `PluginManager` en `scripts/core/plugins.py` carga reglas custom desde directorio. CLI `plugins list/create-example` y flag `scan --plugins-dir`. Tests en `tests/test_plugins.py` (10 tests).
- [x] **A5 — Coverage + linting en CI**: CI actualizado con pytest-cov, ruff, Codecov. Pre-commit config en `.pre-commit-config.yaml`.
- [x] **A6 — Reportes de cumplimiento**: `ComplianceReporter` en `scripts/reporting/compliance.py` mapea CWE a controles PCI-DSS/HIPAA/GDPR/SOC2. CLI `compliance --standard all`. Tests en `tests/test_compliance.py` (11 tests).
- [x] **A7 — Threat intelligence (CISA KEV)**: `ThreatIntel` en `scripts/core/threat_intel.py` carga catalogo KEV y prioriza findings por match CVE/CWE. CLI `threat-intel`. Tests en `tests/test_threat_intel.py` (10 tests).
- [x] **A8 — Anti prompt injection**: `PromptInjectionScanner` en `scripts/ai_defense/prompt_injection_scanner.py` detecta 8 patrones de PI embebida en codigo fuente. CLI `pi-scan` y flag `scan --pi-scan`. Tests en `tests/test_pi_scanner.py` (11 tests).

---

## Completadas — Resumen A5-A8

- [x] A5 — Coverage + linting en CI
- [x] A6 — Reportes de cumplimiento (PCI-DSS, HIPAA, GDPR, SOC2)
- [x] A7 — Threat intelligence (CISA KEV)
- [x] A8 — Anti prompt injection (escaneo de codigo fuente)
- [x] **A9 — Secrets en git history**: `GitSecretsScanner` en `scripts/core/git_secrets.py` escanea git log -p con 10 patrones de secrets. CLI `git-secrets`. Tests en `tests/test_git_secrets.py` (9 tests).
- [x] **A10 — Analisis de specs OpenAPI/Swagger**: `OpenAPIAnalyzer` en `scripts/static_analysis/openapi_analyzer.py` detecta endpoints sin auth, sensibles expuestos y schemes debiles. CLI `openapi-scan`. Tests en `tests/test_openapi_analyzer.py` (12 tests).
- [x] **A11 — Analizador nativo Go**: `GoAnalyzer` en `scripts/static_analysis/go_analyzer.py` con 10 reglas Go (command injection, SQLi, TLS skip, hardcoded secrets, weak random, etc.). Integra en `scan --with-analyzers`. Tests en `tests/test_go_analyzer.py` (13 tests).
- [x] **A12 — Multi-idioma (i18n)**: `i18n` en `scripts/core/i18n.py` con diccionarios ES/EN. Flag global `--lang es|en` y variable SA_LANG. Tests en `tests/test_i18n.py` (12 tests).

---

## Completadas — Resumen A9-A12

- [x] A9 — Secrets en git history
- [x] A10 — Analisis de specs OpenAPI/Swagger
- [x] A11 — Analizador nativo Go
- [x] A12 — Multi-idioma (i18n ES/EN)

---

## Completadas — Resumen A1-A4

Las 4 mejoras adicionales recomendadas estan completadas:
- [x] A1 — Dogfooding (workflow CI + docs)
- [x] A2 — GitHub Action (action.yml + docs)
- [x] A3 — Diff de escaneos (ScanDiffer + CLI)
- [x] A4 — Sistema de plugins (PluginManager + CLI)

---

## Próximas Prioridades

### P3 — Producto y Distribución

| ID | Tarea | Descripción |
|----|-------|-------------|
| P3-1 | Dashboard local con botón de escaneo | Selector de carpeta/ZIP, inicio/cancelación, progreso e informe |
| P3-2 | API REST con autenticación | Trabajos en segundo plano, persistencia y alertas |
| P3-3 | Empaquetado (pip, binarios) | Distribución y actualizaciones |
| P3-4 | Integraciones verificadas | Cloudflare WAF, SIEM, Hermes con contratos reales de API |

---

## Ciclo Purple Team 🟣 — COMPLETADO

La vision de Purple Team combina Red Team (ofensivo) y Blue Team (defensivo) en un ciclo continuo:

```
Red Team encuentra vuln
  → Blue Team genera regla de deteccion
  → Red Team valida que la regla bloquea
  → Blue Team ajusta
  → Repetir
```

**Piezas existentes:**
- ✅ Red Team: pentesting, fuzzing, IDOR/BOLA, OOB, PoC generator, JS endpoint harvest, DOM XSS verify
- ✅ Blue Team: AI Defense, Scope Manager, Verification Engine, Evidence Chain, Threat Modeling STRIDE, OWASP/ASVS Mapping
- ✅ Loop automatizado: `PurpleTeamLoop` con WAF simulado local

**El ciclo Purple Team esta completo.** Proximos pasos: P3 (producto y distribucion).
