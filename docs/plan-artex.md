# Plan para alcanzar el nivel ARTEX

Referencia: [hoja de ruta ARTEX](artex-roadmap.md) y
[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) (AGPL-3.0). El plan se mantiene
en **clean room**: se replican conceptos y capacidades, no código.

## Estado actual

Implementado y verificado (tests en Python 3.10 y 3.12, ruff + mypy strict en
`scripts/core`):

| Área | Componentes |
|------|-------------|
| Grafos y persistencia (Fase 1) | `scripts/graph/`: SQLite, asset graph, exploration graph, CLI |
| Motor multi-agente (Fase 2) | `scripts/engine/`: planner/worker/retester, LLM pool opcional, fallback heurístico, CLI |
| Tráfico y evidencia (Fase 3) | `scripts/traffic/`: captura, store, verificación de evidencia, replay, CLI |
| Gates de aprobación (Fase 4) | `scripts/gates/`: reglas, store, gate; default `ask`, `--no-gate`, `--turbo` |
| Panel local + API (Fase 5) | `scripts/webui/`: loopback-only, Bearer token 0600, dashboard, `/api/metrics` (A21) |
| Autonomía (Fase 6) | `scripts/engine/llmpool.py`, `sandbox.py`, `autoretest.py`, `scripts/notifications.py` (webhooks + email A19), `scripts/mcp/` |
| Calidad (A13–A15) | logging estructurado, mypy strict en `scripts/core`, benchmark de precisión con recall/FN |
| SCA y containers (A16–A17) | análisis estático de Dockerfiles, dependency confusion/typosquatting (requirements.txt, package.json) |
| Exportación (A18, A20) | reglas YARA/Sigma, reportes PDF y XLSX (stdlib) |
| Estándares (A22) | mapeo CWE → OWASP SAMM, NIST CSF, CIS Controls |

## Brechas vs ARTEX

| Capacidad ARTEX | Estado actual | Brecha |
|-----------------|---------------|--------|
| Proxy MITM con CA propia y captura de sesiones de navegador | Traffic store + replay de PCAP/evidencia | No hay interceptación MITM ni CA; solo ingesta de capturas |
| Cycle de vida real de contenedores (levantado, aislamiento, scanning de imágenes) | Análisis **estático** de Dockerfiles (A16) | No se crean/ejecutan contenedores ni se escanean layers de imágenes |
| Tooling avanzado: GhIDRA, OAST, Repeater, Android, IoT | Tools heurísticas + LLM pool | Faltan adaptadores a esas herramientas externas |
| PostgreSQL, escalabilidad, madurez de producción | SQLite local + web UI loopback | Un solo nodo, sin pool de conexiones ni hardening de producción |
| Contrato real de API Hermes verificado | Planner/worker genéricos + MCP stdio mínimo | Sin verificación contra el contrato real de Hermes |
| Type checking strict global | mypy strict solo en `scripts/core` (16 archivos) | Resto de `scripts/` sin strict |

## Plan por fases

### Fase 7 — Proxy MITM con CA propia

**Estado**: implementada (`scripts/traffic/mitm/`: CA local con `openssl`,
proxy HTTP y HTTPS CONNECT loopback-only, exchanges en `TrafficStore`
ligados a la tarea; CLI `python -m scripts.traffic.mitm.cli`).

- **Objetivo**: interceptar tráfico HTTP/HTTPS de un navegador configurado para
  producir evidencia real de sesión, como el proxy de ARTEX.
- **Componentes** (nuevo `scripts/traffic/mitm/`):
  - Generación de CA local y certificados por host (stdlib + `cryptography`
    solo si se aprueba una dependencia; alternativa: invocar `openssl`).
  - Proxy HTTP/HTTPS loopback-only con registro de Exchange en `TrafficStore`.
  - captured sessions ligadas a assets y tareas del exploration graph.
- **DoD**:
  - [x] Tests con cliente HTTP y HTTPS (CONNECT) local a través del proxy
  - [x] CA y claves con permisos restrictivos (0600/0700)
  - [x] El proxy rechaza binding no loopback

### Fase 8 — Cycle real de contenedores Docker

**Estado**: implementada (`scripts/static_analysis/container_runtime.py`:
driver sobre el CLI `docker`, build/run con labels `saa.task`/`saa.managed`,
red `none` por defecto, publish de puertos solo loopback, scan de imagen
inspect y cleanup con `managed_container`).

- **Objetivo**: pasar del análisis estático (A16) a levantar contenedores de
  prueba, escanear imágenes y destruir recursos.
- **Componentes** (nuevo `scripts/static_analysis/container_runtime.py`):
  - Driver sobre el CLI `docker` (subprocess, sin SDK nuevo).
  - Build/run con redes aisadas loopback, nombres y labels por tarea.
  - Escaneo de imágenes generadas y cleanup garantizado (try/finally).
- **DoD**:
  - [x] Tests con runner mockado (build, run, scan, cleanup)
  - [x] Integración opcional con skip si no hay daemon Docker
  - [x] Ninguna exposición pública de puertos (validación loopback + red none)

### Fase 9 — Tooling avanzado

**Estado**: implementada (`scripts/pentesting/advanced/`: adaptadores
GhIDRA, OAST, Repeater, Android y IoT con `run(target, scope) ->
ToolResult`, validación de ScopeManager y errores controlados; las
herramientas reales son opcionales).

- **Objetivo**: adaptadores para GhIDRA (análisis binario), OAST
  (out-of-band), Repeater (repetición/manual de requests), Android e IoT.
- **Componentes** (nuevo `scripts/pentesting/advanced/`): cada adaptador
  expone `run(target, scope) -> ToolResult` y respeta `ScopeManager`.
- **DoD**:
  - [x] Cada adaptador con tests mockando la herramienta externa
  - [x] Herramientas reales opcionales y documentadas en el módulo

### Fase 10 — PostgreSQL y madurez de producción

**Estado**: implementada (`scripts/graph/postgres.py`: facade DB-API sobre
`psql` con el mismo schema logico `001_init`; `scripts/graph/backend.py`:
factory `connect_database`, SQLite sigue siendo el default; panel web con
opcion TLS loopback-only).

- **Objetivo**: opcionalidad de backend PostgreSQL con las mismas migraciones
  lógicas que SQLite, pool de conexiones y hardening del panel.
- **Componentes**: capa de base de datos con dos backend; migraciones
  versionadas; web UI con opciones de TLS/autenticación robusta si se exponen.
- **DoD**:
  - [x] Suite de tests contra SQLite (sin regresiones) y facade PostgreSQL
    con runner mockado
  - [x] Integracion real contra PostgreSQL con skip si no hay `psql` ni
    `SAA_TEST_POSTGRES_DSN`
  - [x] Default sigue siendo SQLite local; panel con opcion TLS loopback

### Fase 11 — Contrato real de Hermes + MCP

**Estado**: implementada (`scripts/engine/hermes.py`: contrato
versionado 1.0 con golden payloads en `tests/fixtures/hermes_contract/`,
cliente con reintentos; proveedor LLM `hermes` en `llm.py`;
`scripts/mcp/client.py` endurecido con timeouts, reconexion y registro
de tools en `scripts/mcp/registry.py`).

- **Objetivo**: verificar el planner/worker contra el contrato real de la API
  de Hermes y endurecer el servidor MCP stdio ya implementado.
- **Componentes**: suite de contratos (golden payloads), reconexión y
  timeouts del cliente MCP, registro de herramientas.
- **DoD**:
  - [x] Tests de contrato versionados (golden payloads request/response/error)
  - [x] Fallos de red controlled: reintentos Hermes y reconexion/timeout MCP,
    nunca propagan al engine

### Fase 12 — Calidad global

**Estado**: implementada con enfoque hibrido (`.mypy.ini`): strict completo
en los paquetes ARTEX (`core`, `graph`, `gates`, `traffic`, `engine`, `mcp`,
`webui`) y en los modulos ARTEX nuevos de `static_analysis` y
`pentesting/advanced`. El legacy (`security_auditor`, `audit.py`,
analisis legacy de static_analysis/pentesting) queda con overrides
`ignore_errors` documentados en `.mypy.ini` para su migration gradual.
`PostgresGraphDB` hereda de `GraphDB` (factory con tipo unico).

- **Objetivo**: extender mypy `strict` a todo `scripts/` y mantener los
  benchmarks de precisión en CI.
- **DoD**:
  - [x] `mypy --config-file .mypy.ini` sin errores en el alcance strict
    (70 archivos, mypy 1.10 y latest)
  - [x] Benchmark de precision/recall ejecutado en CI con umbrales
    versionados (A15)
  - [ ] Migration del legacy a strict (deuda documentada, separada)

## Progreso de validacion real (auto-guardado CI)

- CI Tests ahora levanta **PostgreSQL real** (servicio postgres:15) y el test
  de integracion del facade `psql` **pasa en CI** (838 passed, 5 skipped).
- SQL de grafos estandarizado a `ON CONFLICT DO NOTHING` (SQLite + PG).
- **Servidor OAST propio** loopback-only (`OastServer`) con E2E contra
  `OastAdapter`.
- CI valida ademas **Docker real** (build FROM scratch + scan + cleanup;
  `available()` corregido a `docker info` con stdout) y **captura de
  navegador real** (Playwright+Chromium en CI: `capture_session` a
  traves del MITM con exchange registrado).
- **GhIDRA real validado**: postScript `SaaVulnScript.java` emite
  `VULN|` y el adaptador detecta llamadas a strcpy/system en un binario
  compilado con gcc (E2E con GHIDRA_HOME + JAVA_HOME; skip en CI).
- Pendiente: verificacion del contrato Hermes contra la API real
  (requiere credenciales del usuario) y migration del legacy a mypy
  strict.

## Orden recomendado

1. Fase 12 (calidad global) — bajo riesgo, desbloquea las demás.
2. Fase 7 (MITM) y Fase 8 (contenedores) — las brechas de captura/ejecución.
3. Fase 9 (tooling) — depende de 7 y 8 para evidencia real.
4. Fase 10 (PostgreSQL/producción) y Fase 11 (Hermes/MCP) — madurez.

## Restricciones permanentes

- Python 3.10+ compatible (CI en 3.10); sintaxis solo de 3.12+.
- Sin dependencias nuevas sin aprobación explícita; stdlib primero.
- Web UI siempre loopback-only; tokens con permisos 0600.
- Gates de aprobación activos por defecto; nada activo sin scope autorizado.
- Tests y lint en cada entrega; un commit por mejora.
