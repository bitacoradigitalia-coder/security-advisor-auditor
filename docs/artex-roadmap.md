# Hoja de ruta ARTEX: de auditor batch a plataforma autónoma

Referencia arquitectónica: [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) (AGPL-3.0),
sistema self-hosted de pentesting autónomo con IA. Este documento define cómo
`security-advisor-auditor` evoluciona hasta alcanzar ese nivel **reimplementando la
arquitectura en Python con licencia MIT propia**: no se copia código de ARTEX.

## Principios

- **Clean room**: solo se replican conceptos (grafos, roles de agentes, gates),
  no el código. Cada fase se diseña contra las necesidades del proyecto.
- **Offline primero**: SQLite en lugar de PostgreSQL; LLM opcional y configurable
  (Ollama local u endpoint OpenAI-compatible). El análisis estático existente
  sigue funcionando sin ninguna clave de API.
- **Autorización y alcance**: todo escaneo activo respeta `ScopeManager` y
  `EngagementManager`, como ya ocurre hoy. Ninguna fase elimina ese contrato.
- **Entregas incrementales**: cada fase se entrega con tests, docs y PR propio.

## Visión de estado final

Una tarea se crea con un goal; un **planner** lo descompone en intents; **workers**
ejecutan intents con las herramientas del proyecto (analizadores estáticos,
scanner activo, fuzzer) y escriben hechos y hallazgos de vuelta a los grafos;
un **retester** re-evalúa hallazgos; el loop se cierra con `prove_goal`.
Todo finding queda ligado a activos y a evidencia de tráfico capturada.

---

## Fase 1 — Persistencia y grafos de conocimiento

**Estado**: en implementación (esta entrega).

**Objetivo**: que los resultados dejen de ser archivos aislados y vivan en una
base de datos local con dos grafos enlazados, como en ARTEX.

- **Asset graph (global)**: companies, scope por company, assets
  (`root_domain / subdomain / ip / service / app / endpoint`) con jerarquía
  padre-hijo, deduplicación por clave normalizada y `first_seen/last_seen`.
- **Exploration graph (por tarea)**: nodos `goal / intent / fact / finding / hint`,
  aristas `spawns / derived_from / yields / proves`, anchors que ligan nodos a
  assets, activity log y coverage ledger por asset.
- **Persistencia**: SQLite con schema idempotente y registro de migraciones
  (nombre + SHA-256). Migración a PostgreSQL queda como evolución opcional.
- **CLI**: `python -m scripts.graph.cli` para gestionar companies, scope, assets,
  tasks, nodos, aristas, anchors, activity y coverage.

**Componentes**: `scripts/graph/` (`db.py`, `models.py`, `assets.py`,
`exploration.py`, `cli.py`) + tests en `tests/test_graph_*.py`.

**Definition of Done**:
- [x] Schema SQLite idempotente con migraciones registradas
- [x] Asset graph: companies, scope, observe/upsert de assets con jerarquía
- [x] Exploration graph: tasks, nodos, aristas, anchors, activity, coverage
- [x] CLI standalone `python -m scripts.graph.cli`
- [x] Tests de las tres capas (db, assets, exploration)

## Fase 2 — Motor multi-agente (planner / worker / retester)

**Estado**: implementada (paquete `scripts/engine/` + CLI
`python -m scripts.engine.cli` con `run/status/pause/cancel/retest`).
Depende de la Fase 1.

**Objetivo**: bucle autónomo cerrado y event-driven que persista en los grafos.

- **LLM client agnóstico**: claves en storage local cifrado, soporte Ollama
  local y endpoints OpenAI-compatible; sin llaves hardcodeadas.
- **Planner**: lee el exploration graph, juzga goals y despacha intents solo
  cuando hay dirección sin cubrir; mantiene una todolist por tarea.
- **Worker**: clama un intent, ejecuta tools reales (analizadores estáticos,
  scanner activo detrás de `ScopeManager`, fuzzer) y hace write-back de facts,
  assets y findings a ambos grafos.
- **Retester**: re-ejecuta findings y los marca `Fixed / Still reproducible /
  Cannot confirm`.
- **Controles de budget**: tokens, turns y tiempo por tarea; pause/cancel por
  intent con causa registrada en activity.

**Definition of Done**:
- [x] Loop planner→worker→write-back demo en app vulnerable local
- [x] Tools existentes integrados como herramientas del worker
  (`analyze` estático y `scan_target` activo tras `ScopeManager`)
- [x] Budgets (intents/turns/tiempo) y pause/cancel de tarea verificados con tests
- [x] Rastreo de actividad auditable de cada decisión

Notas de implementación: el LLM es opcional vía variables `ARTEX_LLM_*`
(Ollama local u endpoint OpenAI-compatible; las claves van por entorno, no
en el repo). Sin proveedor configurado el planner es heurístico. El
pause/cancel es a nivel tarea (el control por intent queda para la Fase 6).
El retester clasifica findings como `fixed`, `still_reproducible` o
`cannot_confirm` preservando la evidencia original.

## Fase 3 — Captura de tráfico y evidencia

**Estado**: implementada (paquete `scripts/traffic/` + CLI
`python -m scripts.traffic.cli` con `exchanges/show/replay/evidence`,
integrada en el worker y el engine). Depende de la Fase 2.

**Objetivo**: findings con "recibos": request/response reales vinculables.

- Proxy de grabación HTTP(S) (MITM con CA propia) para las llamadas de las tools.
- Evidencia request/response vinculada a findings con citas textuales verificables.
- Replay de exchanges capturados desde el store de tráfico.
- Extensión de navegador (opcional) para capturar sesiones autenticadas.

**Definition of Done**:
- [x] Captura de tráfico de las tools en loopback (wrapper de `requests`,
  HTTP y HTTPS) persistida en `traffic_exchanges`
- [x] Finding con evidencia de tráfico y citas textuales verificables
- [x] Replay de una exchange capturada

Notas de implementación: la captura ocurre a nivel de la capa HTTP de las
tools (no es un proxy MITM con CA propia; ese proxy y la extensión de
navegador quedan como extensiones futuras de esta fase). La evidencia se
verifica comprobando que cada cita aparezca literalmente en el exchange
guardado.

## Fase 4 — Approval gates (human-in-the-loop)

**Estado**: implementada (paquete `scripts/gates/` + CLI
`python -m scripts.gates.cli` con `rule/history/approve`, integrado en el
worker y el engine). Depende de la Fase 2.

- Reglas de interceptación por `string`, `regex` o prefijo de argv (solo Bash).
- Target gate: rechaza targets no aprobados dentro del alcance declarado.
- Toda decisión de aprobación registra actor, fuente y motivo; historial consultable.
- Modo turbo opcional y auditado (decisiones automáticas marcadas `turbo`).

**Definition of Done**:
- [x] Reglas de aprobación por prefijo de comando verificadas con tests
- [x] Target gate integrado con ScopeManager
- [x] Historial de aprobaciones consultable por CLI

Notas de implementación: por defecto el engine requiere aprobación (`ask`)
por cada intent; se puede deshabilitar con `engine run --no-gate` y el modo
turbo se activa con `--turbo` (decisiones auto-aprobadas marcadas `turbo`).
La aprobación humana se resuelve con `gates approve` y el engine se reanuda
con `engine run`; cada decisión registra actor, fuente y motivo.

## Fase 5 — Web UI y API REST

**Estado**: implementada (paquete `scripts/webui/` + CLI
`python -m scripts.webui.cli serve/token`). Depende de las Fases 1-4.

**Objetivo**: dashboard local para operar tareas sin CLI.

- Dashboard local: tasks, findings, grafos de exploración y assets, tráfico.
- Trabajos en segundo plano con progreso y cancelación.
- Autenticación local; la exposición remota requiere diseño de seguridad propio
  (no se expone públicamente por defecto).

**Definition of Done**:
- [x] Ejecutar una tarea desde la UI con progreso en vivo (run en segundo
  plano con polling cada 3 segundos)
- [x] Visualizar grafos y findings desde la UI
- [x] API REST con auth (Bearer token guardado en `<db>.token` con 0600)
  para las operaciones de tareas

Notas de implementación: el servidor solo se vincula a loopback y rechaza
hosts no loopback; el dashboard es HTML/JS vanilla sin dependencias; el
run/pause/cancel/approve operan por API con jobs en hilos en segundo plano
(GraphDB con WAL y timeout para concurrencia).

## Fase 6 — Avanzado: sandbox, multi-LLM, retest autónomo, MCP

**Estado**: implementada (módulos separados, cada uno con tests propios).

- **Sandbox por tarea** (`scripts/engine/sandbox.py`): workspace aislado por
  tarea, egress validado con `ScopeManager` y `docker_spec` opcional; el
  lifecycle de contenedores no está implementado y degrada a ejecución
  local aislada.
- **Multi-proveedor LLM** (`scripts/engine/llmpool.py`): pool con rotación
  round-robin, health checks y failover con marca de proveedor caído.
- **Retest loop autónomo** (`scripts/engine/autoretest.py`): rondas
  continuas que se detienen al fixear findings o al agotarse las rondas.
- **MCP** (`scripts/mcp/`): servidor JSON-RPC 2.0 por stdio que expone las
  tools del engine (`list_tasks`, `get_task`, `run_task`, `list_findings`,
  `retest_task`, `approve_intent`) y cliente MCP por subproceso, sin
  dependencias externas.
- **Notificaciones** (`scripts/notifications.py`): webhooks generic/slack/
  teams/discord para findings que alcanzan el severity mínimo, con
  validación de URL contra hosts privados (extiende A19).

**Definition of Done**: cada módulo evaluado por separado con tests propios
(29 tests nuevos en la Fase 6).

---

## Dependencias y orden

```
Fase 1 (grafos) → Fase 2 (agentes) → Fase 3 (tráfico) ┐
                              Fase 4 (gates) ─────────┴→ Fase 5 (UI) → Fase 6
```

La Fase 4 puede adelantarse en paralelo a la Fase 3 si el orden de prioridad
cambia. Ninguna fase empieza sin la anterior como base de persistencia.
