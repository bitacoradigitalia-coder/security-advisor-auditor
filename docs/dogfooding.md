# Dogfooding — La herramienta se audita a sí misma

Dogfooding significa que Security Advisor Auditor escanea su **propio código fuente** para validar que funciona sobre código real y detectar sus propias debilidades.

## Cómo ejecutarlo

```bash
# Scan basico del repo
python scripts/audit.py scan . --output ./dogfood-report

# Scan completo con analizadores adicionales
python scripts/audit.py scan . --output ./dogfood-report --with-analyzers
```

## Automacion en CI

El workflow [`.github/workflows/dogfood.yml`](../.github/workflows/dogfood.yml) ejecuta el dogfood scan automaticamente en:
- Cada push a `main`
- Cada pull request a `main`
- Dispatch manual

El reporte se sube como artifact de GitHub Actions (retencion 7 dias).

## Que detecta

Al escanearse a si misma, la herramienta encuentra:
- Posibles secrets hardcodeados en fixtures de tests
- Configuraciones inseguras en los fixtures de IaC (Dockerfile, K8s, etc.)
- Patrones de codigo sospechoso en los analisisadores

Los findings de los fixtures de tests son **esperados** (son codigo deliberadamente vulnerable). Los findings en el codigo `scripts/` real son los que importan.

## Results actuales

Al 2026-11-11, el dogfood scan de este repo reporta:
- Motor principal: 15 observaciones
- IaC: 18 findings (mayoria de fixtures de tests)
- JavaScript: 8 findings (fixtures de benchmark)
- TypeScript: 3 findings (fixtures de benchmark)

Los findings en `scripts/` reales son minimos, lo que indica buena higiene de codigo.
