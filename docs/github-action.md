# GitHub Action — Security Advisor Auditor

Action oficial de GitHub para ejecutar escaneos de seguridad automaticamente en PRs y pushes.

## Uso basico

```yaml
- uses: bitacoradigitalia-coder/security-advisor-auditor@v1
```

## Con inputs personalizados

```yaml
- uses: bitacoradigitalia-coder/security-advisor-auditor@v1
  with:
    mode: DEEP
    fail-on: high
    with-analyzers: 'true'
```

## Inputs

| Input | Descripcion | Default |
|-------|-------------|---------|
| `target` | Directorio a escanear | `${{ github.workspace }}` |
| `mode` | Modo estatico: QUICK, STANDARD, DEEP | `STANDARD` |
| `output` | Directorio de salida | `./security-report` |
| `with-analyzers` | Ejecutar analizadores adicionales | `true` |
| `fail-on` | Fallar si hay findings >= severidad (critical/high/medium/low/info/never) | `never` |

## Ejemplo en workflow de PR

```yaml
name: Security Scan
on: [pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: bitacoradigitalia-coder/security-advisor-auditor@v1
        with:
          mode: STANDARD
          fail-on: high
```

## Outputs

La action sube el reporte como artifact de GitHub Actions con nombre `security-report` (retencion 7 dias).
