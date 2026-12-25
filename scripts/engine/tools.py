"""Tools reales del worker (Fase 2 ARTEX).

- ``static_analysis``: motor de analisis estatico existente sobre directorios.
- ``active_scan``: scanner activo existente, siempre detras de ScopeManager
  construido desde el scope de la tarea.

Ambas devuelven ToolResult con findings normalizados; nunca propagan
excepciones de red o de analisis al engine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from scripts.core.scope_manager import ScopeConfig, ScopeManager


@dataclass
class ToolResult:
    ok: bool
    tool: str
    target: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    facts: list[dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None


def _normalize_finding(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": raw.get("id"),
        "name": raw.get("title") or raw.get("name") or raw.get("type") or "finding",
        "severity": raw.get("severity", "info"),
        "description": raw.get("description", ""),
        "cwe": raw.get("cwe"),
        "location": raw.get("location", {}),
    }


def run_static_analysis(target: str, mode: str = "STANDARD") -> ToolResult:
    from scripts.security_auditor.engine import analyze

    root = Path(target)
    if not root.is_dir():
        return ToolResult(ok=False, tool="static_analysis", target=target, error=f"Directorio no encontrado: {target}")
    if mode not in ("QUICK", "STANDARD", "DEEP"):
        mode = "STANDARD"
    try:
        data = analyze(root, mode=mode)
    except Exception as exc:
        return ToolResult(
            ok=False,
            tool="static_analysis",
            target=target,
            error=f"{type(exc).__name__}: {exc}",
        )
    findings = [_normalize_finding(item) for item in data.get("findings", []) if isinstance(item, dict)]
    facts = [
        {
            "kind": "static_analysis_completed",
            "summary": f"Analisis estatico de {target} en modo {mode}",
            "findings_count": len(findings),
        }
    ]
    return ToolResult(ok=True, tool="static_analysis", target=target, findings=findings, facts=facts)


def _scope_manager(scope_entries: Optional[list[dict[str, str]]]) -> ScopeManager:
    config = ScopeConfig()
    if scope_entries:
        config.allowed_domains = sorted(
            {
                entry["value"]
                for entry in scope_entries
                if entry.get("type") in ("root_domain", "domain") and entry.get("value")
            }
        )
        config.allowed_ips = [
            entry["value"] for entry in scope_entries if entry.get("type") == "ip" and entry.get("value")
        ]
    return ScopeManager(config)


def run_active_scan(target: str, scope_entries: Optional[list[dict[str, str]]] = None) -> ToolResult:
    from scripts.pentesting.scanner import scan_target

    if not target.startswith(("http://", "https://")):
        return ToolResult(ok=False, tool="active_scan", target=target, error=f"URL invalida: {target}")
    try:
        data = scan_target(target, scope_manager=_scope_manager(scope_entries))
    except Exception as exc:
        return ToolResult(ok=False, tool="active_scan", target=target, error=f"{type(exc).__name__}: {exc}")
    raw_findings = data.get("findings") or data.get("vulnerabilities") or []
    findings = [_normalize_finding(item) for item in raw_findings if isinstance(item, dict)]
    facts = [
        {
            "kind": "active_scan_completed",
            "summary": f"Escaneo activo de {target}",
            "findings_count": len(findings),
        }
    ]
    return ToolResult(ok=True, tool="active_scan", target=target, findings=findings, facts=facts)


def default_tool_runner(tool: str, target: str, scope_entries: Optional[list[dict[str, str]]]) -> ToolResult:
    """Dispatch por nombre de tool; tool desconocida produce error controlado."""
    if tool == "static_analysis":
        return run_static_analysis(target)
    if tool == "active_scan":
        return run_active_scan(target, scope_entries)
    return ToolResult(ok=False, tool=tool, target=target, error=f"Tool desconocida: {tool}")
