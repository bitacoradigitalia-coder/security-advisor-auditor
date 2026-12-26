"""Helper para construir ScopeManager desde el scope de una tarea (Fase 4)."""

from __future__ import annotations

from typing import Optional

from scripts.core.scope_manager import ScopeConfig, ScopeManager


def scope_manager_for_task(scope_entries: Optional[list[dict[str, str]]]) -> ScopeManager:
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
