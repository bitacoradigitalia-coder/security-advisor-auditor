"""Registro de herramientas MCP con validacion de argumentos (Fase 11 ARTEX)."""

from __future__ import annotations

from typing import Any, Optional


class ToolRegistry:
    def __init__(self, definitions: Optional[list[dict[str, Any]]] = None) -> None:
        self._tools: dict[str, dict[str, Any]] = {}
        for definition in definitions or []:
            self.register(definition)

    def register(self, definition: dict[str, Any]) -> None:
        name = definition.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("la tool requiere 'name'")
        schema = definition.get("inputSchema", {})
        if not isinstance(schema, dict):
            raise ValueError(f"inputSchema de {name} debe ser objeto")
        self._tools[name] = definition

    def list(self) -> list[dict[str, Any]]:
        return list(self._tools.values())

    def get(self, name: str) -> dict[str, Any]:
        if name not in self._tools:
            raise KeyError(name)
        return self._tools[name]

    def validate_arguments(self, name: str, arguments: dict[str, Any]) -> None:
        definition = self.get(name)
        required = definition.get("inputSchema", {}).get("required", [])
        missing = [field for field in required if field not in arguments]
        if missing:
            raise ValueError(f"argumentos requeridos faltantes para {name}: {missing}")
