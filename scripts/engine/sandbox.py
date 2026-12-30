"""Sandbox por tarea (Fase 6 ARTEX).

Aislamiento por tarea con tres capas:
- workspace dedicado por tarea en ``<db>/sandbox/<task_id>``;
- egress controlado: targets URL se validan contra el scope de la tarea con
  ``ScopeManager`` antes de ejecutar la tool;
- Docker opcional: ``docker_spec`` genera el spec de contenedor para una
  ejecucion futura en container (el lifecycle de contenedores no esta
  implementado; si no hay Docker se degrada a ejecucion local aislada).
"""

from __future__ import annotations

from typing import Any

import shutil
from pathlib import Path

from scripts.core.scope_manager import ScopeValidationError
from scripts.gates.tools_scope import scope_manager_for_task
from scripts.graph.models import Task

from .tools import ToolResult, default_tool_runner


class TaskSandbox:
    def __init__(self, db_path: str, use_docker: bool = False) -> None:
        self.db_path = db_path
        self.use_docker = use_docker
        self.workspace_root = Path(db_path).resolve().parent / "sandbox"

    @staticmethod
    def docker_available() -> bool:
        return shutil.which("docker") is not None

    def workspace_for(self, task_id: str) -> Path:
        workspace = self.workspace_root / task_id
        workspace.mkdir(parents=True, exist_ok=True)
        return workspace

    def docker_spec(self, task_id: str, image: str = "artex-worker:local") -> dict[str, Any]:
        if not self.docker_available():
            raise RuntimeError("Docker no disponible")
        return {
            "image": image,
            "workspace": str(self.workspace_for(task_id)),
            "network": "none",
            "read_only_rootfs": True,
        }

    def check_egress(self, task: Task, target: str) -> None:
        if not task.scope or not target.startswith(("http://", "https://")):
            return
        scope_manager = scope_manager_for_task(task.scope)
        scope_manager.validate_target(target)

    def execute(self, task: Task, tool: str, target: str) -> ToolResult:
        """Ejecucion local aislada: workspace + egress + tool real."""
        self.workspace_for(task.id)
        try:
            self.check_egress(task, target)
        except ScopeValidationError as exc:
            return ToolResult(ok=False, tool=tool, target=target, error=f"egreso denegado por scope: {exc}")
        return default_tool_runner(tool, target, task.scope)
