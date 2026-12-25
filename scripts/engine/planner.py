"""Planner: descompone goals en intents sobre el exploration graph (Fase 2).

Con LLM: pide al proveedor un array JSON de intents validados contra los
assets pendientes. Sin LLM: planner heuristico que genera un intent por
asset sin cubrir. Nunca duplica intents ya despachados para un asset.
"""

from __future__ import annotations

from typing import Any, Optional

from scripts.graph.exploration import ExplorationGraph
from scripts.graph.models import Asset, Node, Task

from .llm import LLMClient, LLMError, extract_json_array

TOOLS = ("static_analysis", "active_scan")
MAX_INTENTS_PER_ROUND = 5


class Planner:
    def __init__(self, graph: ExplorationGraph, llm: Optional[LLMClient] = None) -> None:
        self.graph = graph
        self.llm = llm

    def pending_assets(self, task_id: str) -> list[Asset]:
        """Assets del scope de la tarea que aun no estan covered/proven."""
        task = self.graph.get_task(task_id)
        if task is None:
            raise ValueError(f"Tarea no encontrada: {task_id}")
        report = self.graph.coverage(task_id)
        done = {item["asset_id"] for item in report["items"] if item["status"] in ("covered", "proven")}
        return [asset for asset in self.graph.scope_assets(task_id) if asset.id not in done]

    def plan(self, task_id: str, limit: int = MAX_INTENTS_PER_ROUND) -> list[Node]:
        """Despacha intents nuevos para assets sin cubrir y sin intent previo."""
        task = self.graph.get_task(task_id)
        if task is None:
            raise ValueError(f"Tarea no encontrada: {task_id}")
        if limit <= 0:
            return []
        pending = self.pending_assets(task_id)
        intended = self._intent_asset_ids(task_id)
        todo = [asset for asset in pending if asset.id not in intended][:limit]
        if not todo:
            return []
        if self.llm is not None:
            specs = self._plan_with_llm(task, todo)
        else:
            specs = [self._heuristic_intent(asset) for asset in todo]
        goal_node = self._ensure_goal_node(task)
        dispatched: list[Node] = []
        for spec in specs:
            asset = self._resolve_asset(task_id, spec, todo)
            if asset is None:
                continue
            content = {
                "description": spec.get("description") or f"Analizar {asset.value}",
                "tool": spec["tool"],
                "target": spec.get("target") or asset.value,
            }
            node = self.graph.add_node(task_id, "intent", content)
            self.graph.add_edge(task_id, goal_node.id, node.id, "spawns")
            self.graph.add_anchor(node.id, asset.id)
            self.graph.log_activity(
                task_id,
                "intent_dispatched",
                node_id=node.id,
                detail={"asset_id": asset.id, "tool": content["tool"]},
            )
            dispatched.append(node)
        return dispatched

    def _intent_asset_ids(self, task_id: str) -> set[str]:
        ids: set[str] = set()
        for node in self.graph.list_nodes(task_id, type="intent"):
            for anchor in self.graph.list_anchors(node_id=node.id):
                ids.add(anchor["asset_id"])
        return ids

    def _heuristic_intent(self, asset: Asset) -> dict[str, Any]:
        if asset.type == "endpoint" and asset.value.startswith(("http://", "https://")):
            tool = "active_scan"
        else:
            tool = "static_analysis"
        return {
            "description": f"Analizar {asset.value}",
            "tool": tool,
            "target": asset.value,
            "asset_id": asset.id,
        }

    def _plan_with_llm(self, task: Task, assets: list[Asset]) -> list[dict[str, Any]]:
        known = {asset.id: asset for asset in assets}
        catalog = [{"asset_id": asset.id, "type": asset.type, "value": asset.value} for asset in assets]
        prompt = (
            "Eres el planner de un sistema autonomo de auditoria de seguridad. "
            f"Goal de la tarea: {task.goal or task.name}. "
            f"Assets pendientes: {catalog}. "
            "Descompón el goal en intents atacables uno por asset. "
            "Responde SOLO con un array JSON de objetos con estos campos: "
            'description (str), tool ("static_analysis" para directorios/local, '
            '"active_scan" para URLs http/https), target (str) y asset_id (debe ser '
            "uno de los asset_id listados)."
        )
        specs = extract_json_array(self.llm.generate(prompt))  # type: ignore[union-attr]
        valid: list[dict[str, Any]] = []
        for spec in specs:
            tool = spec.get("tool")
            asset_id = spec.get("asset_id")
            if tool not in TOOLS:
                raise LLMError(f"Tool invalida en intent LLM: {tool}")
            if asset_id not in known:
                raise LLMError(f"asset_id invalido en intent LLM: {asset_id}")
            valid.append(spec)
        return valid[: len(assets)]

    def _resolve_asset(self, task_id: str, spec: dict[str, Any], todo: list[Asset]) -> Optional[Asset]:
        asset_id = spec.get("asset_id")
        for asset in todo:
            if asset.id == asset_id:
                return asset
        return todo[0] if todo else None

    def _ensure_goal_node(self, task: Task) -> Node:
        goals = self.graph.list_nodes(task.id, type="goal")
        if goals:
            return goals[0]
        return self.graph.add_node(task.id, "goal", {"description": task.goal or task.name})
