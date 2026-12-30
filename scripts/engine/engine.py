"""Engine: loop autonomo planner -> worker -> write-back (Fase 2 ARTEX).

Cada turno: el planner despacha intents nuevos para assets sin cubrir y el
worker ejecuta un intent pendiente. El loop cierra con ``prove_goal`` cuando
todos los assets del scope estan cubiertos; se detiene por budgets, pausa o
cancelacion (causa registrada en activity).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Optional

from scripts.graph.db import GraphDB, utc_now
from scripts.graph.exploration import ExplorationGraph
from scripts.gates.gate import ApprovalGate, Approver
from scripts.gates.store import ApprovalStore
from scripts.traffic.store import TrafficStore

from .llm import LLMClient
from .planner import Planner
from .retester import Retester
from .worker import ToolRunner, Worker


@dataclass
class Budgets:
    max_intents: int = 50
    max_seconds: float = 300
    max_turns: int = 50


class Engine:
    def __init__(
        self,
        db: GraphDB,
        llm: Optional[LLMClient] = None,
        tool_runner: Optional[ToolRunner] = None,
        probe: Any = None,
        turbo: bool = False,
        approver: Optional[Approver] = None,
        gate_enabled: bool = True,
    ) -> None:
        self.db = db
        self.graph = ExplorationGraph(db)
        self.traffic = TrafficStore(db)
        self.approvals = ApprovalStore(db)
        self.gate = ApprovalGate(self.approvals, self.graph) if gate_enabled else None
        self.planner = Planner(self.graph, llm)
        self.worker = Worker(
            self.graph,
            tool_runner,
            traffic_store=self.traffic,
            gate=self.gate,
            turbo=turbo,
            approver=approver,
        )
        self.retester = Retester(self.graph, probe)

    def run(self, task_id: str, budgets: Optional[Budgets] = None) -> dict[str, Any]:
        budgets = budgets or Budgets()
        task = self.graph.get_task(task_id)
        if task is None:
            raise ValueError(f"Tarea no encontrada: {task_id}")
        if task.status == "cancelled":
            return {"task_id": task_id, "status": "cancelled", "stop_reason": "cancelled"}
        self.graph.update_task_status(task_id, "running")
        self.graph.log_activity(task_id, "engine_started")
        start = time.monotonic()
        turns = 0
        dispatched_total = 0
        worked_total = 0
        stop_reason = "no_progress"
        while True:
            if time.monotonic() - start > budgets.max_seconds:
                stop_reason = "budget_time"
                break
            if turns >= budgets.max_turns:
                stop_reason = "budget_turns"
                break
            if dispatched_total >= budgets.max_intents:
                stop_reason = "budget_intents"
                break
            current = self.graph.get_task(task_id)
            if current is None:
                raise ValueError(f"Tarea no encontrada: {task_id}")
            if current.status == "paused":
                stop_reason = "paused"
                break
            if current.status == "cancelled":
                stop_reason = "cancelled"
                break
            limit = min(5, budgets.max_intents - dispatched_total)
            dispatched = self.planner.plan(task_id, limit=limit)
            dispatched_total += len(dispatched)
            worked = self.worker.work_next(task_id)
            if worked is not None:
                if worked.get("status") == "awaiting_approval":
                    self.pause(task_id, "approval_required")
                    stop_reason = "awaiting_approval"
                    break
                worked_total += 1
            turns += 1
            if not dispatched and worked is None:
                pending = self.planner.pending_assets(task_id)
                stop_reason = "completed" if not pending else "no_progress"
                break
        if stop_reason == "completed":
            self._prove_goal(task_id)
        self.graph.log_activity(
            task_id,
            "engine_stopped",
            detail={"stop_reason": stop_reason, "turns": turns},
        )
        final = self.graph.get_task(task_id)
        return {
            "task_id": task_id,
            "status": final.status if final else "unknown",
            "stop_reason": stop_reason,
            "turns": turns,
            "intents_dispatched": dispatched_total,
            "intents_worked": worked_total,
            "pending_assets": len(self.planner.pending_assets(task_id)),
        }

    def _prove_goal(self, task_id: str) -> None:
        for goal in self.graph.list_nodes(task_id, type="goal"):
            content = dict(goal.content)
            content["proven"] = True
            content["proven_at"] = utc_now()
            self.graph.update_node_content(goal.id, content)
        self.graph.update_task_status(task_id, "completed")
        self.graph.log_activity(task_id, "goal_proven")

    def pause(self, task_id: str, cause: str) -> None:
        self.graph.update_task_status(task_id, "paused")
        self.graph.log_activity(task_id, "paused", detail={"cause": cause})

    def cancel(self, task_id: str, cause: str) -> None:
        self.graph.update_task_status(task_id, "cancelled")
        self.graph.log_activity(task_id, "cancelled", detail={"cause": cause})
