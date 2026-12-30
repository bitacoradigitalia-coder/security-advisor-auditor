"""Gate de aprobacion human-in-the-loop (Fase 4 ARTEX).

``check_tool`` evalua, en orden: target gate (ScopeManager sobre el scope de
la tarea), decisiones humanas previas del intent, reglas de aprobacion y,
si la decision es ``ask``, el modo turbo o un approver humano. Toda decision
queda registrada en el ApprovalStore con actor, fuente y motivo.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

from scripts.core.scope_manager import ScopeValidationError
from scripts.graph.exploration import ExplorationGraph
from scripts.graph.models import Node, Task

from .rules import evaluate_rules
from .store import ApprovalStore
from .tools_scope import scope_manager_for_task


@dataclass
class GateDecision:
    action: str  # allow | deny | ask
    reason: str
    source: str


Approver = Callable[[dict[str, Any]], str]


class ApprovalGate:
    def __init__(self, store: ApprovalStore, graph: ExplorationGraph) -> None:
        self.store = store
        self.graph = graph

    def check_tool(
        self,
        task: Task,
        intent: Node,
        tool: str,
        target: str,
        turbo: bool = False,
        approver: Optional[Approver] = None,
    ) -> GateDecision:
        command = f"{tool} {target}"
        if self._target_denied(task, target):
            self.store.record_decision(
                task.id,
                intent.id,
                command,
                target,
                "deny",
                "system",
                "system",
                reason="target_fuera_de_scope",
            )
            return GateDecision("deny", "target fuera del scope declarado", "system")
        previous = self.store.find_decision(task.id, intent.id)
        if previous:
            return GateDecision(
                previous["decision"],
                f"decision previa de {previous['decided_by']}",
                previous["source"],
            )
        evaluation = evaluate_rules(self.store.list_rules(), command)
        if evaluation == "deny":
            self.store.record_decision(task.id, intent.id, command, target, "deny", "rule", "rule", reason="regla_deny")
            return GateDecision("deny", "regla deny matchea el command", "rule")
        if evaluation == "allow":
            self.store.record_decision(
                task.id, intent.id, command, target, "allow", "rule", "rule", reason="regla_allow"
            )
            return GateDecision("allow", "regla allow matchea el command", "rule")
        if turbo:
            self.store.record_decision(
                task.id,
                intent.id,
                command,
                target,
                "allow",
                "turbo",
                "turbo",
                reason="modo_turbo",
            )
            return GateDecision("allow", "aprobado automaticamente por turbo", "turbo")
        if approver is not None:
            info = {
                "task_id": task.id,
                "intent_id": intent.id,
                "command": command,
                "target": target,
            }
            decision = approver(info)
            if decision not in ("allow", "deny"):
                raise ValueError(f"Approver invalido: {decision}")
            self.store.record_decision(
                task.id,
                intent.id,
                command,
                target,
                decision,
                "human",
                "human",
                reason="approver_callback",
            )
            return GateDecision(decision, "decision del approver", "human")
        self.store.record_decision(
            task.id,
            intent.id,
            command,
            target,
            "ask",
            "system",
            "system",
            reason="approval_required",
        )
        return GateDecision("ask", "aprobacion humana requerida", "system")

    def _target_denied(self, task: Task, target: str) -> bool:
        if not task.scope or not target.startswith(("http://", "https://")):
            return False
        try:
            scope_manager = scope_manager_for_task(task.scope)
            scope_manager.validate_target(target)
            return False
        except ScopeValidationError:
            return True
        except Exception:
            return False

    def approve(
        self,
        task_id: str,
        intent_id: str,
        actor: str,
        decision: str,
        reason: Optional[str] = None,
    ) -> int:
        if decision not in ("allow", "deny"):
            raise ValueError(f"Decision invalida: {decision}")
        intent = self.graph.get_node(intent_id)
        if intent is None or intent.task_id != task_id:
            raise ValueError(f"Intent no encontrado en la tarea: {intent_id}")
        content = intent.content
        command = f"{content.get('tool', '')} {content.get('target', '')}".strip()
        return self.store.record_decision(
            task_id, intent_id, command, content.get("target"), decision, actor, "human", reason
        )

    def history(self, task_id: Optional[str] = None, limit: int = 100) -> list[dict[str, Any]]:
        return self.store.history(task_id=task_id, limit=limit)
