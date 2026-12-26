"""Worker: clama intents pendientes, ejecuta tools y hace write-back (Fase 2).

Write-back en ambos grafos:
- facts y findings como nodos del exploration graph con aristas
  ``yields``/``proves`` desde el intent;
- anchors hacia el asset y coverage ledger para que el planner sepa qué
dirección está cubierta.

Un intent falla de forma controlada: deja un fact ``tool_error`` y marca
coverage ``pending`` para no reintentar infinitamente en el mismo run.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from scripts.graph.exploration import ExplorationGraph
from scripts.graph.models import Asset, Node, Task
from scripts.gates.gate import ApprovalGate, Approver
from scripts.traffic.capture import capture_requests
from scripts.traffic.evidence import attach_evidence
from scripts.traffic.store import TrafficStore

from .tools import ToolResult, default_tool_runner

ToolRunner = Callable[[str, str, Optional[list[dict[str, str]]]], ToolResult]


class Worker:
    def __init__(
        self,
        graph: ExplorationGraph,
        tool_runner: Optional[ToolRunner] = None,
        traffic_store: Optional[TrafficStore] = None,
        gate: Optional[ApprovalGate] = None,
        turbo: bool = False,
        approver: Optional[Approver] = None,
    ) -> None:
        self.graph = graph
        self.tool_runner = tool_runner or default_tool_runner
        self.traffic_store = traffic_store
        self.gate = gate
        self.turbo = turbo
        self.approver = approver

    def pending_intents(self, task_id: str) -> list[Node]:
        """Intents sin aristas de salida y sin coverage registrada."""
        covered_intents = {item["intent_id"] for item in self.graph.coverage(task_id)["items"] if item["intent_id"]}
        pending: list[Node] = []
        for node in self.graph.list_nodes(task_id, type="intent"):
            if node.id in covered_intents:
                continue
            if self.graph.get_edges(task_id, source_id=node.id):
                continue
            pending.append(node)
        return pending

    def work_next(self, task_id: str) -> Optional[dict[str, Any]]:
        pending = self.pending_intents(task_id)
        if not pending:
            return None
        intent = pending[0]
        task = self.graph.get_task(task_id)
        if task is None:
            raise ValueError(f"Tarea no encontrada: {task_id}")
        asset = self._intent_asset(intent)
        content = intent.content
        tool = str(content.get("tool", "static_analysis"))
        target = str(content.get("target") or (asset.value if asset else ""))
        if self.gate is not None:
            decision = self.gate.check_tool(task, intent, tool, target, turbo=self.turbo, approver=self.approver)
            if decision.action == "deny":
                result = ToolResult(ok=False, tool=tool, target=target, error=f"denegado por gate: {decision.reason}")
                self._write_back(task, intent, asset, result)
                return {"intent_id": intent.id, "ok": False, "status": "denied", "error": result.error}
            if decision.action == "ask":
                return {
                    "intent_id": intent.id,
                    "ok": False,
                    "status": "awaiting_approval",
                    "error": decision.reason,
                }
        result = self._execute_with_capture(tool, target, task)
        self._write_back(task, intent, asset, result)
        return {
            "intent_id": intent.id,
            "ok": result.ok,
            "findings": len(result.findings),
            "error": result.error,
        }

    def _execute_with_capture(self, tool: str, target: str, task: Task) -> ToolResult:
        if self.traffic_store is None:
            return self.tool_runner(tool, target, task.scope)
        with capture_requests(self.traffic_store, task.id):
            return self.tool_runner(tool, target, task.scope)

    def _intent_asset(self, intent: Node) -> Optional[Asset]:
        anchors = self.graph.list_anchors(node_id=intent.id)
        if not anchors:
            return None
        return self.graph.assets.get_asset(anchors[0]["asset_id"])

    def _write_back(self, task: Task, intent: Node, asset: Optional[Asset], result: ToolResult) -> None:
        task_id = task.id
        if not result.ok:
            fact = self.graph.add_node(
                task_id,
                "fact",
                {"kind": "tool_error", "tool": result.tool, "error": result.error},
            )
            self.graph.add_edge(task_id, intent.id, fact.id, "yields")
            if asset:
                self.graph.add_anchor(fact.id, asset.id)
                self.graph.mark_covered(task_id, asset.id, intent_id=intent.id, status="pending")
            self.graph.log_activity(task_id, "tool_failed", node_id=intent.id, detail={"error": result.error})
            return
        for raw_fact in result.facts:
            fact = self.graph.add_node(task_id, "fact", raw_fact)
            self.graph.add_edge(task_id, intent.id, fact.id, "yields")
            if asset:
                self.graph.add_anchor(fact.id, asset.id)
        for raw in result.findings:
            observation = self.graph.add_node(
                task_id,
                "fact",
                {
                    "kind": "tool_observation",
                    "summary": raw.get("name", "finding"),
                    "severity": raw.get("severity", "info"),
                },
            )
            self.graph.add_edge(task_id, intent.id, observation.id, "yields")
            finding = self.graph.add_node(
                task_id,
                "finding",
                {
                    "name": raw.get("name", "finding"),
                    "severity": raw.get("severity", "info"),
                    "description": raw.get("description", ""),
                    "cwe": raw.get("cwe"),
                    "location": raw.get("location", {}),
                    "retest_status": "pending",
                },
                external_id=raw.get("id"),
            )
            self.graph.add_edge(task_id, observation.id, finding.id, "proves")
            if asset:
                self.graph.add_anchor(finding.id, asset.id)
            if self.traffic_store is not None:
                attach_evidence(self.graph, self.traffic_store, finding, task_id)
            self.graph.log_activity(
                task_id,
                "finding_recorded",
                node_id=finding.id,
                detail={"name": raw.get("name"), "severity": raw.get("severity")},
            )
        if asset:
            self.graph.mark_covered(task_id, asset.id, intent_id=intent.id, status="covered")
        self.graph.log_activity(task_id, "intent_completed", node_id=intent.id)
