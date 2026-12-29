"""Servidor MCP minimo (Fase 6 ARTEX).

Expone las tools del engine como herramientas MCP por JSON-RPC 2.0 sobre
stdio (mensajes newline-delimited), sin dependencias externas:
``initialize``, ``tools/list`` y ``tools/call`` con las tools ``list_tasks``,
``get_task``, ``run_task``, ``list_findings``, ``retest_task`` y
``approve_intent``. ``handle_message`` es una funcion pura y testeable;
``serve_stdio`` conecta el protocolo con stdin/stdout.
"""

from __future__ import annotations

import json
from typing import Any, Optional, TextIO

from scripts.engine.engine import Budgets, Engine
from scripts.graph.backend import connect_database
from scripts.graph.exploration import ExplorationGraph

TOOL_DEFINITIONS = [
    {
        "name": "list_tasks",
        "description": "Listar tareas del motor",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_task",
        "description": "Detalle de una tarea con nodos, aristas y coverage",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
        },
    },
    {
        "name": "run_task",
        "description": "Ejecutar el loop autonomo de una tarea (sincrono)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "max_intents": {"type": "integer"},
                "max_turns": {"type": "integer"},
            },
            "required": ["task_id"],
        },
    },
    {
        "name": "list_findings",
        "description": "Listar findings de una tarea",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
        },
    },
    {
        "name": "retest_task",
        "description": "Ejecutar una rondada de retest autonomo",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
        },
    },
    {
        "name": "approve_intent",
        "description": "Resolver la aprobacion de un intent (decision humana)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "intent_id": {"type": "string"},
                "decision": {"type": "string", "enum": ["allow", "deny"]},
                "actor": {"type": "string"},
            },
            "required": ["task_id", "intent_id", "decision"],
        },
    },
]


class MCPServer:
    def __init__(self, db_path: str, tool_runner: Any = None) -> None:
        self.db_path = db_path
        self.tool_runner = tool_runner

    def handle_message(self, message: dict[str, Any]) -> Optional[dict[str, Any]]:
        if "id" not in message:
            return None
        try:
            result = self._dispatch(message.get("method", ""), message.get("params") or {})
            return {"jsonrpc": "2.0", "id": message["id"], "result": result}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": message["id"],
                "error": {"code": -32603, "message": f"{type(exc).__name__}: {exc}"},
            }

    def _dispatch(self, method: str, params: dict[str, Any]) -> Any:
        if method == "initialize":
            return {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "security-advisor-auditor", "version": "6.0.0"},
            }
        if method == "tools/list":
            return {"tools": TOOL_DEFINITIONS}
        if method == "tools/call":
            return self._call_tool(params["name"], params.get("arguments") or {})
        if method == "ping":
            return {}
        raise ValueError(f"metodo desconocido: {method}")

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        if name == "run_task":
            with connect_database(self.db_path) as db:
                engine = Engine(db, tool_runner=self.tool_runner)
                budgets = Budgets(
                    max_intents=int(arguments.get("max_intents", 50)),
                    max_turns=int(arguments.get("max_turns", 50)),
                )
                return engine.run(arguments["task_id"], budgets)
        if name == "approve_intent":
            with connect_database(self.db_path) as db:
                engine = Engine(db, tool_runner=self.tool_runner)
                if engine.gate is None:
                    raise ValueError("gate deshabilitado")
                decision_id = engine.gate.approve(
                    arguments["task_id"],
                    arguments["intent_id"],
                    arguments.get("actor", "mcp"),
                    arguments["decision"],
                )
                return {"decision_id": decision_id}
        with connect_database(self.db_path) as db:
            graph = ExplorationGraph(db)
            if name == "list_tasks":
                return [task.to_dict() for task in graph.list_tasks()]
            if name == "get_task":
                task = graph.get_task(arguments["task_id"])
                if task is None:
                    raise ValueError("tarea no encontrada")
                return {
                    "task": task.to_dict(),
                    "nodes": [n.to_dict() for n in graph.list_nodes(arguments["task_id"])],
                    "coverage": graph.coverage(arguments["task_id"]),
                }
            if name == "list_findings":
                return [node.to_dict() for node in graph.list_nodes(arguments["task_id"], type="finding")]
            if name == "retest_task":
                from scripts.engine.autoretest import RetestLoop

                loop = RetestLoop(graph)
                return loop.run_once(arguments["task_id"])
            raise ValueError(f"tool desconocida: {name}")

    def serve_stdio(self, stdin: TextIO, stdout: TextIO) -> None:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            response = self.handle_message(message)
            if response is not None:
                stdout.write(json.dumps(response, ensure_ascii=False, default=str) + "\n")
                stdout.flush()
