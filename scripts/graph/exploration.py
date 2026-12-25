"""Exploration graph: razonamiento y progreso por tarea (Fase 1 ARTEX).

Responde a ``que se intentó, con qué resultado y por qué``: nodos
``goal / intent / fact / finding / hint`` conectados por aristas
``spawns / derived_from / yields / proves`` en una cadena de linaje.
Los anchors ligan nodos a assets del asset graph, lo que habilita la
coverage de assets por tarea.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Optional
from urllib.parse import urlsplit

from .assets import AssetGraph, service_host
from .db import GraphDB, utc_now
from .models import Asset, Edge, Node, Task, dumps_json, loads_json, new_id

NODE_TYPES = ("goal", "intent", "fact", "finding", "hint")

EDGE_TYPES = ("spawns", "derived_from", "yields", "proves")

TASK_STATUSES = ("pending", "running", "paused", "completed", "failed", "cancelled")

COVERAGE_STATUSES = ("pending", "covered", "proven")


class ExplorationGraph:
    def __init__(self, db: GraphDB) -> None:
        self.db = db
        self.assets = AssetGraph(db)

    # ------------------------------------------------------------------
    # Tasks
    # ------------------------------------------------------------------

    def create_task(
        self,
        name: str,
        company_id: Optional[str] = None,
        goal: Optional[str] = None,
        scope: Optional[list[dict[str, str]]] = None,
    ) -> Task:
        if company_id and self.assets.get_company(company_id) is None:
            raise ValueError(f"Company no encontrada: {company_id}")
        now = utc_now()
        task = Task(
            id=new_id("task"),
            name=name,
            status="pending",
            company_id=company_id,
            goal=goal,
            scope=scope or [],
            created_at=now,
            updated_at=now,
        )
        self.db.execute(
            "INSERT INTO tasks (id, company_id, name, status, goal, scope_json,"
            " created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                task.id,
                task.company_id,
                task.name,
                task.status,
                task.goal,
                dumps_json(task.scope),
                task.created_at,
                task.updated_at,
            ),
        )
        if goal:
            self.add_node(task.id, "goal", {"description": goal})
        self.log_activity(task.id, "task_created", detail={"goal": goal})
        return task

    def get_task(self, task_id: str) -> Optional[Task]:
        row = self.db.query_one("SELECT * FROM tasks WHERE id = ?", (task_id,))
        return Task.from_row(row) if row else None

    def list_tasks(self, status: Optional[str] = None) -> list[Task]:
        if status:
            rows = self.db.query_all("SELECT * FROM tasks WHERE status = ? ORDER BY created_at", (status,))
        else:
            rows = self.db.query_all("SELECT * FROM tasks ORDER BY created_at")
        return [Task.from_row(row) for row in rows]

    def update_task_status(self, task_id: str, status: str) -> Task:
        if status not in TASK_STATUSES:
            raise ValueError(f"Estado de tarea invalido: {status}")
        if self.get_task(task_id) is None:
            raise ValueError(f"Tarea no encontrada: {task_id}")
        self.db.execute(
            "UPDATE tasks SET status = ?, updated_at = ? WHERE id = ?",
            (status, utc_now(), task_id),
        )
        self.log_activity(task_id, "status_changed", detail={"status": status})
        return self.get_task(task_id)  # type: ignore[return-value]

    # ------------------------------------------------------------------
    # Nodos
    # ------------------------------------------------------------------

    def add_node(
        self,
        task_id: str,
        type: str,
        content: Optional[dict[str, Any]] = None,
        external_id: Optional[str] = None,
    ) -> Node:
        if type not in NODE_TYPES:
            raise ValueError(f"Tipo de nodo invalido: {type}")
        if self.get_task(task_id) is None:
            raise ValueError(f"Tarea no encontrada: {task_id}")
        node = Node(
            id=new_id("node"),
            task_id=task_id,
            type=type,
            content=content or {},
            external_id=external_id,
            created_at=utc_now(),
        )
        self.db.execute(
            "INSERT INTO exploration_nodes (id, task_id, type, content_json,"
            " external_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                node.id,
                node.task_id,
                node.type,
                dumps_json(node.content),
                node.external_id,
                node.created_at,
            ),
        )
        return node

    def get_node(self, node_id: str) -> Optional[Node]:
        row = self.db.query_one("SELECT * FROM exploration_nodes WHERE id = ?", (node_id,))
        return Node.from_row(row) if row else None

    def update_node_content(self, node_id: str, content: dict[str, Any]) -> Node:
        """Reemplaza el contenido de un nodo (p.ej. marcar goal probado)."""
        node = self.get_node(node_id)
        if node is None:
            raise ValueError(f"Nodo no encontrado: {node_id}")
        self.db.execute(
            "UPDATE exploration_nodes SET content_json = ? WHERE id = ?",
            (dumps_json(content), node_id),
        )
        return self.get_node(node_id)  # type: ignore[return-value]

    def list_nodes(self, task_id: str, type: Optional[str] = None) -> list[Node]:
        if type:
            rows = self.db.query_all(
                "SELECT * FROM exploration_nodes WHERE task_id = ? AND type = ? ORDER BY created_at",
                (task_id, type),
            )
        else:
            rows = self.db.query_all(
                "SELECT * FROM exploration_nodes WHERE task_id = ? ORDER BY created_at",
                (task_id,),
            )
        return [Node.from_row(row) for row in rows]

    # ------------------------------------------------------------------
    # Aristas y linaje
    # ------------------------------------------------------------------

    def add_edge(self, task_id: str, source_id: str, target_id: str, type: str) -> Edge:
        if type not in EDGE_TYPES:
            raise ValueError(f"Tipo de arista invalido: {type}")
        source = self.get_node(source_id)
        target = self.get_node(target_id)
        if source is None or target is None:
            raise ValueError("Los nodos origen y destino deben existir")
        if source.task_id != task_id or target.task_id != task_id:
            raise ValueError("Los nodos deben pertenecer a la misma tarea")
        self.db.execute(
            "INSERT OR IGNORE INTO exploration_edges (task_id, source_id, target_id, type) VALUES (?, ?, ?, ?)",
            (task_id, source_id, target_id, type),
        )
        row = self.db.query_one(
            "SELECT * FROM exploration_edges WHERE task_id = ? AND source_id = ? AND target_id = ? AND type = ?",
            (task_id, source_id, target_id, type),
        )
        return Edge.from_row(row)  # type: ignore[arg-type]

    def get_edges(self, task_id: str, source_id: Optional[str] = None) -> list[Edge]:
        if source_id:
            rows = self.db.query_all(
                "SELECT * FROM exploration_edges WHERE task_id = ? AND source_id = ? ORDER BY id",
                (task_id, source_id),
            )
        else:
            rows = self.db.query_all(
                "SELECT * FROM exploration_edges WHERE task_id = ? ORDER BY id",
                (task_id,),
            )
        return [Edge.from_row(row) for row in rows]

    def ancestors(self, task_id: str, node_id: str) -> list[Node]:
        """Recorre en BFS las aristas en sentido inverso y devuelve predecesores."""
        seen: set[str] = set()
        queue = [node_id]
        result: list[Node] = []
        while queue:
            current = queue.pop(0)
            rows = self.db.query_all(
                "SELECT source_id FROM exploration_edges WHERE task_id = ? AND target_id = ?",
                (task_id, current),
            )
            for row in rows:
                source_id = row["source_id"]
                if source_id in seen:
                    continue
                seen.add(source_id)
                node = self.get_node(source_id)
                if node:
                    result.append(node)
                    queue.append(source_id)
        return result

    # ------------------------------------------------------------------
    # Anchors: vinculan nodos del exploration graph con assets
    # ------------------------------------------------------------------

    def add_anchor(self, node_id: str, asset_id: str) -> None:
        if self.get_node(node_id) is None:
            raise ValueError(f"Nodo no encontrado: {node_id}")
        if self.assets.get_asset(asset_id) is None:
            raise ValueError(f"Asset no encontrado: {asset_id}")
        self.db.execute(
            "INSERT OR IGNORE INTO exploration_anchors (node_id, asset_id) VALUES (?, ?)",
            (node_id, asset_id),
        )

    def list_anchors(self, node_id: Optional[str] = None, asset_id: Optional[str] = None) -> list[dict[str, str]]:
        sql = "SELECT node_id, asset_id FROM exploration_anchors"
        clauses: list[str] = []
        params: list[str] = []
        if node_id:
            clauses.append("node_id = ?")
            params.append(node_id)
        if asset_id:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        rows = self.db.query_all(sql, tuple(params))
        return [{"node_id": row["node_id"], "asset_id": row["asset_id"]} for row in rows]

    def nodes_for_asset(self, asset_id: str) -> list[Node]:
        rows = self.db.query_all(
            "SELECT n.* FROM exploration_nodes n"
            " JOIN exploration_anchors a ON a.node_id = n.id"
            " WHERE a.asset_id = ? ORDER BY n.created_at",
            (asset_id,),
        )
        return [Node.from_row(row) for row in rows]

    # ------------------------------------------------------------------
    # Activity log
    # ------------------------------------------------------------------

    def log_activity(
        self,
        task_id: str,
        kind: str,
        node_id: Optional[str] = None,
        detail: Optional[dict[str, Any]] = None,
    ) -> None:
        if self.get_task(task_id) is None:
            raise ValueError(f"Tarea no encontrada: {task_id}")
        self.db.execute(
            "INSERT INTO activity (task_id, node_id, kind, detail_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (task_id, node_id, kind, dumps_json(detail), utc_now()),
        )

    def activity(self, task_id: str, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.query_all(
            "SELECT id, node_id, kind, detail_json, created_at FROM activity"
            " WHERE task_id = ? ORDER BY id DESC LIMIT ?",
            (task_id, limit),
        )
        return [
            {
                "id": row["id"],
                "node_id": row["node_id"],
                "kind": row["kind"],
                "detail": loads_json(row["detail_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    # ------------------------------------------------------------------
    # Coverage ledger
    # ------------------------------------------------------------------

    def mark_covered(
        self,
        task_id: str,
        asset_id: str,
        intent_id: Optional[str] = None,
        status: str = "covered",
    ) -> None:
        if status not in COVERAGE_STATUSES:
            raise ValueError(f"Estado de coverage invalido: {status}")
        if self.get_task(task_id) is None:
            raise ValueError(f"Tarea no encontrada: {task_id}")
        if self.assets.get_asset(asset_id) is None:
            raise ValueError(f"Asset no encontrado: {asset_id}")
        self.db.execute(
            "INSERT INTO coverage_ledger (task_id, asset_id, intent_id, status,"
            " updated_at) VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(task_id, asset_id) DO UPDATE SET"
            " intent_id = excluded.intent_id, status = excluded.status,"
            " updated_at = excluded.updated_at",
            (task_id, asset_id, intent_id, status, utc_now()),
        )

    def scope_assets(self, task_id: str) -> list[Asset]:
        """Assets de la company de la tarea que caen dentro de su scope."""
        task = self.get_task(task_id)
        if task is None:
            raise ValueError(f"Tarea no encontrada: {task_id}")
        if not task.company_id:
            return []
        assets = self.assets.list_assets(company_id=task.company_id)
        if not task.scope:
            return assets
        return [asset for asset in assets if any(matches_scope_entry(asset, entry) for entry in task.scope)]

    def coverage(self, task_id: str) -> dict[str, Any]:
        task = self.get_task(task_id)
        if task is None:
            raise ValueError(f"Tarea no encontrada: {task_id}")
        rows = self.db.query_all(
            "SELECT c.asset_id, c.intent_id, c.status, a.value, a.type"
            " FROM coverage_ledger c JOIN assets a ON a.id = c.asset_id"
            " WHERE c.task_id = ? ORDER BY a.type, a.value",
            (task_id,),
        )
        items = [
            {
                "asset_id": row["asset_id"],
                "asset_value": row["value"],
                "asset_type": row["type"],
                "intent_id": row["intent_id"],
                "status": row["status"],
            }
            for row in rows
        ]
        counts = {"pending": 0, "covered": 0, "proven": 0}
        for item in items:
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        return {
            "task_id": task_id,
            "scope_assets": len(self.scope_assets(task_id)),
            "tracked": len(items),
            "counts": counts,
            "items": items,
        }


def asset_host_value(asset: Asset) -> str:
    """Valor normalizado para matchear scope segun el tipo del asset."""
    if asset.type == "endpoint":
        return (urlsplit(asset.value).hostname or asset.value).lower()
    if asset.type in ("service", "app"):
        return service_host(asset.value)
    return asset.value.strip().lower()


def matches_scope_entry(asset: Asset, entry: dict[str, str]) -> bool:
    kind = entry["type"]
    expected = entry["value"].strip().lower()
    value = asset_host_value(asset)
    if kind in ("root_domain", "domain"):
        return value == expected or value.endswith("." + expected)
    if kind == "ip":
        return value == expected
    if kind == "cidr":
        try:
            return ipaddress.ip_address(value) in ipaddress.ip_network(expected)
        except ValueError:
            return False
    if kind == "url":
        return asset.value.strip().lower().startswith(expected)
    return False
