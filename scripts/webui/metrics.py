"""Metricas agregadas del panel local (mejora A21).

``compute_metrics`` resume el estado del graphe SQLite: tareas por estado,
findings por severidad, cobertura acumulada, assets, trafico y decisiones.
Lo exponen ``GET /api/metrics`` y la seccion "Metricas" del dashboard.
"""

from __future__ import annotations

from typing import Any

from scripts.gates.store import ApprovalStore
from scripts.graph.db import GraphDB
from scripts.graph.exploration import ExplorationGraph
from scripts.traffic.store import TrafficStore


def compute_metrics(db: GraphDB) -> dict[str, Any]:
    graph = ExplorationGraph(db)
    tasks = graph.list_tasks()
    tasks_by_status: dict[str, int] = {}
    findings_by_severity: dict[str, int] = {}
    findings_total = 0
    coverage_counts = {"pending": 0, "covered": 0, "proven": 0}
    for task in tasks:
        tasks_by_status[task.status] = tasks_by_status.get(task.status, 0) + 1
        counts = graph.coverage(task.id)["counts"]
        for key in coverage_counts:
            coverage_counts[key] += int(counts.get(key, 0))
        for node in graph.list_nodes(task.id, type="finding"):
            findings_total += 1
            severity = str(node.content.get("severity", "info"))
            findings_by_severity[severity] = findings_by_severity.get(severity, 0) + 1
    return {
        "tasks_total": len(tasks),
        "tasks_by_status": tasks_by_status,
        "findings_total": findings_total,
        "findings_by_severity": findings_by_severity,
        "coverage": coverage_counts,
        "assets_total": len(graph.assets.list_assets()),
        "traffic_total": len(TrafficStore(db).list(limit=1000)),
        "decisions_total": len(ApprovalStore(db).history(limit=1000)),
    }
