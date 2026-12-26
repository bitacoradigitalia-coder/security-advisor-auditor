"""Vinculacion de evidencia de trafico a findings (Fase 3 ARTEX).

``attach_evidence`` liga los exchanges capturados de una tarea a un nodo
finding con citas textuales del response body. ``verify``
comprueba que cada cita aparezca literalmente en el exchange guardado,
de modo que la evidencia sea verificable y no afirmativa.
"""

from __future__ import annotations

from typing import Any

from scripts.graph.exploration import ExplorationGraph
from scripts.graph.models import Node

from .store import QUOTE_CHARS, Exchange, TrafficStore


def make_quote(exchange: Exchange) -> str:
    """Cita textual verbatim del inicio del response body."""
    return exchange.response_body[:QUOTE_CHARS]


def attach_evidence(
    graph: ExplorationGraph,
    store: TrafficStore,
    finding_node: Node,
    task_id: str,
    limit: int = 2,
) -> list[dict[str, Any]]:
    """Vincula exchanges recientes de la tarea al finding con citas."""
    evidence: list[dict[str, Any]] = []
    for exchange in store.list(task_id=task_id, limit=50):
        if not exchange.response_body:
            continue
        evidence.append(
            {
                "exchange_id": exchange.id,
                "method": exchange.method,
                "url": exchange.url,
                "status_code": exchange.status_code,
                "quote": make_quote(exchange),
            }
        )
        if len(evidence) >= limit:
            break
    content = dict(finding_node.content)
    content["evidence_traffic"] = evidence
    graph.update_node_content(finding_node.id, content)
    return evidence


def verify_finding_evidence(graph: ExplorationGraph, store: TrafficStore, finding_node: Node) -> dict[str, Any]:
    """Verifica que las citas del finding consten literalmente en los exchanges."""
    checks: list[dict[str, Any]] = []
    for item in finding_node.content.get("evidence_traffic", []):
        exchange = store.get(item["exchange_id"])
        quote = item.get("quote", "")
        ok = exchange is not None and bool(quote) and quote in exchange.response_body
        checks.append(
            {
                "exchange_id": item["exchange_id"],
                "url": item.get("url"),
                "ok": ok,
            }
        )
    return {"finding_id": finding_node.id, "ok": all(c["ok"] for c in checks), "checks": checks}
