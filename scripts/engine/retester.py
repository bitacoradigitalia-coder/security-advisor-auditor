"""Retester: re-ejecuta findings y los clasifica (Fase 2 ARTEX).

Para cada finding anclado a una URL http/https, el probe re-ejecuta la
comprobacion y el resultado se clasifica como ``fixed``,
``still_reproducible`` o ``cannot_confirm``. El estado queda en el nodo
y en el activity log; la evidencia original se preserva.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from scripts.graph.db import utc_now
from scripts.graph.exploration import ExplorationGraph

from .tools import run_active_scan

RETEST_STATUSES = ("fixed", "still_reproducible", "cannot_confirm")

Probe = Callable[[str], list[dict[str, Any]]]


def _signature(finding: dict[str, Any]) -> str:
    return f"{finding.get('name', '')}|{finding.get('location', {}).get('file', '')}"


class Retester:
    def __init__(self, graph: ExplorationGraph, probe: Optional[Probe] = None) -> None:
        self.graph = graph
        if probe is None:

            def probe(url: str) -> list[dict[str, Any]]:
                result = run_active_scan(url)
                if not result.ok:
                    raise RuntimeError(result.error or "probe fallo")
                return result.findings

        self.probe = probe

    def retest_task(self, task_id: str) -> dict[str, Any]:
        if self.graph.get_task(task_id) is None:
            raise ValueError(f"Tarea no encontrada: {task_id}")
        counts = {status: 0 for status in RETEST_STATUSES}
        skipped = 0
        for node in self.graph.list_nodes(task_id, type="finding"):
            asset = self._finding_asset(node.id)
            if asset is None or not asset.value.startswith(("http://", "https://")):
                skipped += 1
                continue
            signature = _signature(node.content)
            try:
                current = {_signature(item) for item in self.probe(asset.value)}
                status = "still_reproducible" if signature in current else "fixed"
            except Exception:
                status = "cannot_confirm"
            content = dict(node.content)
            content["retest_status"] = status
            content["retested_at"] = utc_now()
            self.graph.update_node_content(node.id, content)
            self.graph.log_activity(task_id, "finding_retested", node_id=node.id, detail={"status": status})
            counts[status] += 1
        return {"task_id": task_id, "counts": counts, "skipped": skipped}

    def _finding_asset(self, node_id: str) -> Any:
        anchors = self.graph.list_anchors(node_id=node_id)
        if not anchors:
            return None
        return self.graph.assets.get_asset(anchors[0]["asset_id"])
