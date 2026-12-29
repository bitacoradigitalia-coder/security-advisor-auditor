"""Retest loop autonomo (Fase 6 ARTEX).

``RetestLoop`` opera el retester de forma continua: cada rondada re-ejecuta
los findings pendientes o ``still_reproducible`` y se detiene cuando no
quedan reproducibles o se agotan las rondas maximas. Cada rondada y el
cierre quedan registrados en el activity log.
"""

from __future__ import annotations

import time
from typing import Any, Optional

from scripts.graph.exploration import ExplorationGraph

from .retester import Retester


class RetestLoop:
    def __init__(self, graph: ExplorationGraph, retester: Optional[Retester] = None) -> None:
        self.graph = graph
        self.retester = retester or Retester(graph)

    def pending_retests(self, task_id: str) -> int:
        count = 0
        for node in self.graph.list_nodes(task_id, type="finding"):
            if node.content.get("retest_status") in ("pending", "still_reproducible"):
                count += 1
        return count

    def run_once(self, task_id: str) -> dict[str, Any]:
        result = self.retester.retest_task(task_id)
        self.graph.log_activity(task_id, "autoretest_round", detail=result["counts"])
        return result

    def run_continuous(self, task_id: str, interval: float = 1.0, max_rounds: int = 10) -> dict[str, Any]:
        rounds = 0
        last: dict[str, Any] = {}
        while rounds < max_rounds:
            last = self.run_once(task_id)
            rounds += 1
            if last["counts"]["still_reproducible"] == 0:
                break
            time.sleep(interval)
        self.graph.log_activity(task_id, "autoretest_stopped", detail={"rounds": rounds})
        return {"task_id": task_id, "rounds": rounds, "last": last}
