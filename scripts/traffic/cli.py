"""CLI de trafico capturado y evidencia (Fase 3 ARTEX).

Uso::

    python -m scripts.traffic.cli --db graph.db exchanges --task task_xxx
    python -m scripts.traffic.cli --db graph.db show --id 1
    python -m scripts.traffic.cli --db graph.db replay --id 1
    python -m scripts.traffic.cli --db graph.db evidence --task task_xxx
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Optional

from scripts.graph.backend import connect_database
from scripts.graph.exploration import ExplorationGraph

from .capture import replay_exchange
from .evidence import verify_finding_evidence
from .store import TrafficStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.traffic.cli",
        description="Trafico capturado, replay y evidencia de findings (Fase 3 ARTEX)",
    )
    parser.add_argument("--db", required=True, help="Ruta de la base SQLite de grafos")
    sub = parser.add_subparsers(dest="traffic_command", required=True)

    exchanges = sub.add_parser("exchanges", help="Listar exchanges capturados")
    exchanges.add_argument("--task")
    exchanges.add_argument("--host")
    exchanges.add_argument("--limit", type=int, default=100)

    show = sub.add_parser("show", help="Detalle de una exchange")
    show.add_argument("--id", type=int, required=True)

    replay = sub.add_parser("replay", help="Re-enviar una exchange capturada")
    replay.add_argument("--id", type=int, required=True)

    evidence = sub.add_parser("evidence", help="Verificar evidencia de findings de una tarea")
    evidence.add_argument("--task", required=True)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    result: Any = None
    try:
        with connect_database(args.db) as db:
            store = TrafficStore(db)
            if args.traffic_command == "exchanges":
                items = store.list(task_id=args.task, host=args.host, limit=args.limit)
                result = [ex.to_dict() for ex in items]
            elif args.traffic_command == "show":
                exchange = store.get(args.id)
                if exchange is None:
                    raise ValueError(f"Exchange no encontrado: {args.id}")
                result = exchange.to_dict()
            elif args.traffic_command == "replay":
                result = replay_exchange(store, args.id)
            else:
                graph = ExplorationGraph(db)
                checks = [
                    verify_finding_evidence(graph, store, node)
                    for node in graph.list_nodes(args.task, type="finding")
                    if node.content.get("evidence_traffic")
                ]
                result = {"task_id": args.task, "findings": checks}
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
