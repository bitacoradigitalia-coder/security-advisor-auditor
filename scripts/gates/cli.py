"""CLI de approval gates (Fase 4 ARTEX).

Uso::

    python -m scripts.gates.cli --db graph.db rule add --type string --pattern "scan" --effect ask --by ana
    python -m scripts.gates.cli --db graph.db rule list
    python -m scripts.gates.cli --db graph.db rule remove --id 1
    python -m scripts.gates.cli --db graph.db history [--task task_xxx]
    python -m scripts.gates.cli --db graph.db approve --task task_xxx --intent node_xxx --actor ana --decision allow
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Optional

from scripts.graph.backend import connect_database
from scripts.graph.exploration import ExplorationGraph

from .gate import ApprovalGate
from .rules import EFFECTS, RULE_TYPES
from .store import ApprovalStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.gates.cli",
        description="Reglas y decisiones de aprobacion human-in-the-loop (Fase 4 ARTEX)",
    )
    parser.add_argument("--db", required=True, help="Ruta de la base SQLite de grafos")
    sub = parser.add_subparsers(dest="gates_command", required=True)

    rule = sub.add_parser("rule", help="Gestion de reglas de aprobacion")
    rule_sub = rule.add_subparsers(dest="rule_command", required=True)
    add = rule_sub.add_parser("add", help="Agregar regla")
    add.add_argument("--type", required=True, choices=RULE_TYPES)
    add.add_argument("--pattern", required=True)
    add.add_argument("--effect", required=True, choices=EFFECTS)
    add.add_argument("--by", default="system")
    rule_sub.add_parser("list", help="Listar reglas")
    remove = rule_sub.add_parser("remove", help="Eliminar regla")
    remove.add_argument("--id", type=int, required=True)

    history = sub.add_parser("history", help="Historial de decisiones")
    history.add_argument("--task")
    history.add_argument("--limit", type=int, default=100)

    approve = sub.add_parser("approve", help="Resolver una aprobacion pendiente (decision humana)")
    approve.add_argument("--task", required=True)
    approve.add_argument("--intent", required=True)
    approve.add_argument("--actor", required=True)
    approve.add_argument("--decision", required=True, choices=("allow", "deny"))
    approve.add_argument("--reason")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    result: Any = None
    try:
        with connect_database(args.db) as db:
            store = ApprovalStore(db)
            if args.gates_command == "rule":
                if args.rule_command == "add":
                    rule = store.add_rule(args.type, args.pattern, args.effect, created_by=args.by)
                    result = {"id": rule.id, "type": rule.type, "pattern": rule.pattern, "effect": rule.effect}
                elif args.rule_command == "list":
                    result = [
                        {"id": r.id, "type": r.type, "pattern": r.pattern, "effect": r.effect, "by": r.created_by}
                        for r in store.list_rules()
                    ]
                else:
                    store.remove_rule(args.id)
                    result = {"removed": args.id}
            elif args.gates_command == "history":
                result = store.history(task_id=args.task, limit=args.limit)
            else:
                graph = ExplorationGraph(db)
                gate = ApprovalGate(store, graph)
                decision_id = gate.approve(args.task, args.intent, args.actor, args.decision, reason=args.reason)
                result = {
                    "decision_id": decision_id,
                    "task_id": args.task,
                    "intent_id": args.intent,
                    "decision": args.decision,
                    "actor": args.actor,
                }
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
