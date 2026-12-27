"""CLI del motor multi-agente (Fase 2 ARTEX).

Uso::

    python -m scripts.engine.cli --db graph.db run --task task_xxx
    python -m scripts.engine.cli --db graph.db status --task task_xxx
    python -m scripts.engine.cli --db graph.db pause --task task_xxx --cause "revision"
    python -m scripts.engine.cli --db graph.db cancel --task task_xxx --cause "cancelado"
    python -m scripts.engine.cli --db graph.db retest --task task_xxx

El LLM se configura con variables ARTEX_LLM_PROVIDER/BASE_URL/MODEL/API_KEY;
sin proveedor configurado el planner es heuristico.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from scripts.graph.backend import connect_database

from .engine import Budgets, Engine
from .llm import LLMError, create_client, load_llm_config


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.engine.cli",
        description="Motor multi-agente: planner/worker/retester sobre los grafos (Fase 2 ARTEX)",
    )
    parser.add_argument("--db", required=True, help="Ruta de la base SQLite de grafos")
    sub = parser.add_subparsers(dest="engine_command", required=True)

    run = sub.add_parser("run", help="Ejecutar el loop autonomo de una tarea")
    run.add_argument("--task", required=True)
    run.add_argument("--max-intents", type=int, default=50)
    run.add_argument("--max-seconds", type=float, default=300)
    run.add_argument("--max-turns", type=int, default=50)
    run.add_argument("--turbo", action="store_true", help="Aprobar automaticamente las asks (auditado)")
    run.add_argument("--no-gate", action="store_true", help="Deshabilitar el gate de aprobacion")

    status = sub.add_parser("status", help="Estado y coverage de una tarea")
    status.add_argument("--task", required=True)

    for name, help_text in (("pause", "Pausar una tarea"), ("cancel", "Cancelar una tarea")):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("--task", required=True)
        cmd.add_argument("--cause", required=True, help="Causa registrada en activity")

    retest = sub.add_parser("retest", help="Re-ejecutar findings de una tarea")
    retest.add_argument("--task", required=True)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = load_llm_config()
        llm = create_client(config)
        with connect_database(args.db) as db:
            engine = Engine(
                db,
                llm=llm,
                turbo=getattr(args, "turbo", False),
                gate_enabled=not getattr(args, "no_gate", False),
            )
            if args.engine_command == "run":
                budgets = Budgets(
                    max_intents=args.max_intents,
                    max_seconds=args.max_seconds,
                    max_turns=args.max_turns,
                )
                result = engine.run(args.task, budgets)
            elif args.engine_command == "status":
                task = engine.graph.get_task(args.task)
                if task is None:
                    raise ValueError(f"Tarea no encontrada: {args.task}")
                result = {
                    "task": task.to_dict(),
                    "coverage": engine.graph.coverage(args.task),
                }
            elif args.engine_command == "pause":
                engine.pause(args.task, args.cause)
                result = {"task_id": args.task, "status": "paused", "cause": args.cause}
            elif args.engine_command == "cancel":
                engine.cancel(args.task, args.cause)
                result = {"task_id": args.task, "status": "cancelled", "cause": args.cause}
            else:
                result = engine.retester.retest_task(args.task)
    except (ValueError, LLMError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
