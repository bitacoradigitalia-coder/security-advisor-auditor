"""CLI de los grafos de conocimiento (Fase 1 ARTEX).

Uso directo::

    python -m scripts.graph.cli --db graph.db <comando> ...

Comandos: company, scope, asset, task, node, edge, anchor, activity,
coverage y show (renderizado ASCII del exploration graph).
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Optional

from .db import GraphDB
from .assets import ASSET_TYPES, AssetGraph
from .exploration import (
    EDGE_TYPES,
    NODE_TYPES,
    TASK_STATUSES,
    ExplorationGraph,
)
from .models import Node


def _open(args: argparse.Namespace) -> tuple[GraphDB, AssetGraph, ExplorationGraph]:
    db = GraphDB(args.db)
    return db, AssetGraph(db), ExplorationGraph(db)


def _emit(data: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    elif isinstance(data, list):
        for item in data:
            print(item)
    else:
        print(data)


def _parse_json_object(raw: str, flag: str) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{flag} debe ser un JSON valido: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{flag} debe ser un objeto JSON")
    return value


def _parse_scope_entries(raw_entries: list[str]) -> list[dict[str, str]]:
    entries = []
    for raw in raw_entries:
        if "=" not in raw:
            raise ValueError(f"Scope entry invalida (use type=value): {raw}")
        kind, value = raw.split("=", 1)
        entries.append({"type": kind.strip(), "value": value.strip()})
    return entries


# ----------------------------------------------------------------------
# Comandos
# ----------------------------------------------------------------------


def _cmd_company_add(args: argparse.Namespace, assets: AssetGraph) -> None:
    company = assets.add_company(args.name, handle=args.handle)
    _emit(company.to_dict(), args.json)


def _cmd_company_list(args: argparse.Namespace, assets: AssetGraph) -> None:
    _emit([c.to_dict() for c in assets.list_companies()], args.json)


def _cmd_scope_set(args: argparse.Namespace, assets: AssetGraph) -> None:
    entries = _parse_scope_entries(args.entry)
    assets.set_scope(args.company, entries)
    result = {"company_id": args.company, "scope": assets.get_scope(args.company)}
    _emit(result, args.json)


def _cmd_scope_show(args: argparse.Namespace, assets: AssetGraph) -> None:
    _emit(assets.get_scope(args.company), args.json)


def _cmd_asset_observe(args: argparse.Namespace, assets: AssetGraph) -> None:
    metadata = _parse_json_object(args.meta, "--meta") if args.meta else None
    asset = assets.observe_asset(
        args.company, args.type, args.value, parent_id=args.parent, metadata=metadata
    )
    _emit(asset.to_dict(), args.json)


def _cmd_asset_list(args: argparse.Namespace, assets: AssetGraph) -> None:
    assets_found = assets.list_assets(company_id=args.company, type=args.type)
    if args.json:
        _emit([a.to_dict() for a in assets_found], True)
    else:
        for asset in assets_found:
            parent = f" parent={asset.parent_id}" if asset.parent_id else ""
            print(f"{asset.id}  [{asset.type}] {asset.value}{parent}")


def _cmd_task_new(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    scope = _parse_scope_entries(args.scope) if args.scope else None
    task = exploration.create_task(
        args.name, company_id=args.company, goal=args.goal, scope=scope
    )
    _emit(task.to_dict(), args.json)


def _cmd_task_list(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    tasks = exploration.list_tasks(status=args.status)
    if args.json:
        _emit([t.to_dict() for t in tasks], True)
    else:
        for task in tasks:
            print(f"{task.id}  [{task.status}] {task.name}")


def _cmd_task_status(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    task = exploration.update_task_status(args.task, args.status)
    _emit(task.to_dict(), args.json)


def _cmd_node_add(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    content = _parse_json_object(args.content, "--content") if args.content else None
    node = exploration.add_node(
        args.task, args.type, content=content, external_id=args.external_id
    )
    _emit(node.to_dict(), args.json)


def _cmd_node_list(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    nodes = exploration.list_nodes(args.task, type=args.type)
    if args.json:
        _emit([n.to_dict() for n in nodes], True)
    else:
        for node in nodes:
            summary = (
                node.content.get("description") or node.content.get("summary") or ""
            )
            print(f"{node.id}  [{node.type}] {summary}")


def _cmd_edge_add(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    edge = exploration.add_edge(args.task, args.source, args.target, args.type)
    _emit(edge.to_dict(), args.json)


def _cmd_edge_list(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    _emit([e.to_dict() for e in exploration.get_edges(args.task)], args.json)


def _cmd_anchor_add(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    exploration.add_anchor(args.node, args.asset)
    _emit({"node_id": args.node, "asset_id": args.asset}, args.json)


def _cmd_anchor_list(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    _emit(exploration.list_anchors(node_id=args.node, asset_id=args.asset), args.json)


def _cmd_activity_log(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    detail = _parse_json_object(args.detail, "--detail") if args.detail else None
    exploration.log_activity(args.task, args.kind, node_id=args.node, detail=detail)
    _emit({"task_id": args.task, "kind": args.kind, "logged": True}, args.json)


def _cmd_activity_list(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    _emit(exploration.activity(args.task, limit=args.limit), args.json)


def _cmd_coverage(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    _emit(exploration.coverage(args.task), args.json)


def _render_node(node: Node) -> str:
    summary = node.content.get("description") or node.content.get("summary") or ""
    return f"[{node.type}] {summary}".rstrip()


def _cmd_show(args: argparse.Namespace, exploration: ExplorationGraph) -> None:
    nodes = {node.id: node for node in exploration.list_nodes(args.task)}
    edges = exploration.get_edges(args.task)
    children_map: dict[str, list[tuple[str, str]]] = {}
    has_incoming: set[str] = set()
    for edge in edges:
        children_map.setdefault(edge.source_id, []).append((edge.type, edge.target_id))
        has_incoming.add(edge.target_id)
    roots = [n for n in nodes.values() if n.id not in has_incoming]
    if not roots:
        roots = list(nodes.values())

    def render(node_id: str, depth: int = 0, edge_type: Optional[str] = None) -> None:
        node = nodes[node_id]
        label = f"{_render_node(node)} ({node.id})"
        if edge_type:
            print(f"{'    ' * depth}--{edge_type}--> {label}")
        else:
            print(label)
        for child_type, child_id in children_map.get(node_id, []):
            render(child_id, depth + 1, child_type)

    for root in roots:
        render(root.id)


# ----------------------------------------------------------------------
# Parser
# ----------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.graph.cli",
        description="Asset graph + exploration graph (Fase 1 ARTEX)",
    )
    parser.add_argument("--db", required=True, help="Ruta de la base SQLite de grafos")
    sub = parser.add_subparsers(dest="graph_command", required=True)

    def add_json(p: argparse.ArgumentParser) -> None:
        p.add_argument("--json", action="store_true", help="Salida en JSON")

    company = sub.add_parser("company", help="Gestion de companies")
    company_sub = company.add_subparsers(dest="company_command", required=True)
    c_add = company_sub.add_parser("add", help="Crear company")
    c_add.add_argument("--name", required=True)
    c_add.add_argument("--handle")
    add_json(c_add)
    c_add.set_defaults(func=_cmd_company_add)
    c_list = company_sub.add_parser("list", help="Listar companies")
    add_json(c_list)
    c_list.set_defaults(func=_cmd_company_list)

    scope = sub.add_parser("scope", help="Scope por company")
    scope_sub = scope.add_subparsers(dest="scope_command", required=True)
    s_set = scope_sub.add_parser("set", help="Reemplazar el scope de una company")
    s_set.add_argument("--company", required=True)
    s_set.add_argument(
        "--entry",
        action="append",
        required=True,
        help="Entrada type=value (root_domain|domain|ip|cidr|url)",
    )
    add_json(s_set)
    s_set.set_defaults(func=_cmd_scope_set)
    s_show = scope_sub.add_parser("show", help="Mostrar scope de una company")
    s_show.add_argument("--company", required=True)
    add_json(s_show)
    s_show.set_defaults(func=_cmd_scope_show)

    asset = sub.add_parser("asset", help="Asset graph")
    asset_sub = asset.add_subparsers(dest="asset_command", required=True)
    a_obs = asset_sub.add_parser("observe", help="Registrar asset (upsert)")
    a_obs.add_argument("--company", required=True)
    a_obs.add_argument("--type", required=True, choices=ASSET_TYPES)
    a_obs.add_argument("--value", required=True)
    a_obs.add_argument("--parent", help="ID del asset padre")
    a_obs.add_argument("--meta", help="Metadatos JSON objeto")
    add_json(a_obs)
    a_obs.set_defaults(func=_cmd_asset_observe)
    a_list = asset_sub.add_parser("list", help="Listar assets")
    a_list.add_argument("--company")
    a_list.add_argument("--type", choices=ASSET_TYPES)
    add_json(a_list)
    a_list.set_defaults(func=_cmd_asset_list)

    task = sub.add_parser("task", help="Tareas (exploration graph)")
    task_sub = task.add_subparsers(dest="task_command", required=True)
    t_new = task_sub.add_parser("new", help="Crear tarea")
    t_new.add_argument("--name", required=True)
    t_new.add_argument("--company")
    t_new.add_argument("--goal")
    t_new.add_argument("--scope", action="append", help="Entrada type=value")
    add_json(t_new)
    t_new.set_defaults(func=_cmd_task_new)
    t_list = task_sub.add_parser("list", help="Listar tareas")
    t_list.add_argument("--status", choices=TASK_STATUSES)
    add_json(t_list)
    t_list.set_defaults(func=_cmd_task_list)
    t_status = task_sub.add_parser("status", help="Cambiar estado de tarea")
    t_status.add_argument("--task", required=True)
    t_status.add_argument("--status", required=True, choices=TASK_STATUSES)
    add_json(t_status)
    t_status.set_defaults(func=_cmd_task_status)

    node = sub.add_parser("node", help="Nodos del exploration graph")
    node_sub = node.add_subparsers(dest="node_command", required=True)
    n_add = node_sub.add_parser("add", help="Agregar nodo")
    n_add.add_argument("--task", required=True)
    n_add.add_argument("--type", required=True, choices=NODE_TYPES)
    n_add.add_argument("--content", help="Contenido JSON objeto")
    n_add.add_argument("--external-id", help="ID externo (p.ej. finding_id)")
    add_json(n_add)
    n_add.set_defaults(func=_cmd_node_add)
    n_list = node_sub.add_parser("list", help="Listar nodos de una tarea")
    n_list.add_argument("--task", required=True)
    n_list.add_argument("--type", choices=NODE_TYPES)
    add_json(n_list)
    n_list.set_defaults(func=_cmd_node_list)

    edge = sub.add_parser("edge", help="Aristas del exploration graph")
    edge_sub = edge.add_subparsers(dest="edge_command", required=True)
    e_add = edge_sub.add_parser("add", help="Agregar arista")
    e_add.add_argument("--task", required=True)
    e_add.add_argument("--source", required=True)
    e_add.add_argument("--target", required=True)
    e_add.add_argument("--type", required=True, choices=EDGE_TYPES)
    add_json(e_add)
    e_add.set_defaults(func=_cmd_edge_add)
    e_list = edge_sub.add_parser("list", help="Listar aristas de una tarea")
    e_list.add_argument("--task", required=True)
    add_json(e_list)
    e_list.set_defaults(func=_cmd_edge_list)

    anchor = sub.add_parser("anchor", help="Anchors nodo <-> asset")
    anchor_sub = anchor.add_subparsers(dest="anchor_command", required=True)
    an_add = anchor_sub.add_parser("add", help="Vincular nodo con asset")
    an_add.add_argument("--node", required=True)
    an_add.add_argument("--asset", required=True)
    add_json(an_add)
    an_add.set_defaults(func=_cmd_anchor_add)
    an_list = anchor_sub.add_parser("list", help="Listar anchors")
    an_list.add_argument("--node")
    an_list.add_argument("--asset")
    add_json(an_list)
    an_list.set_defaults(func=_cmd_anchor_list)

    activity = sub.add_parser("activity", help="Activity log de una tarea")
    activity_sub = activity.add_subparsers(dest="activity_command", required=True)
    act_log = activity_sub.add_parser("log", help="Registrar evento de actividad")
    act_log.add_argument("--task", required=True)
    act_log.add_argument("--kind", required=True)
    act_log.add_argument("--node")
    act_log.add_argument("--detail", help="Detalle JSON objeto")
    add_json(act_log)
    act_log.set_defaults(func=_cmd_activity_log)
    act_list = activity_sub.add_parser("list", help="Listar actividad de una tarea")
    act_list.add_argument("--task", required=True)
    act_list.add_argument("--limit", type=int, default=100)
    add_json(act_list)
    act_list.set_defaults(func=_cmd_activity_list)

    coverage = sub.add_parser("coverage", help="Coverage de assets por tarea")
    coverage.add_argument("--task", required=True)
    add_json(coverage)
    coverage.set_defaults(func=_cmd_coverage)

    show = sub.add_parser("show", help="Render ASCII del exploration graph")
    show.add_argument("--task", required=True)
    show.set_defaults(func=_cmd_show)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        db, assets, exploration = _open(args)
        try:
            if args.graph_command == "company":
                args.func(args, assets)
            elif args.graph_command == "scope":
                args.func(args, assets)
            elif args.graph_command == "asset":
                args.func(args, assets)
            else:
                args.func(args, exploration)
        finally:
            db.close()
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
