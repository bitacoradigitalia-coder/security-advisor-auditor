"""CLI del servidor MCP (Fase 6 ARTEX).

Uso::

    python -m scripts.mcp.cli --db graph.db serve

El servidor habla JSON-RPC 2.0 por stdio (newline-delimited).
"""

from __future__ import annotations

import argparse
import sys
from typing import Optional

from .server import MCPServer


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.mcp.cli",
        description="Servidor MCP del engine por stdio (Fase 6 ARTEX)",
    )
    parser.add_argument("--db", required=True, help="Ruta de la base SQLite de grafos")
    sub = parser.add_subparsers(dest="mcp_command", required=True)
    sub.add_parser("serve", help="Servir MCP por stdio")
    args = parser.parse_args(argv)
    if args.mcp_command == "serve":
        MCPServer(args.db).serve_stdio(sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
