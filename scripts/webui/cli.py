"""CLI del servidor web local (Fase 5 ARTEX).

Uso::

    python -m scripts.webui.cli --db graph.db serve [--port 8787]
    python -m scripts.webui.cli --db graph.db token

El servidor solo se vincula a loopback; la exposicion remota no esta
habilitada. El token API se genera la primera vez y se guarda en
``<db>.token`` con permisos 0600.
"""

from __future__ import annotations

import logging

import argparse
import sys
from typing import Optional

from .server import WebUIServer, load_or_create_token


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.webui.cli",
        description="Panel web local y API REST (Fase 5 ARTEX)",
    )
    parser.add_argument("--db", required=True, help="Ruta de la base SQLite de grafos")
    sub = parser.add_subparsers(dest="webui_command", required=True)
    serve = sub.add_parser("serve", help="Iniciar servidor en loopback")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8787)
    sub.add_parser("token", help="Mostrar token API actual")
    args = parser.parse_args(argv)
    if args.webui_command == "token":
        print(load_or_create_token(args.db))
        return 0
    try:
        server = WebUIServer(args.db, host=args.host, port=args.port)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(f"Panel: http://{server.host}:{server.port}/")
    print(f"Token API: {server.token}")
    try:
        server.serve_forever()
    except KeyboardInterrupt as exc:
        logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
