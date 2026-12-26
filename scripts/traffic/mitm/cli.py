"""CLI del proxy MITM (Fase 7 ARTEX).

Uso::

    python -m scripts.traffic.mitm.cli ca-init --dir ./mitm-ca
    python -m scripts.traffic.mitm.cli serve --db graph.db --ca-dir ./mitm-ca --port 8788
"""

from __future__ import annotations

import argparse
import threading
import sys
from pathlib import Path
from typing import Optional

from .ca import MitmCA
from .proxy import MitmProxy


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Proxy MITM con CA propia (Fase 7)")
    sub = parser.add_subparsers(dest="command", required=True)
    ca_parser = sub.add_parser("ca-init", help="crear la CA local")
    ca_parser.add_argument("--dir", required=True)
    serve_parser = sub.add_parser("serve", help="levantar el proxy loopback-only")
    serve_parser.add_argument("--db", required=True)
    serve_parser.add_argument("--ca-dir", required=True)
    serve_parser.add_argument("--task", default=None)
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", type=int, default=8788)
    args = parser.parse_args(argv)
    if args.command == "ca-init":
        ca = MitmCA(Path(args.dir))
        ca.ensure()
        print(f"CA lista: {ca.cert_path} (clave: {ca.key_path}, modo 0600)")
        return 0
    proxy = MitmProxy(args.db, Path(args.ca_dir), host=args.host, port=args.port, task_id=args.task)
    print(f"CA para el navegador: {proxy.ca.cert_path}")
    print(f"Proxy MITM en http://{args.host}:{args.port} (task={args.task or 'sin task'})")
    try:
        proxy.start()

        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        proxy.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
