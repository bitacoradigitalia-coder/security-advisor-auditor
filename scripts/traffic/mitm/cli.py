"""CLI del proxy MITM y captura de navegador (Fases 7 y 11+ ARTEX).

Uso::

    python -m scripts.traffic.mitm.cli ca-init --dir ./mitm-ca
    python -m scripts.traffic.mitm.cli serve --db graph.db --ca-dir ./mitm-ca --port 8788
    python -m scripts.traffic.mitm.cli capture --url http://127.0.0.1:8000/ \\
        --db graph.db --ca-dir ./mitm-ca --task <task_id>
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
import sys
import threading
from pathlib import Path
from typing import Optional

from .browser_capture import capture_session
from .ca import MitmCA
from .proxy import MitmProxy


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Proxy MITM con CA propia y captura de navegador")
    sub = parser.add_subparsers(dest="command", required=True)
    ca_parser = sub.add_parser("ca-init", help="crear la CA local")
    ca_parser.add_argument("--dir", required=True)
    serve_parser = sub.add_parser("serve", help="levantar el proxy loopback-only")
    serve_parser.add_argument("--db", required=True)
    serve_parser.add_argument("--ca-dir", required=True)
    serve_parser.add_argument("--task", default=None)
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", type=int, default=8788)
    capture_parser = sub.add_parser("capture", help="capturar sesion de navegador (Playwright opcional)")
    capture_parser.add_argument("--url", required=True)
    capture_parser.add_argument("--db", required=True)
    capture_parser.add_argument("--ca-dir", required=True)
    capture_parser.add_argument("--task", default=None)
    args = parser.parse_args(argv)
    if args.command == "ca-init":
        ca = MitmCA(Path(args.dir))
        ca.ensure()
        print(f"CA lista: {ca.cert_path} (clave: {ca.key_path}, modo 0600)")
        return 0
    if args.command == "capture":
        result = capture_session(args.url, args.db, Path(args.ca_dir), task_id=args.task)
        print(json.dumps(asdict(result), ensure_ascii=False, indent=2, default=str))
        return 0 if result.ok else 1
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
