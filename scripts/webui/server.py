"""Servidor web local y API REST (Fase 5 ARTEX).

Expone el panel HTML y una API JSON para operar tareas: listar, detalle con
grafo, findings con evidencia, assets, trafico, decisiones y acciones
(run en segundo plano, pause, cancel, approve). Todo ``/api/*`` requiere
``Authorization: Bearer <token>``; el token se genera local con permisos
0600. El servidor solo se vincula a loopback por defecto: la exposicion
remota requiere diseno de seguridad propio y no se habilita aqui.
"""

from __future__ import annotations

import logging

import json
import secrets
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional, cast
from urllib.parse import parse_qs, urlsplit

from scripts.engine.engine import Engine
from scripts.gates.store import ApprovalStore
from scripts.graph.backend import connect_database
from scripts.graph.exploration import ExplorationGraph
from scripts.traffic.evidence import verify_finding_evidence
from scripts.traffic.store import TrafficStore

from .dashboard import DASHBOARD_HTML
from .metrics import compute_metrics

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def load_or_create_token(db_path: str) -> str:
    token_path = Path(db_path + ".token")
    if token_path.exists():
        return token_path.read_text(encoding="utf-8").strip()
    token = secrets.token_urlsafe(32)
    token_path.write_text(token, encoding="utf-8")
    token_path.chmod(0o600)
    return token


class WebUIServer:
    def __init__(
        self,
        db_path: str,
        token: Optional[str] = None,
        tool_runner: Any = None,
        host: str = "127.0.0.1",
        port: int = 8787,
        tls_cert: Optional[str] = None,
        tls_key: Optional[str] = None,
    ) -> None:
        if host not in LOOPBACK_HOSTS:
            raise ValueError("El servidor web solo se expone en loopback por defecto")
        if bool(tls_cert) != bool(tls_key):
            raise ValueError("tls_cert y tls_key deben proporcionarse juntos")
        self.db_path = db_path
        self.token = token or load_or_create_token(db_path)
        self.tool_runner = tool_runner
        self.host = host
        self.port = port
        self.tls_cert = tls_cert
        self.tls_key = tls_key
        self.httpd: Optional[ThreadingHTTPServer] = None

    def _run_task(self, task_id: str) -> None:
        try:
            with connect_database(self.db_path) as db:
                engine = Engine(db, tool_runner=self.tool_runner)
                engine.run(task_id)
        except Exception as exc:
            logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)

    def start_background(self, task_id: str) -> None:
        thread = threading.Thread(target=self._run_task, args=(task_id,), daemon=True)
        thread.start()

    def make_handler(self) -> type[BaseHTTPRequestHandler]:
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def _authorized(self) -> bool:
                return self.headers.get("Authorization", "") == f"Bearer {server.token}"

            def _send(self, status: int, payload: Any, content_type: str = "application/json") -> None:
                if content_type == "application/json":
                    body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
                else:
                    body = payload.encode("utf-8") if isinstance(payload, str) else payload
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _json_body(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", 0))
                if length <= 0:
                    return {}
                return cast(dict[str, Any], json.loads(self.rfile.read(length)))

            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                path = parsed.path
                if path == "/":
                    self._send(200, DASHBOARD_HTML, "text/html; charset=utf-8")
                    return
                if not path.startswith("/api/"):
                    self._send(404, {"error": "not found"})
                    return
                if not self._authorized():
                    self._send(401, {"error": "unauthorized"})
                    return
                try:
                    self._route_get(path, parse_qs(parsed.query))
                except ValueError as exc:
                    self._send(400, {"error": str(exc)})
                except Exception as exc:
                    self._send(500, {"error": type(exc).__name__})

            def _route_get(self, path: str, query: dict[str, list[str]]) -> None:
                with connect_database(server.db_path) as db:
                    graph = ExplorationGraph(db)
                    parts = path.strip("/").split("/")
                    if path == "/api/tasks":
                        self._send(200, [t.to_dict() for t in graph.list_tasks()])
                        return
                    if parts[:2] == ["api", "tasks"] and len(parts) == 3:
                        task = graph.get_task(parts[2])
                        if task is None:
                            raise ValueError("tarea no encontrada")
                        self._send(
                            200,
                            {
                                "task": task.to_dict(),
                                "nodes": [n.to_dict() for n in graph.list_nodes(parts[2])],
                                "edges": [e.to_dict() for e in graph.get_edges(parts[2])],
                                "coverage": graph.coverage(parts[2]),
                            },
                        )
                        return
                    if parts[:2] == ["api", "tasks"] and len(parts) == 4 and parts[3] == "findings":
                        store = TrafficStore(db)
                        findings = []
                        for node in graph.list_nodes(parts[2], type="finding"):
                            item = node.to_dict()
                            item["evidence_ok"] = None
                            if node.content.get("evidence_traffic"):
                                item["evidence_ok"] = verify_finding_evidence(graph, store, node)["ok"]
                            findings.append(item)
                        self._send(200, findings)
                        return
                    if path == "/api/assets":
                        self._send(200, [a.to_dict() for a in graph.assets.list_assets()])
                        return
                    if path == "/api/traffic":
                        store = TrafficStore(db)
                        task_id = query.get("task", [None])[0]
                        self._send(200, [ex.to_dict() for ex in store.list(task_id=task_id, limit=100)])
                        return
                    if path == "/api/decisions":
                        task_id = query.get("task", [None])[0]
                        self._send(200, ApprovalStore(db).history(task_id=task_id))
                        return
                    if path == "/api/metrics":
                        self._send(200, compute_metrics(db))
                        return
                    self._send(404, {"error": "not found"})

            def do_POST(self) -> None:
                if not self._authorized():
                    self._send(401, {"error": "unauthorized"})
                    return
                path = urlsplit(self.path).path
                parts = path.strip("/").split("/")
                try:
                    if (
                        len(parts) == 4
                        and parts[:2] == ["api", "tasks"]
                        and parts[3]
                        in (
                            "run",
                            "pause",
                            "cancel",
                            "approve",
                        )
                    ):
                        task_id = parts[2]
                        action = parts[3]
                        if action == "run":
                            server.start_background(task_id)
                            self._send(202, {"accepted": True, "task_id": task_id})
                            return
                        with connect_database(server.db_path) as db:
                            engine = Engine(db, tool_runner=server.tool_runner)
                            if action == "pause":
                                engine.pause(task_id, "pause_api")
                                self._send(200, {"status": "paused"})
                                return
                            if action == "cancel":
                                engine.cancel(task_id, "cancel_api")
                                self._send(200, {"status": "cancelled"})
                                return
                            body = self._json_body()
                            if engine.gate is None:
                                raise ValueError("gate deshabilitado")
                            decision_id = engine.gate.approve(
                                task_id,
                                body["intent_id"],
                                body.get("actor", "api"),
                                body["decision"],
                                reason=body.get("reason"),
                            )
                            self._send(200, {"decision_id": decision_id})
                            return
                    self._send(404, {"error": "not found"})
                except (ValueError, KeyError) as exc:
                    self._send(400, {"error": str(exc)})

        return Handler

    def _build_httpd(self) -> ThreadingHTTPServer:
        httpd = ThreadingHTTPServer((self.host, self.port), self.make_handler())
        if self.tls_cert and self.tls_key:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self.tls_cert, self.tls_key)
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        return httpd

    def serve_forever(self) -> None:
        self.httpd = self._build_httpd()
        self.httpd.serve_forever()

    def start(self) -> None:
        self.httpd = self._build_httpd()
        thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()

    @property
    def actual_port(self) -> int:
        assert self.httpd is not None
        return int(self.httpd.server_address[1])

    def stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
