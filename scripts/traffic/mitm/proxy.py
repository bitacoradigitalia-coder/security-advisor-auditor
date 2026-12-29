"""Proxy MITM loopback-only para la Fase 7 ARTEX.

Intercepta HTTP (proxy explicito con URI absoluta) y HTTPS (CONNECT +
certificado emitido por la CA local) y registra cada exchange en el
``TrafficStore``, ligado a la tarea del exploration graph. El binding se
rechaza fuera de loopback y el trafico upstream HTTPS se reenvia sin
verificar para poder inspeccionarlo (comportamiento MITM propio).
"""

from __future__ import annotations

import http.client
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional, cast
from urllib.parse import urlsplit

from scripts.graph.backend import connect_database
from scripts.traffic.store import TrafficStore

from .ca import MitmCA

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


def _filter_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in HOP_BY_HOP}


class MitmProxy:
    def __init__(
        self,
        db_path: str,
        ca_dir: Path,
        host: str = "127.0.0.1",
        port: int = 0,
        task_id: Optional[str] = None,
    ) -> None:
        if host not in LOOPBACK_HOSTS:
            raise ValueError("El proxy MITM solo se expone en loopback")
        self.db_path = db_path
        self.task_id = task_id
        self.host = host
        self.ca = MitmCA(ca_dir)
        self.ca.ensure()
        self.httpd: Optional[ThreadingHTTPServer] = None
        self._port = port

    def record_exchange(
        self,
        method: str,
        url: str,
        status_code: Optional[int],
        request_headers: dict[str, str],
        request_body: Any,
        response_headers: dict[str, str],
        response_body: Any,
    ) -> None:
        with connect_database(self.db_path) as db:
            TrafficStore(db).record(
                self.task_id,
                method,
                url,
                status_code=status_code,
                request_headers=request_headers,
                request_body=request_body,
                response_headers=response_headers,
                response_body=response_body,
            )

    def _forward(
        self, method: str, url: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, dict[str, str], bytes]:
        parts = urlsplit(url)
        host = parts.hostname
        if not host:
            raise ValueError(f"URL sin host: {url}")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        if parts.scheme == "https":
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, context=context, timeout=15)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=15)
        try:
            conn.request(method, path, body=body or None, headers=_filter_headers(headers))
            response = conn.getresponse()
            data = response.read()
            return response.status, dict(response.getheaders()), data
        finally:
            conn.close()

    def make_handler(self) -> type[BaseHTTPRequestHandler]:
        proxy = self

        class ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length", 0) or 0)
                return self.rfile.read(length) if length > 0 else b""

            def _proxy_plain(self) -> None:
                method = self.command
                url = self.path
                body = self._read_body()
                headers = {k: v for k, v in self.headers.items()}
                try:
                    status, resp_headers, data = proxy._forward(method, url, headers, body)
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    payload = f"upstream error: {type(exc).__name__}".encode()
                    self.send_response(502)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                proxy.record_exchange(
                    method,
                    url,
                    status,
                    headers,
                    body,
                    resp_headers,
                    data,
                )
                self.send_response(status)
                for key, value in resp_headers.items():
                    if key.lower() not in HOP_BY_HOP and key.lower() != "content-length":
                        self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                self._proxy_plain()

            def do_POST(self) -> None:
                self._proxy_plain()

            def do_PUT(self) -> None:
                self._proxy_plain()

            def do_DELETE(self) -> None:
                self._proxy_plain()

            def do_HEAD(self) -> None:
                self._proxy_plain()

            def do_CONNECT(self) -> None:
                host, _, port_text = self.path.partition(":")
                port = int(port_text or 443)
                cert_path, key_path = proxy.ca.issue_cert(host)
                self.send_response(200, "Connection Established")
                self.end_headers()
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(str(cert_path), str(key_path))
                self.connection = context.wrap_socket(self.connection, server_side=True)
                self.rfile = cast(Any, self.connection.makefile("rb", self.rbufsize))
                self.wfile = cast(Any, self.connection.makefile("wb", 0))
                self.close_connection = True
                self._handle_tunneled(host, port)

            def _handle_tunneled(self, host: str, port: int) -> None:
                while True:
                    request_line = self.rfile.readline(65537)
                    if not request_line:
                        return
                    try:
                        method, path, _ = request_line.decode("latin-1").strip().split(" ", 2)
                    except ValueError:
                        return
                    headers: dict[str, str] = {}
                    while True:
                        line = self.rfile.readline(65537)
                        if line in (b"\r\n", b"\n", b""):
                            break
                        key, _, value = line.decode("latin-1").partition(":")
                        headers[key.strip()] = value.strip()
                    length = int(headers.get("Content-Length", 0) or 0)
                    body = self.rfile.read(length) if length > 0 else b""
                    default = 443
                    authority = host if port == default else f"{host}:{port}"
                    url = f"https://{authority}{path}"
                    try:
                        status, resp_headers, data = proxy._forward(method, url, headers, body)
                    except (OSError, ValueError, http.client.HTTPException) as exc:
                        data = f"upstream error: {type(exc).__name__}".encode()
                        status = 502
                        resp_headers = {"Content-Type": "text/plain"}
                    proxy.record_exchange(method, url, status, headers, body, resp_headers, data)
                    reason = http.client.responses.get(status, "")
                    out = [f"HTTP/1.1 {status} {reason}\r\n"]
                    for key, value in resp_headers.items():
                        if key.lower() not in HOP_BY_HOP and key.lower() != "content-length":
                            out.append(f"{key}: {value}\r\n")
                    out.append(f"Content-Length: {len(data)}\r\n\r\n")
                    self.wfile.write("".join(out).encode("latin-1") + data)
                    self.wfile.flush()

        return ProxyHandler

    def start(self) -> None:
        self.httpd = ThreadingHTTPServer((self.host, self._port), self.make_handler())
        self.httpd.daemon_threads = True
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
            self.httpd = None
