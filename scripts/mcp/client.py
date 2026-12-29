"""Cliente MCP por stdio endurecido (Fases 6 y 11 ARTEX).

Lanza un servidor MCP como subproceso y envia solicitudes JSON-RPC
newline-delimited. Fase 11 agrega:

- ``timeout`` de lectura con ``select`` (un servidor colgado no bloquea),
- reconexion automatica una vez ante conexiones rotas (broken pipe, EOF),
- errores de servidor y de timeout como ``MCPError`` controladas,
- registro de tools con validacion de argumentos antes de llamar
  (``register_tools``, ``list_tools``, ``call_tool``).
"""

from __future__ import annotations

import json
import select
import subprocess
from typing import Any, Optional

from .registry import ToolRegistry


class MCPError(RuntimeError):
    pass


class _ConnectionClosed(Exception):
    pass


class MCPClient:
    def __init__(
        self,
        command: list[str],
        cwd: Optional[str] = None,
        timeout: float = 30.0,
        max_retries: int = 1,
    ) -> None:
        self.command = command
        self.cwd = cwd
        self.timeout = timeout
        self.max_retries = max_retries
        self.process: Optional[subprocess.Popen[str]] = None
        self._next_id = 0
        self.registry = ToolRegistry()

    def connect(self) -> None:
        try:
            self.process = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
                cwd=self.cwd,
            )
        except OSError as exc:
            raise MCPError(f"no se pudo iniciar el servidor MCP: {exc}") from exc

    def register_tools(self, definitions: list[dict[str, Any]]) -> None:
        self.registry = ToolRegistry(definitions)

    def list_tools(self) -> list[dict[str, Any]]:
        return self.registry.list()

    def call_tool(self, name: str, arguments: Optional[dict[str, Any]] = None) -> Any:
        arguments = arguments or {}
        try:
            self.registry.validate_arguments(name, arguments)
        except KeyError as exc:
            raise MCPError(f"tool desconocida: {name}") from exc
        except ValueError as exc:
            raise MCPError(str(exc)) from exc
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def request(self, method: str, params: Optional[dict[str, Any]] = None, timeout: Optional[float] = None) -> Any:
        timeout = self.timeout if timeout is None else timeout
        attempts = self.max_retries + 1
        last_error: Optional[Exception] = None
        for attempt in range(attempts):
            try:
                return self._request_once(method, params, timeout)
            except (BrokenPipeError, ConnectionError, _ConnectionClosed) as exc:
                last_error = exc
                self.close()
                if attempt + 1 < attempts:
                    continue
                raise MCPError(f"conexión MCP rota: {exc}") from exc
        raise MCPError(f"fallo MCP: {last_error}")

    def _request_once(self, method: str, params: Optional[dict[str, Any]], timeout: float) -> Any:
        if self.process is None:
            self.connect()
        assert self.process is not None
        assert self.process.stdin is not None
        assert self.process.stdout is not None
        self._next_id += 1
        message = {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params or {}}
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        ready, _, _ = select.select([self.process.stdout], [], [], timeout)
        if not ready:
            raise MCPError(f"timeout MCP después de {timeout}s esperando a {method}")
        line = self.process.stdout.readline()
        if not line:
            raise _ConnectionClosed("el servidor MCP cerró la conexión")
        response = json.loads(line)
        if "error" in response:
            raise MCPError(response["error"]["message"])
        return response["result"]

    def close(self) -> None:
        if self.process is not None:
            try:
                self.process.terminate()
                self.process.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                self.process.kill()
            self.process = None

    def __enter__(self) -> "MCPClient":
        self.connect()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
