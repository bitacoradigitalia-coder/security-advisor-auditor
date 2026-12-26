"""Cliente MCP minimo por stdio (Fase 6 ARTEX).

Lanza un servidor MCP como subproceso y envia solicitudes JSON-RPC
newline-delimited, leyendo la respuesta correspondiente.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any, Optional


class MCPClient:
    def __init__(self, command: list[str], cwd: Optional[str] = None) -> None:
        self.command = command
        self.cwd = cwd
        self.process: Optional[subprocess.Popen] = None
        self._next_id = 0

    def connect(self) -> None:
        self.process = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            cwd=self.cwd,
        )

    def request(self, method: str, params: Optional[dict[str, Any]] = None) -> Any:
        if self.process is None:
            self.connect()
        assert self.process is not None
        assert self.process.stdin is not None
        assert self.process.stdout is not None
        self._next_id += 1
        message = {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params or {}}
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError("el servidor MCP cerro la conexion")
        response = json.loads(line)
        if "error" in response:
            raise RuntimeError(response["error"]["message"])
        return response["result"]

    def close(self) -> None:
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=5)
            self.process = None

    def __enter__(self) -> "MCPClient":
        self.connect()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
