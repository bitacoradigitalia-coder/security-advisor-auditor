"""Pool multi-proveedor LLM con rotacion, health checks y failover (Fase 6).

``LLMPool`` mantiene varios clientes LLM; ``generate`` rota entre proveedores
en orden y, si uno falla, lo marca no saludable y hace failover al siguiente.
``check_health`` re-valida los proveedores marcados como caidos.
"""

from __future__ import annotations

import threading

from .llm import LLMClient, LLMError


class LLMPool:
    def __init__(self, clients: list[tuple[str, LLMClient]]) -> None:
        if not clients:
            raise ValueError("LLMPool requiere al menos un proveedor")
        self._clients = list(clients)
        self._healthy = {name: True for name, _ in clients}
        self._cursor = 0
        self._lock = threading.Lock()

    @property
    def providers(self) -> list[str]:
        return [name for name, _ in self._clients]

    def is_healthy(self, name: str) -> bool:
        return self._healthy.get(name, False)

    def generate(self, prompt: str) -> str:
        """Rota entre proveedores saludables; failover si uno falla."""
        with self._lock:
            start = self._cursor
            errors: list[str] = []
            for offset in range(len(self._clients)):
                index = (start + offset) % len(self._clients)
                name, client = self._clients[index]
                if not self._healthy[name]:
                    continue
                try:
                    result = client.generate(prompt)
                    self._cursor = (index + 1) % len(self._clients)
                    return result
                except LLMError as exc:
                    self._healthy[name] = False
                    errors.append(f"{name}: {exc}")
            raise LLMError("Ningun proveedor LLM disponible: " + "; ".join(errors))

    def check_health(self, probe_prompt: str = "ping") -> dict[str, bool]:
        """Re-valida proveedores no saludables; retorna estado por nombre."""
        for name, client in self._clients:
            if self._healthy[name]:
                continue
            try:
                client.generate(probe_prompt)
                self._healthy[name] = True
            except LLMError:
                self._healthy[name] = False
        return dict(self._healthy)
