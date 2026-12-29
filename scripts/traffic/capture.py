"""Captura de trafico de las tools y replay de exchanges (Fase 3 ARTEX).

``capture_requests`` intercepta ``requests.Session.request`` dentro de un
contexto para registrar cada exchange en el TrafficStore sin modificar el
codigo de las tools. El replay re-envia una exchange capturada.

Alcance: captura a nivel de la capa HTTP de las tools (HTTP y HTTPS). Un
proxy MITM con CA propia para trafico arbitrario queda como extension
futura de esta fase.
"""

from __future__ import annotations

import logging

from contextlib import contextmanager
from typing import Any, Iterator

import requests

from .store import TrafficStore


@contextmanager
def capture_requests(store: TrafficStore, task_id: str) -> Iterator[None]:
    """Registra en el store todas las llamadas requests dentro del contexto."""
    original = requests.sessions.Session.request

    def recording_request(self: Any, method: str, url: str, **kwargs: Any) -> Any:
        response = original(self, method, url, **kwargs)
        try:
            store.record_response(task_id, method, url, kwargs, response)
        except Exception as exc:
            logging.getLogger(__name__).debug("capturada %s", type(exc).__name__)
        return response

    setattr(requests.sessions.Session, "request", recording_request)
    try:
        yield
    finally:
        setattr(requests.sessions.Session, "request", original)


HOP_BY_HOP = {"host", "content-length", "connection", "keep-alive", "transfer-encoding"}


def replay_exchange(store: TrafficStore, exchange_id: int, timeout: int = 30) -> dict[str, Any]:
    """Re-envia una exchange capturada y devuelve el resumen de la respuesta."""
    exchange = store.get(exchange_id)
    if exchange is None:
        raise ValueError(f"Exchange no encontrado: {exchange_id}")
    headers = {key: value for key, value in exchange.request_headers.items() if key.lower() not in HOP_BY_HOP}
    response = requests.request(
        exchange.method,
        exchange.url,
        headers=headers,
        data=exchange.request_body or None,
        timeout=timeout,
    )
    return {
        "exchange_id": exchange.id,
        "method": exchange.method,
        "url": exchange.url,
        "status_code": response.status_code,
        "response_url": response.url,
        "body_preview": response.text[:500],
    }
