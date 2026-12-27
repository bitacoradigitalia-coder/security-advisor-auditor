"""Contrato de la API Hermes y cliente con reintentos (Fase 11 ARTEX).

Define el contrato versionado ``HERMES_CONTRACT_VERSION`` para el endpoint
``/chat/completions`` (payload de request, response y error) y un cliente que:

- valida el request antes de enviarlo,
- parsea la response solo si cumple el contrato (si no, ``HermesContractError``),
- reintenta fallos de transporte hasta ``max_retries`` y reporta el error de
  contrato del servidor cuando responde con status de error.

Los golden payloads versionados viven en ``tests/fixtures/hermes_contract/``.
"""

from __future__ import annotations

from typing import Any, Optional

import requests

HERMES_CONTRACT_VERSION = "1.0"
ALLOWED_ROLES = {"system", "user", "assistant"}


class HermesContractError(RuntimeError):
    pass


def validate_chat_request(payload: Any) -> None:
    if not isinstance(payload, dict):
        raise HermesContractError("el payload de chat debe ser un objeto")
    if not isinstance(payload.get("model"), str) or not payload["model"]:
        raise HermesContractError("el payload requiere 'model' no vacio")
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        raise HermesContractError("el payload requiere 'messages' no vacio")
    for message in messages:
        if not isinstance(message, dict):
            raise HermesContractError("cada mensaje debe ser un objeto")
        if message.get("role") not in ALLOWED_ROLES:
            raise HermesContractError(f"rol invalido: {message.get('role')}")
        if not isinstance(message.get("content"), str):
            raise HermesContractError("el contenido del mensaje debe ser string")


def parse_chat_response(data: Any) -> str:
    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise HermesContractError(f"response no cumple el contrato: {exc}") from exc
    if not isinstance(content, str):
        raise HermesContractError("choices[0].message.content debe ser string")
    return content


def parse_error_response(data: Any) -> str:
    if isinstance(data, dict) and isinstance(data.get("error"), dict):
        error = data["error"]
        return f"{error.get('code', 'error')}: {error.get('message', 'error_desconocido')}"
    return "error_desconocido"


class HermesClient:
    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: Optional[str] = None,
        timeout: int = 30,
        max_retries: int = 2,
        opener: Any = None,
    ) -> None:
        if not base_url or not model:
            raise HermesContractError("base_url y model son requeridos")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.max_retries = max_retries
        self._opener = opener or requests

    def chat(self, messages: list[dict[str, str]]) -> str:
        payload = {"model": self.model, "messages": messages}
        validate_chat_request(payload)
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        last_error: Optional[Exception] = None
        for _ in range(self.max_retries + 1):
            try:
                response = self._opener.post(
                    f"{self.base_url}/chat/completions",
                    json=payload,
                    headers=headers,
                    timeout=self.timeout,
                )
            except (requests.RequestException, OSError) as exc:
                last_error = exc
                continue
            if response.status_code >= 400:
                try:
                    data = response.json()
                except ValueError:
                    data = {}
                raise HermesContractError(f"Hermes {response.status_code}: {parse_error_response(data)}")
            try:
                data = response.json()
            except ValueError as exc:
                raise HermesContractError(f"Hermes response no es JSON: {exc}") from exc
            return parse_chat_response(data)
        raise HermesContractError(
            f"Hermes no disponible tras {self.max_retries + 1} intentos: {type(last_error).__name__}"
        )
