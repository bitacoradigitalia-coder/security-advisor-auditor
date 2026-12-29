"""Cliente LLM agnostico para el motor multi-agente (Fase 2 ARTEX).

Proveedores: ``ollama`` (local) y ``openai`` (cualquier endpoint
OpenAI-compatible). Sin proveedor configurado el planner usa heuristica.
Las credenciales vienen del entorno; nunca se hardcodean en el repo.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Mapping, Optional

import requests

PROVIDERS = ("none", "ollama", "openai", "hermes")


class LLMError(RuntimeError):
    """Error de configuracion o de comunicacion con el proveedor LLM."""


@dataclass
class LLMConfig:
    provider: str = "none"
    base_url: Optional[str] = None
    model: Optional[str] = None
    api_key: Optional[str] = None
    timeout: int = 60


def load_llm_config(env: Optional[Mapping[str, str]] = None) -> LLMConfig:
    """Lee la configuracion LLM desde variables de entorno ARTEX_LLM_*."""
    source = os.environ if env is None else env
    provider = source.get("ARTEX_LLM_PROVIDER", "none").strip().lower()
    if provider not in PROVIDERS:
        raise LLMError(f"Proveedor LLM invalido: {provider}")
    base_url = source.get("ARTEX_LLM_BASE_URL")
    if not base_url and provider == "ollama":
        base_url = "http://localhost:11434"
    return LLMConfig(
        provider=provider,
        base_url=base_url,
        model=source.get("ARTEX_LLM_MODEL"),
        api_key=source.get("ARTEX_LLM_API_KEY"),
        timeout=int(source.get("ARTEX_LLM_TIMEOUT", "60")),
    )


class LLMClient:
    """Interfaz minima de un proveedor LLM."""

    def generate(self, prompt: str) -> str:
        raise NotImplementedError


class OllamaClient(LLMClient):
    def __init__(self, config: LLMConfig) -> None:
        self.config = config

    def generate(self, prompt: str) -> str:
        if not self.config.model:
            raise LLMError("ARTEX_LLM_MODEL es requerido para Ollama")
        url = f"{self.config.base_url}/api/generate"
        try:
            response = requests.post(
                url,
                json={"model": self.config.model, "prompt": prompt, "stream": False},
                timeout=self.config.timeout,
            )
            response.raise_for_status()
        except requests.RequestException as exc:
            raise LLMError(f"Ollama no disponible: {type(exc).__name__}") from exc
        return str(response.json().get("response", ""))


class OpenAICompatibleClient(LLMClient):
    def __init__(self, config: LLMConfig) -> None:
        self.config = config

    def generate(self, prompt: str) -> str:
        if not self.config.base_url or not self.config.model:
            raise LLMError("ARTEX_LLM_BASE_URL y ARTEX_LLM_MODEL son requeridos para OpenAI")
        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        try:
            response = requests.post(
                f"{self.config.base_url}/chat/completions",
                headers=headers,
                json={
                    "model": self.config.model,
                    "messages": [{"role": "user", "content": prompt}],
                },
                timeout=self.config.timeout,
            )
            response.raise_for_status()
        except requests.RequestException as exc:
            raise LLMError(f"Endpoint OpenAI no disponible: {type(exc).__name__}") from exc
        data = response.json()
        return str(data["choices"][0]["message"]["content"])


class HermesLLMClient(LLMClient):
    """Proveedor Hermes validado contra el contrato versionado (Fase 11)."""

    def __init__(self, config: LLMConfig, opener: Any = None) -> None:
        from .hermes import HermesClient

        if not config.base_url or not config.model:
            raise LLMError("ARTEX_LLM_BASE_URL y ARTEX_LLM_MODEL son requeridos para Hermes")
        self.config = config
        self._client = HermesClient(
            config.base_url,
            config.model,
            api_key=config.api_key,
            timeout=config.timeout,
            opener=opener,
        )

    def generate(self, prompt: str) -> str:
        try:
            return self._client.chat([{"role": "user", "content": prompt}])
        except Exception as exc:
            raise LLMError(f"Hermes no disponible: {type(exc).__name__}") from exc


def create_client(config: LLMConfig) -> Optional[LLMClient]:
    """Crea el cliente segun el proveedor; None significa modo heuristico."""
    if config.provider == "none":
        return None
    if config.provider == "ollama":
        return OllamaClient(config)
    if config.provider == "openai":
        return OpenAICompatibleClient(config)
    if config.provider == "hermes":
        return HermesLLMClient(config)
    raise LLMError(f"Proveedor LLM invalido: {config.provider}")


def extract_json_array(text: str) -> list[dict[str, Any]]:
    """Extrae el primer array JSON de objetos de una respuesta LLM.

    Tolera cercos `````json``` y texto previo o posterior al array.
    """
    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = [line for line in cleaned.splitlines() if not line.startswith("```")]
        cleaned = "\n".join(lines).strip()
    start = cleaned.find("[")
    end = cleaned.rfind("]")
    if start == -1 or end == -1 or end < start:
        raise LLMError("La respuesta LLM no contiene un array JSON")
    try:
        data = json.loads(cleaned[start : end + 1])
    except json.JSONDecodeError as exc:
        raise LLMError(f"Array JSON invalido en la respuesta LLM: {exc}") from exc
    if not isinstance(data, list):
        raise LLMError("La respuesta LLM no es un array JSON")
    return [item for item in data if isinstance(item, dict)]
