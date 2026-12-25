"""Notificaciones webhooks para findings criticos (Fase 6 ARTEX; extiende A19).

``WebhookNotifier`` envia findings que alcanzan el severity minimo configurado
a webhooks generic/slack/teams/discord. La URL se valida (solo http/https y,
por defecto, sin hosts privados/loopback); los errores de red se retornan
controlados, nunca propagan al engine.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import requests

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class WebhookConfig:
    url: str
    type: str = "generic"  # generic | slack | teams | discord
    min_severity: str = "high"
    allow_local: bool = False
    timeout: int = 10


def severity_at_least(severity: str, minimum: str) -> bool:
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(minimum, 3)


def validate_webhook_url(url: str, allow_local: bool = False) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"URL de webhook invalida: {url}")
    if allow_local:
        return
    host = parts.hostname
    if host == "localhost":
        raise ValueError("host local no permitido")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
        raise ValueError(f"host privado no permitido: {host}")


class WebhookNotifier:
    def __init__(self, configs: list[WebhookConfig]) -> None:
        self.configs = configs

    def payload_for(self, config: WebhookConfig, task_id: str, finding: dict[str, Any]) -> dict[str, Any]:
        text = f"[{str(finding.get('severity', 'info')).upper()}] {finding.get('name', 'finding')} en tarea {task_id}"
        if config.type == "slack":
            return {"text": text}
        if config.type == "discord":
            return {"content": text}
        if config.type == "teams":
            return {"text": text}
        return {"task_id": task_id, "finding": finding}

    def notify(self, task_id: str, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for config in self.configs:
            validate_webhook_url(config.url, allow_local=config.allow_local)
            for finding in findings:
                if not severity_at_least(str(finding.get("severity", "info")), config.min_severity):
                    continue
                try:
                    response = requests.post(
                        config.url,
                        json=self.payload_for(config, task_id, finding),
                        timeout=config.timeout,
                    )
                    results.append(
                        {
                            "url": config.url,
                            "severity": finding.get("severity"),
                            "ok": response.status_code < 400,
                            "status_code": response.status_code,
                        }
                    )
                except requests.RequestException as exc:
                    results.append(
                        {
                            "url": config.url,
                            "severity": finding.get("severity"),
                            "ok": False,
                            "error": type(exc).__name__,
                        }
                    )
        return results
