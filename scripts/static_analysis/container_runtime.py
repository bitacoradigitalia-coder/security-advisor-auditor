"""Cycle de vida real de contenedores Docker (Fase 8 ARTEX).

Extiende el analisis estatico de Dockerfiles (A16) al ciclo real sobre el
CLI ``docker`` (subprocess, sin SDK nuevo):

- build de imagenes con labels ``saa.task`` y ``saa.managed``,
- run con red ``none`` por defecto, nombres unicos por tarea y publicación de
  puertos **solo loopback** (cualquier host no loopback se rechaza),
- escaneo de la imagen resultante inspeccionando su configuracion
  (usuario root y secrets en Env, reutilizando las reglas de A16),
- cleanup garantizado con ``managed_container`` (try/finally).

El runner es inyectable para tests sin daemon Docker.
"""

from __future__ import annotations

import json
import re
import subprocess
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional, Iterator, cast

from .docker_image_analyzer import SECRET_ENV_RE

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]


class DockerRuntimeError(RuntimeError):
    pass


@dataclass
class ImageFinding:
    rule_id: str
    severity: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "severity": self.severity, "message": self.message}


@dataclass
class ImageScanResult:
    image: str
    findings: list[ImageFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "image": self.image,
            "findings": [finding.to_dict() for finding in self.findings],
            "errors": self.errors,
        }


def _default_runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=300)


def _safe_name(task_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", task_id).strip("-") or "task"


class DockerRuntime:
    def __init__(self, docker_bin: str = "docker", runner: Optional[Runner] = None) -> None:
        self.docker_bin = docker_bin
        self._runner: Runner = runner or _default_runner

    def _run(self, args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
        result = self._runner([self.docker_bin, *args])
        if check and result.returncode != 0:
            raise DockerRuntimeError(
                f"docker {' '.join(args[:2])} fallo ({result.returncode}): {result.stderr.strip()}"
            )
        return result

    def available(self) -> bool:
        try:
            result = self._run(["version", "--format", "{{.ServerVersion}}"], check=False)
            return result.returncode == 0 and bool(result.stdout.strip())
        except (OSError, subprocess.SubprocessError):
            return False

    def build_image(
        self, task_id: str, context: Path, dockerfile: Optional[Path] = None, tag: Optional[str] = None
    ) -> str:
        image_tag = tag or f"saa-{_safe_name(task_id)}:local"
        dockerfile_path = dockerfile or (context / "Dockerfile")
        self._run(
            [
                "build",
                "-t",
                image_tag,
                "-f",
                str(dockerfile_path),
                "--label",
                f"saa.task={task_id}",
                "--label",
                "saa.managed=true",
                str(context),
            ]
        )
        return image_tag

    def remove_image(self, tag: str) -> None:
        self._run(["rmi", "-f", tag], check=False)

    def run_container(
        self,
        task_id: str,
        image: str,
        ports: Optional[list[tuple[str, int, int]]] = None,
        env: Optional[dict[str, str]] = None,
        command: Optional[list[str]] = None,
        network: str = "none",
    ) -> str:
        for host_ip, _, _ in ports or []:
            if host_ip not in LOOPBACK_HOSTS:
                raise ValueError(f"Exposicion de puerto no loopback rechazada: {host_ip}")
        name = f"saa-{_safe_name(task_id)}-{uuid.uuid4().hex[:8]}"
        argv = [
            "run",
            "-d",
            "--name",
            name,
            "--network",
            network,
            "--label",
            f"saa.task={task_id}",
            "--label",
            "saa.managed=true",
        ]
        for host_ip, host_port, container_port in ports or []:
            argv += ["-p", f"{host_ip}:{host_port}:{container_port}"]
        for key, value in (env or {}).items():
            argv += ["-e", f"{key}={value}"]
        argv.append(image)
        argv.extend(command or [])
        self._run(argv)
        return name

    @contextmanager
    def managed_container(self, task_id: str, image: str, **kwargs: Any) -> Iterator[str]:
        name = self.run_container(task_id, image, **kwargs)
        try:
            yield name
        finally:
            self.remove_container(name)

    def remove_container(self, name: str) -> bool:
        return self._run(["rm", "-f", name], check=False).returncode == 0

    def inspect_image(self, image: str) -> dict[str, Any]:
        result = self._run(["image", "inspect", image])
        data = json.loads(result.stdout)
        if not isinstance(data, list) or not data:
            raise DockerRuntimeError(f"inspect de {image} devolvio datos vacios")
        return cast(dict[str, Any], data[0])

    def scan_image(self, image: str) -> ImageScanResult:
        result = ImageScanResult(image=image)
        try:
            config = self.inspect_image(image).get("Config", {})
        except (DockerRuntimeError, json.JSONDecodeError, OSError, subprocess.SubprocessError) as exc:
            result.errors.append(str(exc))
            return result
        user = str(config.get("User") or "")
        if user in ("", "root", "0", "0:0", "root:root"):
            result.findings.append(
                ImageFinding(
                    "runs-as-root",
                    "high",
                    "La imagen corre como root (Config.User vacio o root)",
                )
            )
        for entry in config.get("Env") or []:
            if SECRET_ENV_RE.search(str(entry)):
                result.findings.append(
                    ImageFinding(
                        "hardcoded-secret",
                        "high",
                        f"Posible secret en variable de entorno: {str(entry).split('=', 1)[0]}",
                    )
                )
                break
        return result
