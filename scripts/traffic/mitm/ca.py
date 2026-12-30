"""CA propia para el proxy MITM de la Fase 7 ARTEX.

Genera una CA local y certificados por host usando el CLI ``openssl``
(sin dependencias de Python nuevas). La clave privada se crea con permisos
0600 y el directorio de la CA con 0700.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from pathlib import Path
from typing import Optional


def _run_openssl(args: list[str]) -> None:
    if shutil.which("openssl") is None:
        raise RuntimeError("openssl no disponible; requerido para la CA MITM")
    result = subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise RuntimeError(f"openssl fallo: {result.stderr.strip()}")


def _safe_name(host: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", host)


class MitmCA:
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.key_path = directory / "ca.key"
        self.cert_path = directory / "ca.cert"
        self._cert_cache: dict[str, tuple[Path, Path]] = {}

    def ensure(self) -> None:
        if self.cert_path.exists() and self.key_path.exists():
            self.directory.chmod(0o700)
            self.key_path.chmod(0o600)
            return
        self.directory.mkdir(parents=True, exist_ok=True)
        self.directory.chmod(0o700)
        _run_openssl(
            [
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-sha256",
                "-days",
                "3650",
                "-nodes",
                "-keyout",
                str(self.key_path),
                "-out",
                str(self.cert_path),
                "-subj",
                "/CN=Security Advisor Auditor MITM CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ]
        )
        self.key_path.chmod(0o600)
        self.cert_path.chmod(0o644)

    def issue_cert(self, host: str) -> tuple[Path, Path]:
        """Devuelve (cert, key) PEM para ``host``, emis por la CA local."""
        self.ensure()
        if host in self._cert_cache:
            return self._cert_cache[host]
        name = _safe_name(host)
        key_path = self.directory / f"{name}.key"
        csr_path = self.directory / f"{name}.csr"
        cert_path = self.directory / f"{name}.crt"
        ext_path = self.directory / f"{name}.ext"
        try:
            _run_openssl(
                [
                    "req",
                    "-newkey",
                    "rsa:2048",
                    "-sha256",
                    "-nodes",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(csr_path),
                    "-subj",
                    f"/CN={host}",
                ]
            )
            try:
                ipaddress.ip_address(host)
                san = f"IP:{host}"
            except ValueError:
                san = f"DNS:{host}"
            ext_path.write_text(
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n"
                f"subjectAltName={san}\n",
                encoding="utf-8",
            )
            _run_openssl(
                [
                    "x509",
                    "-req",
                    "-sha256",
                    "-days",
                    "825",
                    "-in",
                    str(csr_path),
                    "-CA",
                    str(self.cert_path),
                    "-CAkey",
                    str(self.key_path),
                    "-CAcreateserial",
                    "-out",
                    str(cert_path),
                    "-extfile",
                    str(ext_path),
                ]
            )
        finally:
            csr_path.unlink(missing_ok=True)
            ext_path.unlink(missing_ok=True)
        key_path.chmod(0o600)
        cert_path.chmod(0o644)
        result = (cert_path, key_path)
        self._cert_cache[host] = result
        return result

    def verify_cert(self, host: str) -> bool:
        cert_path, _ = self.issue_cert(host)
        if shutil.which("openssl") is None:
            return False
        result = subprocess.run(
            ["openssl", "verify", "-CAfile", str(self.cert_path), str(cert_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return result.returncode == 0


def ca_public_pem(ca: MitmCA) -> Optional[str]:
    if not ca.cert_path.exists():
        return None
    return ca.cert_path.read_text(encoding="utf-8")
