"""Logging estructurado (mejora A13).

Provee configuracion central de logging con niveles DEBUG/INFO/WARNING/ERROR
y formato consistente. El nivel se puede fijar con la variable de entorno
``SAA_LOG_LEVEL`` (default INFO).
"""

from __future__ import annotations

import logging
import os
from typing import Optional

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def configure_logging(level: Optional[str] = None) -> None:
    resolved: str = level if level else os.environ.get("SAA_LOG_LEVEL", "INFO")
    numeric = getattr(logging, resolved.upper(), logging.INFO)
    logging.basicConfig(level=numeric, format=LOG_FORMAT, force=True)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
