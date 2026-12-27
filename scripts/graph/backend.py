"""Factory de bases de datos (Fase 10 ARTEX).

``connect_database`` mantiene SQLite como default (ruta de archivo o
``:memory:``) y elige ``PostgresGraphDB`` cuando el target es un DSN
``postgres://`` o ``postgresql://``. Todos los CLIs y el panel usan el
factory, de modo que ``--db postgresql://user@host/db`` habilita el backend
PostgreSQL sin cambiar codigo.
"""

from __future__ import annotations

from typing import Any, Optional, Union

from .db import GraphDB
from .postgres import PostgresGraphDB


def connect_database(target: Union[str, Any], runner: Optional[Any] = None) -> Union[GraphDB, PostgresGraphDB]:
    if str(target).startswith(("postgres://", "postgresql://")):
        return PostgresGraphDB(str(target), runner=runner)
    return GraphDB(target)
