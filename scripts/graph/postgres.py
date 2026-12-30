"""Backend PostgreSQL para los grafos (Fase 10 ARTEX).

Implementa un facade DB-API sobre el CLI ``psql`` (subprocess, sin drivers
de Python nuevos): ``PgConnection`` expone ``execute/executescript/commit/close``
con cursores y filas compatibles con el uso de ``sqlite3`` del proyecto, de
modo que ``TrafficStore``, ``ApprovalStore`` y los grafos funcionen igual contra
PostgreSQL. Las consultas SELECT se envuelven en ``json_agg(row_to_json())``
para conservar los tipos; INSERT/UPDATE/DELETE usan ``RETURNING *`` para
``lastrowid``. El schema es el mismo logico que SQLite (``001_init``), con
``AUTOINCREMENT`` traducido a columnas ``IDENTITY``.

Requiere ``psql`` en PATH y un DSN ``postgresql://``. Para pooling en
produccion usar pgbouncer delante del CLI (cada invocacion es autocommit).
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from typing import Any, Optional, cast

from .db import MIGRATION_NAME, SCHEMA_SQL, GraphDB, utc_now


class PostgresBackendError(RuntimeError):
    pass


def _literal(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, bytes):
        return f"decode('{value.hex()}', 'hex')"
    return "'" + str(value).replace("'", "''") + "'"


def _substitute(sql: str, params: tuple[Any, ...]) -> str:
    if not params:
        return sql
    parts = sql.split("?")
    if len(parts) - 1 != len(params):
        raise PostgresBackendError("los placeholders ? no coinciden con los params")
    out = parts[0]
    for value, part in zip(params, parts[1:]):
        out += _literal(value) + part
    return out


def _translate_sqlite(script: str) -> str:
    return re.sub(
        r"INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT",
        "INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY",
        script,
        flags=re.IGNORECASE,
    )


def _default_runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=60)


class PgRow(dict[str, Any]):
    """Fila tipo dict que tambien admite indexacion numerica (como sqlite3.Row)."""

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


class PgCursor:
    def __init__(self, rows: Optional[list[PgRow]] = None, rowcount: int = -1, lastrowid: Any = None) -> None:
        self._rows = rows or []
        self.rowcount = rowcount
        self.lastrowid = lastrowid

    def fetchone(self) -> Optional[PgRow]:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[PgRow]:
        return list(self._rows)


class PgConnection:
    """Facade minimo de conexion DB-API sobre ``psql`` (autocommit)."""

    def __init__(self, dsn: str, runner: Any = None, psql_bin: str = "psql") -> None:
        self.dsn = dsn
        self.psql_bin = psql_bin
        self._runner = runner or _default_runner

    def _psql(self, sql: str) -> str:
        if self._runner is _default_runner and shutil.which(self.psql_bin) is None:
            raise PostgresBackendError("psql no disponible en PATH")
        result = self._runner([self.psql_bin, self.dsn, "-v", "ON_ERROR_STOP=1", "-At", "-c", sql])
        if result.returncode != 0:
            raise PostgresBackendError(result.stderr.strip() or f"psql fallo ({result.returncode})")
        return result.stdout

    def _query_json(self, wrapped: str) -> list[PgRow]:
        output = self._psql(wrapped)
        data = json.loads(output.strip() or "[]")
        return [PgRow(item) for item in data]

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> PgCursor:
        statement = _substitute(sql, params)
        upper = statement.lstrip().upper()
        if upper.startswith(("INSERT", "UPDATE", "DELETE")):
            if "RETURNING" not in upper:
                statement += " RETURNING *"
            wrapped = f"WITH __d AS ({statement}) SELECT COALESCE(json_agg(row_to_json(__d)), '[]'::json) FROM __d"
            rows = self._query_json(wrapped)
            lastrowid = rows[0].get("id") if rows else None
            return PgCursor(rows, rowcount=len(rows), lastrowid=lastrowid)
        if upper.startswith(("SELECT", "WITH", "VALUES", "SHOW")):
            wrapped = f"SELECT COALESCE(json_agg(row_to_json(__q)), '[]'::json) FROM ({statement}) __q"
            rows = self._query_json(wrapped)
            return PgCursor(rows, rowcount=len(rows))
        self._psql(statement)
        return PgCursor()

    def executescript(self, script: str) -> None:
        self._psql(_translate_sqlite(script))

    def commit(self) -> None:
        pass

    def close(self) -> None:
        pass


class PostgresGraphDB(GraphDB):
    """Misma interfaz publica que ``GraphDB`` pero sobre PostgreSQL."""

    def __init__(self, dsn: str, runner: Any = None) -> None:
        self.path = dsn
        self.conn: Any = PgConnection(dsn, runner=runner)
        self.initialize()

    def initialize(self) -> None:
        self.conn.executescript(_translate_sqlite(SCHEMA_SQL))
        digest = hashlib.sha256(SCHEMA_SQL.encode("utf-8")).hexdigest()
        self.conn.execute(
            "INSERT INTO schema_migrations (name, sha256, applied_at) VALUES (?, ?, ?) ON CONFLICT (name) DO NOTHING",
            (MIGRATION_NAME, digest, utc_now()),
        )
        self.conn.commit()

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> Optional[PgRow]:
        return cast(Optional[PgRow], self.conn.execute(sql, params).fetchone())

    def query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[PgRow]:
        return cast(list[PgRow], self.conn.execute(sql, params).fetchall())

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> PgCursor:
        cur = cast(PgCursor, self.conn.execute(sql, params))
        self.conn.commit()
        return cur

    def migrations(self) -> list[dict[str, Any]]:
        rows = self.query_all("SELECT name, sha256, applied_at FROM schema_migrations ORDER BY name")
        return [dict(row) for row in rows]

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "PostgresGraphDB":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
