"""Persistencia SQLite para los grafos de conocimiento (Fase 1 ARTEX).

El schema es idempotente y se registra en ``schema_migrations`` con nombre y
SHA-256, siguiendo el modelo de schema + migraciones numeradas. Se usa solo
stdlib (``sqlite3``) para mantener el proyecto offline y sin dependencias nuevas.
"""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Union

SCHEMA_VERSION = 1

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    name TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS companies (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    handle TEXT,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_companies_handle ON companies(handle)
    WHERE handle IS NOT NULL;

CREATE TABLE IF NOT EXISTS company_scope (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scope_company ON company_scope(company_id);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    parent_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
    dedup_key TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(company_id, dedup_key)
);
CREATE INDEX IF NOT EXISTS idx_assets_company ON assets(company_id);
CREATE INDEX IF NOT EXISTS idx_assets_parent ON assets(parent_id);
CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(type);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    company_id TEXT REFERENCES companies(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    goal TEXT,
    scope_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_company ON tasks(company_id);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    content_json TEXT NOT NULL DEFAULT '{}',
    external_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_task ON exploration_nodes(task_id);
CREATE INDEX IF NOT EXISTS idx_nodes_type ON exploration_nodes(task_id, type);

CREATE TABLE IF NOT EXISTS exploration_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    source_id TEXT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    target_id TEXT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    UNIQUE(task_id, source_id, target_id, type)
);
CREATE INDEX IF NOT EXISTS idx_edges_task ON exploration_edges(task_id);
CREATE INDEX IF NOT EXISTS idx_edges_source ON exploration_edges(source_id);
CREATE INDEX IF NOT EXISTS idx_edges_target ON exploration_edges(target_id);

CREATE TABLE IF NOT EXISTS exploration_anchors (
    node_id TEXT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_anchors_asset ON exploration_anchors(asset_id);

CREATE TABLE IF NOT EXISTS activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    node_id TEXT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    kind TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_activity_task ON activity(task_id);

CREATE TABLE IF NOT EXISTS coverage_ledger (
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    intent_id TEXT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (task_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_coverage_asset ON coverage_ledger(asset_id);
"""

MIGRATION_NAME = "001_init"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class GraphDB:
    """Conexion SQLite con schema idempotente y registro de migraciones."""

    def __init__(self, path: Union[str, Path]) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        if self.path != ":memory:":
            self.conn.execute("PRAGMA journal_mode = WAL")
        self.initialize()

    def initialize(self) -> None:
        self.conn.executescript(SCHEMA_SQL)
        digest = hashlib.sha256(SCHEMA_SQL.encode("utf-8")).hexdigest()
        self.conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (name, sha256, applied_at) VALUES (?, ?, ?)",
            (MIGRATION_NAME, digest, utc_now()),
        )
        self.conn.commit()

    def query_one(self, sql: str, params: tuple = ()) -> Optional[sqlite3.Row]:
        return self.conn.execute(sql, params).fetchone()

    def query_all(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        return self.conn.execute(sql, params).fetchall()

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        cur = self.conn.execute(sql, params)
        self.conn.commit()
        return cur

    def migrations(self) -> list[dict[str, Any]]:
        rows = self.query_all("SELECT name, sha256, applied_at FROM schema_migrations ORDER BY name")
        return [dict(row) for row in rows]

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "GraphDB":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
