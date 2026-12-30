"""Persistencia de reglas y decisiones de aprobacion (Fase 4 ARTEX).

Tablas ``approval_rules`` y ``approval_decisions`` en la misma base SQLite
de grafos. Toda decision registra actor, fuente (rule/human/turbo/system),
motivo y timestamp para historial auditable.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from scripts.graph.db import GraphDB, utc_now

from .rules import EFFECTS, RULE_TYPES, ApprovalRule

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS approval_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    pattern TEXT NOT NULL,
    effect TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approval_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT,
    intent_id TEXT,
    command TEXT NOT NULL,
    target TEXT,
    decision TEXT NOT NULL,
    decided_by TEXT NOT NULL,
    source TEXT NOT NULL,
    reason TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decisions_task ON approval_decisions(task_id);
CREATE INDEX IF NOT EXISTS idx_decisions_intent ON approval_decisions(intent_id);
"""


class ApprovalStore:
    def __init__(self, db: GraphDB) -> None:
        self.db = db
        self.db.conn.executescript(SCHEMA_SQL)
        self.db.conn.commit()

    def add_rule(self, type: str, pattern: str, effect: str, created_by: str = "system") -> ApprovalRule:
        if type not in RULE_TYPES:
            raise ValueError(f"Tipo de regla invalido: {type}")
        if effect not in EFFECTS:
            raise ValueError(f"Efecto invalido: {effect}")
        if type == "regex":
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Regex invalido: {exc}") from exc
        cur = self.db.conn.execute(
            "INSERT INTO approval_rules (type, pattern, effect, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
            (type, pattern, effect, created_by, utc_now()),
        )
        self.db.conn.commit()
        return ApprovalRule(int(cur.lastrowid), type, pattern, effect, created_by)

    def list_rules(self) -> list[ApprovalRule]:
        rows = self.db.query_all("SELECT * FROM approval_rules ORDER BY id")
        return [ApprovalRule(row["id"], row["type"], row["pattern"], row["effect"], row["created_by"]) for row in rows]

    def remove_rule(self, rule_id: int) -> None:
        self.db.execute("DELETE FROM approval_rules WHERE id = ?", (rule_id,))

    def record_decision(
        self,
        task_id: Optional[str],
        intent_id: Optional[str],
        command: str,
        target: Optional[str],
        decision: str,
        decided_by: str,
        source: str,
        reason: Optional[str] = None,
    ) -> int:
        if decision not in ("allow", "deny", "ask"):
            raise ValueError(f"Decision invalida: {decision}")
        cur = self.db.conn.execute(
            "INSERT INTO approval_decisions (task_id, intent_id, command, target, decision,"
            " decided_by, source, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (task_id, intent_id, command, target, decision, decided_by, source, reason, utc_now()),
        )
        self.db.conn.commit()
        return int(cur.lastrowid)

    def find_decision(
        self, task_id: str, intent_id: str, decisions: tuple[str, ...] = ("allow", "deny")
    ) -> Optional[dict[str, Any]]:
        placeholders = ",".join("?" for _ in decisions)
        row = self.db.query_one(
            f"SELECT * FROM approval_decisions WHERE task_id = ? AND intent_id = ?"
            f" AND decision IN ({placeholders}) ORDER BY id DESC LIMIT 1",
            (task_id, intent_id, *decisions),
        )
        return dict(row) if row else None

    def history(self, task_id: Optional[str] = None, limit: int = 100) -> list[dict[str, Any]]:
        if task_id:
            rows = self.db.query_all(
                "SELECT * FROM approval_decisions WHERE task_id = ? ORDER BY id DESC LIMIT ?",
                (task_id, limit),
            )
        else:
            rows = self.db.query_all("SELECT * FROM approval_decisions ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(row) for row in rows]
