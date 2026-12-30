"""Store de trafico capturado (Fase 3 ARTEX).

Guarda exchanges HTTP (request/response) capturados durante la ejecucion de
las tools, con bodies truncados y solo texto. Los exchanges quedan
vinculables a findings como evidencia con citas textuales verificables.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlsplit

from scripts.graph.db import GraphDB, utc_now
from scripts.graph.models import dumps_json, loads_json

MAX_BODY_CHARS = 65536
QUOTE_CHARS = 280

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS traffic_exchanges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    status_code INTEGER,
    request_headers_json TEXT NOT NULL DEFAULT '{}',
    request_body TEXT NOT NULL DEFAULT '',
    response_headers_json TEXT NOT NULL DEFAULT '{}',
    response_body TEXT NOT NULL DEFAULT '',
    captured_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_task ON traffic_exchanges(task_id);
CREATE INDEX IF NOT EXISTS idx_traffic_url ON traffic_exchanges(url);
"""


@dataclass
class Exchange:
    id: int
    task_id: Optional[str]
    method: str
    url: str
    status_code: Optional[int]
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    captured_at: str = ""

    @classmethod
    def from_row(cls, row: Any) -> "Exchange":
        return cls(
            id=row["id"],
            task_id=row["task_id"],
            method=row["method"],
            url=row["url"],
            status_code=row["status_code"],
            request_headers=loads_json(row["request_headers_json"]),
            request_body=row["request_body"],
            response_headers=loads_json(row["response_headers_json"]),
            response_body=row["response_body"],
            captured_at=row["captured_at"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "task_id": self.task_id,
            "method": self.method,
            "url": self.url,
            "status_code": self.status_code,
            "request_headers": self.request_headers,
            "request_body": self.request_body,
            "response_headers": self.response_headers,
            "response_body": self.response_body,
            "captured_at": self.captured_at,
        }


def _truncate_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    text = value if isinstance(value, str) else str(value)
    return text[:MAX_BODY_CHARS]


class TrafficStore:
    def __init__(self, db: GraphDB) -> None:
        self.db = db
        self.db.conn.executescript(SCHEMA_SQL)
        self.db.conn.commit()

    def record(
        self,
        task_id: Optional[str],
        method: str,
        url: str,
        status_code: Optional[int] = None,
        request_headers: Optional[dict[str, str]] = None,
        request_body: Any = "",
        response_headers: Optional[dict[str, str]] = None,
        response_body: Any = "",
    ) -> Exchange:
        cur = self.db.conn.execute(
            "INSERT INTO traffic_exchanges (task_id, method, url, status_code,"
            " request_headers_json, request_body, response_headers_json, response_body,"
            " captured_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                task_id,
                method.upper(),
                url,
                status_code,
                dumps_json(request_headers or {}),
                _truncate_text(request_body),
                dumps_json(response_headers or {}),
                _truncate_text(response_body),
                utc_now(),
            ),
        )
        self.db.conn.commit()
        exchange = self.get(int(cur.lastrowid))
        assert exchange is not None
        return exchange

    def record_response(
        self,
        task_id: Optional[str],
        method: str,
        url: str,
        request_kwargs: dict[str, Any],
        response: Any,
    ) -> Exchange:
        """Registra un exchange a partir de una respuesta de requests."""
        request = getattr(response, "request", None)
        req_headers = dict(getattr(request, "headers", {}) or {})
        req_body = getattr(request, "body", "") or request_kwargs.get("data") or request_kwargs.get("json") or ""
        try:
            resp_body = response.text
        except Exception:
            resp_body = ""
        return self.record(
            task_id=task_id,
            method=method,
            url=getattr(response, "url", url),
            status_code=getattr(response, "status_code", None),
            request_headers=req_headers,
            request_body=req_body,
            response_headers=dict(getattr(response, "headers", {}) or {}),
            response_body=resp_body,
        )

    def get(self, exchange_id: int) -> Optional[Exchange]:
        row = self.db.query_one("SELECT * FROM traffic_exchanges WHERE id = ?", (exchange_id,))
        return Exchange.from_row(row) if row else None

    def list(
        self,
        task_id: Optional[str] = None,
        host: Optional[str] = None,
        limit: int = 100,
    ) -> list[Exchange]:
        sql = "SELECT * FROM traffic_exchanges"
        clauses: list[str] = []
        params: list[Any] = []
        if task_id:
            clauses.append("task_id = ?")
            params.append(task_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        exchanges = [Exchange.from_row(row) for row in self.db.query_all(sql, tuple(params))]
        if host:
            exchanges = [ex for ex in exchanges if _host_matches(ex.url, host)]
        return exchanges

    def count(self, task_id: Optional[str] = None) -> int:
        if task_id:
            row = self.db.query_one("SELECT COUNT(*) AS n FROM traffic_exchanges WHERE task_id = ?", (task_id,))
        else:
            row = self.db.query_one("SELECT COUNT(*) AS n FROM traffic_exchanges")
        return int(row["n"]) if row else 0


def _host_matches(url: str, host: str) -> bool:
    hostname = (urlsplit(url).hostname or "").lower()
    expected = host.lower()
    return hostname == expected or hostname.endswith("." + expected)
