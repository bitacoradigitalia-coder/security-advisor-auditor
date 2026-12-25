"""Modelos de datos y utilidades compartidas de los grafos (Fase 1 ARTEX)."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def dumps_json(data: Any) -> str:
    return json.dumps(
        data if data is not None else {}, ensure_ascii=False, sort_keys=True
    )


def loads_json(raw: Optional[str]) -> Any:
    if not raw:
        return {}
    return json.loads(raw)


@dataclass
class Company:
    id: str
    name: str
    handle: Optional[str]
    created_at: str

    @classmethod
    def from_row(cls, row: Any) -> "Company":
        return cls(
            id=row["id"],
            name=row["name"],
            handle=row["handle"],
            created_at=row["created_at"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "handle": self.handle,
            "created_at": self.created_at,
        }


@dataclass
class Asset:
    id: str
    company_id: str
    type: str
    value: str
    parent_id: Optional[str]
    dedup_key: str
    first_seen_at: str
    last_seen_at: str
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_row(cls, row: Any) -> "Asset":
        return cls(
            id=row["id"],
            company_id=row["company_id"],
            type=row["type"],
            value=row["value"],
            parent_id=row["parent_id"],
            dedup_key=row["dedup_key"],
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
            metadata=loads_json(row["metadata_json"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "company_id": self.company_id,
            "type": self.type,
            "value": self.value,
            "parent_id": self.parent_id,
            "dedup_key": self.dedup_key,
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
            "metadata": self.metadata,
        }


@dataclass
class Task:
    id: str
    name: str
    status: str
    company_id: Optional[str]
    goal: Optional[str]
    scope: list[dict[str, str]]
    created_at: str
    updated_at: str

    @classmethod
    def from_row(cls, row: Any) -> "Task":
        return cls(
            id=row["id"],
            name=row["name"],
            status=row["status"],
            company_id=row["company_id"],
            goal=row["goal"],
            scope=loads_json(row["scope_json"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "company_id": self.company_id,
            "goal": self.goal,
            "scope": self.scope,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class Node:
    id: str
    task_id: str
    type: str
    content: dict[str, Any]
    external_id: Optional[str]
    created_at: str

    @classmethod
    def from_row(cls, row: Any) -> "Node":
        return cls(
            id=row["id"],
            task_id=row["task_id"],
            type=row["type"],
            content=loads_json(row["content_json"]),
            external_id=row["external_id"],
            created_at=row["created_at"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "task_id": self.task_id,
            "type": self.type,
            "content": self.content,
            "external_id": self.external_id,
            "created_at": self.created_at,
        }


@dataclass
class Edge:
    id: int
    task_id: str
    source_id: str
    target_id: str
    type: str

    @classmethod
    def from_row(cls, row: Any) -> "Edge":
        return cls(
            id=row["id"],
            task_id=row["task_id"],
            source_id=row["source_id"],
            target_id=row["target_id"],
            type=row["type"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "task_id": self.task_id,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "type": self.type,
        }
