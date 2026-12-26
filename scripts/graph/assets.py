"""Asset graph: activos compartidos entre tareas (Fase 1 ARTEX).

Un asset es la fuente de verdad de ``que existe``: root_domain, subdomain,
ip, service, app o endpoint, pertenece a una company, tiene jerarquia
padre-hijo y se deduplica por clave normalizada. Agents (fases futuras) solo
submiten observaciones; el grafo computa padres y claves de dedup.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Optional
from urllib.parse import urlsplit

from .db import GraphDB, utc_now
from .models import Asset, Company, dumps_json, loads_json, new_id

ASSET_TYPES = ("root_domain", "subdomain", "ip", "service", "app", "endpoint")

SCOPE_TYPES = ("root_domain", "domain", "ip", "cidr", "url")


class AssetGraph:
    def __init__(self, db: GraphDB) -> None:
        self.db = db

    # ------------------------------------------------------------------
    # Companies y scope
    # ------------------------------------------------------------------

    def add_company(self, name: str, handle: Optional[str] = None) -> Company:
        if handle:
            existing = self.db.query_one("SELECT * FROM companies WHERE handle = ?", (handle,))
            if existing:
                return Company.from_row(existing)
        company = Company(
            id=new_id("co"),
            name=name,
            handle=handle,
            created_at=utc_now(),
        )
        self.db.execute(
            "INSERT INTO companies (id, name, handle, created_at) VALUES (?, ?, ?, ?)",
            (company.id, company.name, company.handle, company.created_at),
        )
        return company

    def get_company(self, company_id: str) -> Optional[Company]:
        row = self.db.query_one("SELECT * FROM companies WHERE id = ?", (company_id,))
        return Company.from_row(row) if row else None

    def list_companies(self) -> list[Company]:
        rows = self.db.query_all("SELECT * FROM companies ORDER BY created_at")
        return [Company.from_row(row) for row in rows]

    def set_scope(self, company_id: str, entries: list[dict[str, str]]) -> None:
        if self.get_company(company_id) is None:
            raise ValueError(f"Company no encontrada: {company_id}")
        for entry in entries:
            self._validate_scope_entry(entry)
        self.db.execute("DELETE FROM company_scope WHERE company_id = ?", (company_id,))
        for entry in entries:
            self.db.execute(
                "INSERT INTO company_scope (company_id, type, value) VALUES (?, ?, ?)",
                (company_id, entry["type"], entry["value"]),
            )

    def get_scope(self, company_id: str) -> list[dict[str, str]]:
        rows = self.db.query_all(
            "SELECT type, value FROM company_scope WHERE company_id = ? ORDER BY id",
            (company_id,),
        )
        return [{"type": row["type"], "value": row["value"]} for row in rows]

    def in_scope(self, company_id: str, value: str) -> bool:
        candidate = value.strip().lower()
        for entry in self.get_scope(company_id):
            kind = entry["type"]
            expected = entry["value"].strip().lower()
            if kind in ("root_domain", "domain"):
                if candidate == expected or candidate.endswith("." + expected):
                    return True
            elif kind == "ip":
                if candidate == expected:
                    return True
            elif kind == "cidr":
                try:
                    network = ipaddress.ip_network(expected)
                    if ipaddress.ip_address(candidate) in network:
                        return True
                except ValueError:
                    continue
            elif kind == "url":
                if candidate.startswith(expected):
                    return True
        return False

    @staticmethod
    def _validate_scope_entry(entry: dict[str, str]) -> None:
        if entry.get("type") not in SCOPE_TYPES:
            raise ValueError(f"Tipo de scope invalido: {entry.get('type')}")
        if not entry.get("value"):
            raise ValueError("Scope entry requiere value")
        if entry["type"] == "cidr":
            try:
                ipaddress.ip_network(entry["value"])
            except ValueError as exc:
                raise ValueError(f"CIDR invalido: {entry['value']}") from exc

    # ------------------------------------------------------------------
    # Assets
    # ------------------------------------------------------------------

    def observe_asset(
        self,
        company_id: str,
        type: str,
        value: str,
        parent_id: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> Asset:
        """Registra una observacion de asset con upsert por clave de dedup."""
        if type not in ASSET_TYPES:
            raise ValueError(f"Tipo de asset invalido: {type}")
        if self.get_company(company_id) is None:
            raise ValueError(f"Company no encontrada: {company_id}")
        value = value.strip()
        if not value:
            raise ValueError("El valor del asset no puede estar vacio")
        dedup_key = self.dedup_key(type, value)
        now = utc_now()
        existing = self.db.query_one(
            "SELECT * FROM assets WHERE company_id = ? AND dedup_key = ?",
            (company_id, dedup_key),
        )
        if existing:
            merged = loads_json(existing["metadata_json"])
            if metadata:
                merged.update(metadata)
            self.db.execute(
                "UPDATE assets SET last_seen_at = ?, metadata_json = ?, parent_id ="
                " COALESCE(?, parent_id) WHERE id = ?",
                (now, dumps_json(merged), parent_id, existing["id"]),
            )
            return self.get_asset(existing["id"])  # type: ignore[return-value]
        asset = Asset(
            id=new_id("asset"),
            company_id=company_id,
            type=type,
            value=value,
            parent_id=parent_id or self._auto_parent(company_id, type, value),
            dedup_key=dedup_key,
            first_seen_at=now,
            last_seen_at=now,
            metadata=metadata or {},
        )
        self.db.execute(
            "INSERT INTO assets (id, company_id, type, value, parent_id, dedup_key,"
            " first_seen_at, last_seen_at, metadata_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                asset.id,
                asset.company_id,
                asset.type,
                asset.value,
                asset.parent_id,
                asset.dedup_key,
                asset.first_seen_at,
                asset.last_seen_at,
                dumps_json(asset.metadata),
            ),
        )
        return asset

    def get_asset(self, asset_id: str) -> Optional[Asset]:
        row = self.db.query_one("SELECT * FROM assets WHERE id = ?", (asset_id,))
        return Asset.from_row(row) if row else None

    def find_asset(self, company_id: str, type: str, value: str) -> Optional[Asset]:
        row = self.db.query_one(
            "SELECT * FROM assets WHERE company_id = ? AND dedup_key = ?",
            (company_id, self.dedup_key(type, value)),
        )
        return Asset.from_row(row) if row else None

    def list_assets(self, company_id: Optional[str] = None, type: Optional[str] = None) -> list[Asset]:
        sql = "SELECT * FROM assets"
        clauses: list[str] = []
        params: list[Any] = []
        if company_id:
            clauses.append("company_id = ?")
            params.append(company_id)
        if type:
            clauses.append("type = ?")
            params.append(type)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY type, value"
        return [Asset.from_row(row) for row in self.db.query_all(sql, tuple(params))]

    def parent(self, asset_id: str) -> Optional[Asset]:
        asset = self.get_asset(asset_id)
        if asset and asset.parent_id:
            return self.get_asset(asset.parent_id)
        return None

    def children(self, asset_id: str) -> list[Asset]:
        rows = self.db.query_all("SELECT * FROM assets WHERE parent_id = ? ORDER BY value", (asset_id,))
        return [Asset.from_row(row) for row in rows]

    # ------------------------------------------------------------------
    # Normalizacion y jerarquia
    # ------------------------------------------------------------------

    @staticmethod
    def dedup_key(type: str, value: str) -> str:
        normalized = value.strip()
        if type in ("root_domain", "subdomain", "domain"):
            normalized = normalized.lower().rstrip(".")
        elif type == "endpoint":
            normalized = normalize_url(normalized)
        elif type == "service":
            normalized = normalize_service(normalized)
        elif type == "ip":
            try:
                normalized = str(ipaddress.ip_address(normalized))
            except ValueError:
                normalized = normalized.lower()
        return f"{type}:{normalized}"

    def _auto_parent(self, company_id: str, type: str, value: str) -> Optional[str]:
        """Vincula padre mejor-esfuerzo segun el tipo del asset observado."""
        if type == "subdomain":
            domain = value.lower().split(".", 1)[-1]
            parent = self.find_asset(company_id, "root_domain", domain)
            return parent.id if parent else None
        if type in ("service", "app"):
            host = service_host(value)
            parent = self.find_asset(company_id, "subdomain", host)
            if parent is None and _is_ip(host):
                parent = self.find_asset(company_id, "ip", host)
            return parent.id if parent else None
        if type == "endpoint":
            host = urlsplit(normalize_url(value)).hostname or ""
            parent = self.find_asset(company_id, "app", host)
            if parent is None:
                for service in self.list_assets(company_id=company_id, type="service"):
                    if service_host(service.value) == host:
                        parent = service
                        break
            if parent is None:
                parent = self.find_asset(company_id, "subdomain", host)
            return parent.id if parent else None
        return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_url(value: str) -> str:
    """Normaliza una URL: scheme y host en minusculas, sin fragment."""
    parts = urlsplit(value.strip())
    if not parts.scheme or not parts.netloc:
        return value.strip().lower()
    host = (parts.hostname or "").lower()
    port = f":{parts.port}" if parts.port else ""
    path = parts.path or "/"
    return f"{parts.scheme.lower()}://{host}{port}{path}"


def normalize_service(value: str) -> str:
    """Normaliza un service 'host:port' en minusculas."""
    return value.strip().lower()


def service_host(value: str) -> str:
    """Extrae el host de un service 'host:port' (soporta IPv6 [addr]:port)."""
    value = value.strip().lower()
    if value.startswith("["):
        end = value.find("]")
        return value[1:end] if end != -1 else value
    if value.count(":") == 1:
        return value.split(":", 1)[0]
    return value
