"""
Tests de la capa de persistencia GraphDB (Fase 1 ARTEX).

Cubre: inicializacion idempotente del schema, registro de migraciones,
foreign keys y consultas basicas.
"""

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from graph.db import GraphDB, MIGRATION_NAME  # noqa: E402


class TestGraphDB(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "graph.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_initialize_creates_schema(self):
        db = GraphDB(self.db_path)
        tables = {
            row["name"]
            for row in db.query_all(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        expected = {
            "schema_migrations",
            "companies",
            "company_scope",
            "assets",
            "tasks",
            "exploration_nodes",
            "exploration_edges",
            "exploration_anchors",
            "activity",
            "coverage_ledger",
        }
        self.assertTrue(expected.issubset(tables))
        db.close()

    def test_initialize_is_idempotent(self):
        db = GraphDB(self.db_path)
        db.close()
        db = GraphDB(self.db_path)
        migrations = db.migrations()
        self.assertEqual(len(migrations), 1)
        self.assertEqual(migrations[0]["name"], MIGRATION_NAME)
        self.assertEqual(len(migrations[0]["sha256"]), 64)
        db.close()

    def test_foreign_keys_enabled(self):
        db = GraphDB(self.db_path)
        row = db.query_one("PRAGMA foreign_keys")
        assert row is not None
        self.assertEqual(row[0], 1)
        db.close()

    def test_memory_db(self):
        db = GraphDB(":memory:")
        row = db.query_one("SELECT COUNT(*) AS n FROM schema_migrations")
        assert row is not None
        self.assertEqual(row["n"], 1)
        db.close()

    def test_context_manager(self):
        with GraphDB(self.db_path) as db:
            self.assertIsNotNone(db.query_one("SELECT 1 AS one"))


if __name__ == "__main__":
    unittest.main()
