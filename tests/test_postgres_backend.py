"""Tests del backend PostgreSQL y el factory de bases (Fase 10 ARTEX)."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.graph.backend import connect_database
from scripts.graph.db import GraphDB
from scripts.graph.postgres import (
    PgConnection,
    PostgresBackendError,
    PostgresGraphDB,
    _substitute,
    _translate_sqlite,
)


def cp(code=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class FakePsql:
    def __init__(self, routes=None):
        self.calls = []
        self.routes = routes or []

    def __call__(self, argv):
        self.calls.append(argv)
        sql = argv[-1]
        for needle, response in self.routes:
            if needle in sql:
                return response
        return cp(0, "[]")


class TestSubstitute(unittest.TestCase):
    def test_escapes_quotes_null_and_numbers(self):
        sql = _substitute("SELECT * FROM t WHERE a = ? AND b = ? AND c = ?", ("O'Reilly", None, 42))
        self.assertIn("'O''Reilly'", sql)
        self.assertIn("NULL", sql)
        self.assertIn("42", sql)

    def test_placeholder_mismatch(self):
        with self.assertRaises(PostgresBackendError):
            _substitute("SELECT ? + ?", (1,))


class TestTranslate(unittest.TestCase):
    def test_autoincrement_to_identity(self):
        out = _translate_sqlite("id INTEGER PRIMARY KEY AUTOINCREMENT,")
        self.assertIn("GENERATED ALWAYS AS IDENTITY", out)
        self.assertNotIn("AUTOINCREMENT", out)


class TestPgConnection(unittest.TestCase):
    def test_select_wrapped_as_json(self):
        fake = FakePsql([("json_agg", cp(0, '[{"id": 1, "name": "x"}]'))])
        conn = PgConnection("postgresql://u@h/db", runner=fake)
        cur = conn.execute("SELECT id, name FROM t WHERE id = ?", (1,))
        rows = cur.fetchall()
        self.assertEqual(rows[0]["id"], 1)
        self.assertEqual(rows[0][0], 1)
        self.assertEqual(dict(rows[0])["name"], "x")
        sql = fake.calls[0][-1]
        self.assertIn("json_agg(row_to_json(__q))", sql)
        self.assertIn("FROM (SELECT id, name FROM t WHERE id = 1) __q", sql)
        self.assertEqual(fake.calls[0][1], "postgresql://u@h/db")

    def test_insert_returning_lastrowid(self):
        fake = FakePsql([("json_agg", cp(0, '[{"id": 7}]'))])
        conn = PgConnection("postgresql://u@h/db", runner=fake)
        cur = conn.execute("INSERT INTO t (name) VALUES (?)", ("x",))
        self.assertEqual(cur.lastrowid, 7)
        sql = fake.calls[0][-1]
        self.assertIn("RETURNING *", sql)
        self.assertIn("WITH __d AS (INSERT INTO t (name) VALUES ('x') RETURNING *)", sql)

    def test_ddl_raw_with_identity_translation(self):
        fake = FakePsql()
        conn = PgConnection("postgresql://u@h/db", runner=fake)
        conn.executescript("CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT);")
        sql = fake.calls[0][-1]
        self.assertIn("GENERATED ALWAYS AS IDENTITY", sql)
        self.assertNotIn("json_agg", sql)

    def test_error_controlled(self):
        fake = FakePsql([("SELECT", cp(1, stderr="boom"))])
        conn = PgConnection("postgresql://u@h/db", runner=fake)
        with self.assertRaises(PostgresBackendError):
            conn.execute("SELECT 1")


class TestPostgresGraphDB(unittest.TestCase):
    def test_initialize_registers_migration(self):
        fake = FakePsql()
        db = PostgresGraphDB("postgresql://u@h/db", runner=fake)
        scripts = [call[-1] for call in fake.calls]
        self.assertTrue(any("CREATE TABLE IF NOT EXISTS schema_migrations" in s for s in scripts))
        self.assertTrue(any("ON CONFLICT (name) DO NOTHING" in s for s in scripts))
        self.assertEqual(db.path, "postgresql://u@h/db")


class TestFactory(unittest.TestCase):
    def test_sqlite_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = connect_database(str(Path(tmp) / "g.db"))
            self.assertIsInstance(db, GraphDB)
            db.close()

    def test_postgres_dsn(self):
        fake = FakePsql()
        db = connect_database("postgresql://u@h/db", runner=fake)
        self.assertIsInstance(db, PostgresGraphDB)


DSN = os.environ.get("SAA_TEST_POSTGRES_DSN", "")


@unittest.skipUnless(DSN and shutil.which("psql"), "requiere SAA_TEST_POSTGRES_DSN y psql")
class TestPostgresIntegration(unittest.TestCase):
    def test_graph_and_traffic_roundtrip(self):
        from scripts.graph.exploration import ExplorationGraph
        from scripts.traffic.store import TrafficStore

        with connect_database(DSN) as db:
            graph = ExplorationGraph(db)
            company = graph.assets.add_company("PGTest", handle="pgtest")
            task = graph.create_task("PG", company_id=company.id, goal="G")
            self.assertIsNotNone(graph.get_task(task.id))
            store = TrafficStore(db)
            exchange = store.record(None, "GET", "http://example.com/", status_code=200)
            self.assertEqual(store.get(exchange.id).status_code, 200)
            self.assertTrue(db.migrations())


if __name__ == "__main__":
    unittest.main()
