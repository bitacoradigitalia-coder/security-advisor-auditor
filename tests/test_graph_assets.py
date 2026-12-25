"""
Tests del AssetGraph (Fase 1 ARTEX).

Cubre: companies, scope e in_scope, observacion/upsert de assets con
deduplicacion, jerarquia padre-hijo automatica y listados.
"""

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from graph.assets import AssetGraph  # noqa: E402
from graph.db import GraphDB  # noqa: E402


class TestAssetGraph(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = GraphDB(":memory:")
        self.graph = AssetGraph(self.db)
        self.company = self.graph.add_company("Acme", handle="acme")

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_add_company_dedup_by_handle(self):
        again = self.graph.add_company("Acme Otra", handle="acme")
        self.assertEqual(again.id, self.company.id)
        self.assertEqual(len(self.graph.list_companies()), 1)

    def test_scope_set_get_and_validation(self):
        self.graph.set_scope(
            self.company.id,
            [
                {"type": "root_domain", "value": "example.com"},
                {"type": "cidr", "value": "10.0.0.0/8"},
            ],
        )
        scope = self.graph.get_scope(self.company.id)
        self.assertEqual(len(scope), 2)
        with self.assertRaises(ValueError):
            self.graph.set_scope(self.company.id, [{"type": "bogus", "value": "x"}])
        with self.assertRaises(ValueError):
            self.graph.set_scope(
                self.company.id, [{"type": "cidr", "value": "no-cidr"}]
            )
        with self.assertRaises(ValueError):
            self.graph.set_scope("co_inexistente", [{"type": "ip", "value": "1.1.1.1"}])

    def test_in_scope(self):
        self.graph.set_scope(
            self.company.id,
            [
                {"type": "root_domain", "value": "example.com"},
                {"type": "ip", "value": "192.0.2.10"},
                {"type": "cidr", "value": "10.0.0.0/8"},
                {"type": "url", "value": "https://api.example.com"},
            ],
        )
        self.assertTrue(self.graph.in_scope(self.company.id, "example.com"))
        self.assertTrue(self.graph.in_scope(self.company.id, "api.example.com"))
        self.assertTrue(self.graph.in_scope(self.company.id, "192.0.2.10"))
        self.assertTrue(self.graph.in_scope(self.company.id, "10.1.2.3"))
        self.assertTrue(
            self.graph.in_scope(self.company.id, "https://api.example.com/login")
        )
        self.assertFalse(self.graph.in_scope(self.company.id, "otro.dominio.net"))
        self.assertFalse(self.graph.in_scope(self.company.id, "192.0.2.11"))
        self.assertFalse(self.graph.in_scope(self.company.id, "11.1.2.3"))

    def test_observe_asset_upsert_dedup(self):
        first = self.graph.observe_asset(
            self.company.id, "root_domain", "Example.COM", metadata={"source": "dns"}
        )
        second = self.graph.observe_asset(
            self.company.id, "root_domain", "example.com", metadata={"source": "tls"}
        )
        self.assertEqual(first.id, second.id)
        self.assertEqual(second.metadata, {"source": "tls"})
        self.assertEqual(len(self.graph.list_assets(self.company.id)), 1)

    def test_observe_asset_validations(self):
        with self.assertRaises(ValueError):
            self.graph.observe_asset(self.company.id, "bogus", "x")
        with self.assertRaises(ValueError):
            self.graph.observe_asset(self.company.id, "ip", "   ")
        with self.assertRaises(ValueError):
            self.graph.observe_asset("co_inexistente", "ip", "192.0.2.1")

    def test_hierarchy_auto_parent(self):
        root = self.graph.observe_asset(self.company.id, "root_domain", "example.com")
        sub = self.graph.observe_asset(self.company.id, "subdomain", "api.example.com")
        service = self.graph.observe_asset(
            self.company.id, "service", "api.example.com:443"
        )
        endpoint = self.graph.observe_asset(
            self.company.id, "endpoint", "https://API.example.com/login"
        )
        self.assertEqual(sub.parent_id, root.id)
        self.assertEqual(service.parent_id, sub.id)
        self.assertEqual(endpoint.parent_id, service.id)
        parent = self.graph.parent(endpoint.id)
        assert parent is not None
        self.assertEqual(parent.id, service.id)
        self.assertEqual({c.id for c in self.graph.children(sub.id)}, {service.id})

    def test_children_and_list_filters(self):
        root = self.graph.observe_asset(self.company.id, "root_domain", "example.com")
        self.graph.observe_asset(self.company.id, "subdomain", "a.example.com")
        self.graph.observe_asset(self.company.id, "subdomain", "b.example.com")
        self.assertEqual(len(self.graph.children(root.id)), 2)
        self.assertEqual(
            len(self.graph.list_assets(self.company.id, type="subdomain")), 2
        )
        other = self.graph.add_company("Otra", handle="otra")
        self.graph.observe_asset(other.id, "root_domain", "otra.net")
        self.assertEqual(len(self.graph.list_assets()), 4)
        self.assertEqual(len(self.graph.list_assets(company_id=other.id)), 1)

    def test_endpoint_normalization_dedup(self):
        first = self.graph.observe_asset(
            self.company.id, "endpoint", "HTTPS://API.Example.COM:443/Login#fragment"
        )
        second = self.graph.observe_asset(
            self.company.id, "endpoint", "https://api.example.com:443/Login"
        )
        self.assertEqual(first.id, second.id)


if __name__ == "__main__":
    unittest.main()
