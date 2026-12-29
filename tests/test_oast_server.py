"""Tests del servidor OAST propio y el flujo E2E OAST loopback."""

import sys
import unittest
from pathlib import Path

import requests

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.pentesting.advanced.oast import OastAdapter
from scripts.pentesting.advanced.oast_server import OastServer


class FakeResponse:
    def __init__(self, status_code=200, data=None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data


class OastServerTestBase(unittest.TestCase):
    def setUp(self):
        self.server = OastServer(port=0)
        self.server.start()

    def tearDown(self):
        self.server.stop()


class TestOastServer(OastServerTestBase):
    def test_register_and_query_interactions(self):
        requests.post(
            self.server.url + "/api/interactions",
            json={"token": "abc", "name": "DNS lookup"},
            timeout=5,
        )
        response = requests.get(self.server.url + "/api/interactions", params={"token": "abc"}, timeout=5)
        interactions = response.json()["interactions"]
        self.assertEqual(len(interactions), 1)
        self.assertEqual(interactions[0]["name"], "DNS lookup")
        other = requests.get(self.server.url + "/api/interactions", params={"token": "otro"}, timeout=5)
        self.assertEqual(other.json()["interactions"], [])

    def test_post_requires_token(self):
        response = requests.post(self.server.url + "/api/interactions", json={}, timeout=5)
        self.assertEqual(response.status_code, 400)

    def test_non_loopback_rejected(self):
        with self.assertRaises(ValueError):
            OastServer(host="0.0.0.0")


class CallbackOpener:
    """Simula el target: al recibir el trigger, registra la interaccion OAST."""

    def __init__(self, oast_url):
        self.oast_url = oast_url

    def get(self, url, **kwargs):
        if url.startswith(self.oast_url):
            return requests.get(url, **kwargs)
        token = kwargs["headers"]["X-OAST-Token"]
        requests.post(
            self.oast_url + "/api/interactions",
            json={"token": token, "name": "DNS lookup", "severity": "high"},
            timeout=5,
        )
        return FakeResponse(200)


class TestOastEndToEnd(OastServerTestBase):
    def test_adapter_receives_own_oast_interaction(self):
        adapter = OastAdapter(oast_url=self.server.url, opener=CallbackOpener(self.server.url))
        result = adapter.run("http://target.example/")
        self.assertTrue(result.ok, result.error)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0]["name"], "DNS lookup")
        self.assertEqual(result.findings[0]["severity"], "high")


if __name__ == "__main__":
    unittest.main()
