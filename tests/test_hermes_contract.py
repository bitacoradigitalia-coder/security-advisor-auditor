"""Tests del contrato Hermes versionado (Fase 11 ARTEX)."""

import json
import sys
import unittest
from pathlib import Path

import requests

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.llm import LLMConfig, create_client, load_llm_config
from scripts.engine.llm import HermesLLMClient
from scripts.engine.hermes import (
    HERMES_CONTRACT_VERSION,
    HermesClient,
    HermesContractError,
    parse_chat_response,
    parse_error_response,
    validate_chat_request,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "hermes_contract"


def load_fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class FakeResponse:
    def __init__(self, status_code=200, data=None):
        self.status_code = status_code
        self._data = data if data is not None else {}

    def json(self):
        return self._data


class FakeOpener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class TestGoldenPayloads(unittest.TestCase):
    def test_versioned_fixtures(self):
        self.assertEqual((FIXTURES / "VERSION").read_text().strip(), HERMES_CONTRACT_VERSION)

    def test_request_fixture_valid(self):
        validate_chat_request(load_fixture("request_chat.json"))

    def test_response_fixture_parses(self):
        content = parse_chat_response(load_fixture("response_chat.json"))
        self.assertEqual(content, '[{"intent": "recon"}]')

    def test_error_fixture_parses(self):
        self.assertIn("rate_limit", parse_error_response(load_fixture("error.json")))

    def test_invalid_request_rejected(self):
        with self.assertRaises(HermesContractError):
            validate_chat_request({"model": "m", "messages": [{"role": "admin", "content": "x"}]})

    def test_malformed_response_rejected(self):
        with self.assertRaises(HermesContractError):
            parse_chat_response({"choices": []})


class TestHermesClient(unittest.TestCase):
    def setUp(self):
        self.messages = load_fixture("request_chat.json")["messages"]

    def test_success_sends_contract_payload(self):
        opener = FakeOpener([FakeResponse(200, load_fixture("response_chat.json"))])
        client = HermesClient("http://hermes.local/", "hermes-3", api_key="k", opener=opener)
        content = client.chat(self.messages)
        self.assertEqual(content, '[{"intent": "recon"}]')
        url, kwargs = opener.calls[0]
        self.assertEqual(url, "http://hermes.local/chat/completions")
        self.assertEqual(kwargs["json"]["model"], "hermes-3")
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer k")

    def test_error_status_uses_error_contract(self):
        opener = FakeOpener([FakeResponse(429, load_fixture("error.json"))])
        client = HermesClient("http://hermes.local", "hermes-3", opener=opener)
        with self.assertRaises(HermesContractError) as ctx:
            client.chat(self.messages)
        self.assertIn("rate_limit", str(ctx.exception))

    def test_malformed_response_raises(self):
        opener = FakeOpener([FakeResponse(200, {"choices": []})])
        client = HermesClient("http://hermes.local", "hermes-3", opener=opener)
        with self.assertRaises(HermesContractError):
            client.chat(self.messages)

    def test_retries_then_success(self):
        opener = FakeOpener(
            [
                requests.ConnectionError("caido"),
                requests.ConnectionError("caido"),
                FakeResponse(200, load_fixture("response_chat.json")),
            ]
        )
        client = HermesClient("http://hermes.local", "hermes-3", max_retries=2, opener=opener)
        self.assertEqual(client.chat(self.messages), '[{"intent": "recon"}]')
        self.assertEqual(len(opener.calls), 3)

    def test_retries_exhausted_controlled(self):
        opener = FakeOpener([requests.ConnectionError("caido")] * 3)
        client = HermesClient("http://hermes.local", "hermes-3", max_retries=2, opener=opener)
        with self.assertRaises(HermesContractError) as ctx:
            client.chat(self.messages)
        self.assertIn("no disponible", str(ctx.exception))

    def test_invalid_message_no_http(self):
        opener = FakeOpener([])
        client = HermesClient("http://hermes.local", "hermes-3", opener=opener)
        with self.assertRaises(HermesContractError):
            client.chat([{"role": "admin", "content": "x"}])
        self.assertEqual(opener.calls, [])


class TestHermesProvider(unittest.TestCase):
    def test_provider_registered(self):
        config = load_llm_config(
            {
                "ARTEX_LLM_PROVIDER": "hermes",
                "ARTEX_LLM_BASE_URL": "http://hermes.local",
                "ARTEX_LLM_MODEL": "hermes-3",
            }
        )
        client = create_client(config)
        self.assertIsInstance(client, HermesLLMClient)

    def test_generate_through_contract(self):
        opener = FakeOpener([FakeResponse(200, load_fixture("response_chat.json"))])
        config = LLMConfig(provider="hermes", base_url="http://hermes.local", model="hermes-3")
        client = HermesLLMClient(config, opener=opener)
        self.assertEqual(client.generate("hola"), '[{"intent": "recon"}]')

    def test_generate_error_controlled(self):
        opener = FakeOpener([requests.ConnectionError("caido")] * 3)
        config = LLMConfig(provider="hermes", base_url="http://hermes.local", model="hermes-3", timeout=1)
        client = HermesLLMClient(config, opener=opener)
        from scripts.engine.llm import LLMError

        with self.assertRaises(LLMError):
            client.generate("hola")


if __name__ == "__main__":
    unittest.main()
