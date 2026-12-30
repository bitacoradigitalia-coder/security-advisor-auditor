"""Tests del cliente LLM agnostico (Fase 2 ARTEX)."""

import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.llm import (
    LLMError,
    OllamaClient,
    OpenAICompatibleClient,
    create_client,
    extract_json_array,
    load_llm_config,
)


class TestLLMConfig(unittest.TestCase):
    def test_default_is_none(self):
        config = load_llm_config({})
        self.assertEqual(config.provider, "none")
        self.assertIsNone(create_client(config))

    def test_ollama_defaults(self):
        config = load_llm_config({"ARTEX_LLM_PROVIDER": "ollama"})
        self.assertEqual(config.base_url, "http://localhost:11434")
        self.assertIsInstance(create_client(config), OllamaClient)

    def test_invalid_provider(self):
        with self.assertRaises(LLMError):
            load_llm_config({"ARTEX_LLM_PROVIDER": "bogus"})

    def test_openai_requires_urls(self):
        config = load_llm_config({"ARTEX_LLM_PROVIDER": "openai"})
        client = create_client(config)
        with self.assertRaises(LLMError):
            client.generate("hola")


class TestExtractJsonArray(unittest.TestCase):
    def test_plain_array(self):
        self.assertEqual(extract_json_array('[{"a": 1}]'), [{"a": 1}])

    def test_code_fence(self):
        text = '```json\n[{"description": "x", "tool": "active_scan"}]\n```'
        result = extract_json_array(text)
        self.assertEqual(result[0]["tool"], "active_scan")

    def test_surrounding_text(self):
        result = extract_json_array('Aquí van: [{"a": 1}] fin')
        self.assertEqual(result, [{"a": 1}])

    def test_non_dict_items_filtered(self):
        self.assertEqual(extract_json_array('[1, {"a": 2}]'), [{"a": 2}])

    def test_no_array_raises(self):
        with self.assertRaises(LLMError):
            extract_json_array("sin array")


class TestClients(unittest.TestCase):
    def test_ollama_generate(self):
        config = load_llm_config({"ARTEX_LLM_PROVIDER": "ollama", "ARTEX_LLM_MODEL": "llama3"})
        client = OllamaClient(config)
        response = Mock()
        response.raise_for_status.return_value = None
        response.json.return_value = {"response": '[{"a": 1}]'}
        with patch("scripts.engine.llm.requests.post", return_value=response) as post:
            self.assertEqual(client.generate("prompt"), '[{"a": 1}]')
        self.assertIn("/api/generate", post.call_args[0][0])

    def test_ollama_requires_model(self):
        config = load_llm_config({"ARTEX_LLM_PROVIDER": "ollama"})
        with self.assertRaises(LLMError):
            OllamaClient(config).generate("prompt")

    def test_openai_generate(self):
        config = load_llm_config(
            {
                "ARTEX_LLM_PROVIDER": "openai",
                "ARTEX_LLM_BASE_URL": "http://localhost:8000/v1",
                "ARTEX_LLM_MODEL": "model-x",
                "ARTEX_LLM_API_KEY": "secret-key",
            }
        )
        client = OpenAICompatibleClient(config)
        response = Mock()
        response.raise_for_status.return_value = None
        response.json.return_value = {"choices": [{"message": {"content": '[{"a": 1}]'}}]}
        with patch("scripts.engine.llm.requests.post", return_value=response) as post:
            self.assertEqual(client.generate("prompt"), '[{"a": 1}]')
        headers = post.call_args[1]["headers"]
        self.assertEqual(headers["Authorization"], "Bearer secret-key")


if __name__ == "__main__":
    unittest.main()
