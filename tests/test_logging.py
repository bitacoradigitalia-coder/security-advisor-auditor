"""Tests de logging estructurado (mejora A13)."""

import logging
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.core.logging_utils import configure_logging, get_logger
from scripts.traffic.capture import capture_requests


class TestLoggingUtils(unittest.TestCase):
    def test_get_logger_name(self):
        self.assertEqual(get_logger("mi.modulo").name, "mi.modulo")

    def test_configure_logging_levels(self):
        configure_logging("DEBUG")
        self.assertEqual(logging.getLogger().level, logging.DEBUG)
        configure_logging("INFO")
        self.assertEqual(logging.getLogger().level, logging.INFO)

    def test_configure_logging_invalid_falls_back_to_info(self):
        configure_logging("NO_EXISTE")
        self.assertEqual(logging.getLogger().level, logging.INFO)


class TestSilentExceptsNowLog(unittest.TestCase):
    def test_capture_logs_on_store_error(self):
        store = Mock()
        store.record_response.side_effect = RuntimeError("db rota")
        response = Mock()
        response.text = "ok"
        with patch("requests.sessions.Session.request", return_value=response):
            with self.assertLogs("scripts.traffic.capture", level="DEBUG") as captured:
                with capture_requests(store, "task1"):
                    requests.Session().request("GET", "http://example.com")
        self.assertTrue(any("capturada" in record.getMessage() for record in captured.records))


if __name__ == "__main__":
    unittest.main()
