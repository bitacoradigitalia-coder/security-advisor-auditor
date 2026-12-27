"""Tests del cliente MCP endurecido (Fase 11 ARTEX)."""

import sys
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.mcp.client import MCPClient, MCPError
from scripts.mcp.registry import ToolRegistry

FAKE_SERVER = r"""
import json
import sys

for line in sys.stdin:
    msg = json.loads(line)
    method = msg.get("method")
    if method == "silent":
        continue
    if method == "fail":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -1, "message": "boom"}}), flush=True)
        continue
    if method == "tools/list":
        result = {"tools": [{"name": "echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}}]}
    elif method == "tools/call":
        result = {"echo": msg["params"]["arguments"].get("text")}
    else:
        result = {"ok": True}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
"""

TOOL_DEF = {
    "name": "echo",
    "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
}


class McpClientTestBase(unittest.TestCase):
    def setUp(self):
        self.client = MCPClient([sys.executable, "-c", FAKE_SERVER], timeout=5)
        self.client.connect()

    def tearDown(self):
        self.client.close()


class TestRequest(McpClientTestBase):
    def test_ping(self):
        self.assertEqual(self.client.request("ping"), {"ok": True})

    def test_server_error_controlled(self):
        with self.assertRaises(MCPError) as ctx:
            self.client.request("fail")
        self.assertIn("boom", str(ctx.exception))

    def test_timeout_controlled(self):
        with self.assertRaises(MCPError) as ctx:
            self.client.request("silent", timeout=0.5)
        self.assertIn("timeout", str(ctx.exception))

    def test_reconnect_after_server_death(self):
        self.assertEqual(self.client.request("ping"), {"ok": True})
        self.client.process.kill()
        self.client.process.wait()
        self.assertEqual(self.client.request("ping"), {"ok": True})


class TestToolRegistry(unittest.TestCase):
    def test_register_and_validate(self):
        registry = ToolRegistry([TOOL_DEF])
        self.assertEqual([t["name"] for t in registry.list()], ["echo"])
        registry.validate_arguments("echo", {"text": "hola"})
        with self.assertRaises(ValueError):
            registry.validate_arguments("echo", {})
        with self.assertRaises(KeyError):
            registry.validate_arguments("unknown", {})

    def test_register_requires_name(self):
        with self.assertRaises(ValueError):
            ToolRegistry().register({"inputSchema": {}})


class TestCallTool(McpClientTestBase):
    def setUp(self):
        super().setUp()
        self.client.register_tools([TOOL_DEF])

    def test_list_tools(self):
        self.assertEqual([t["name"] for t in self.client.list_tools()], ["echo"])

    def test_call_tool_roundtrip(self):
        result = self.client.call_tool("echo", {"text": "hola"})
        self.assertEqual(result, {"echo": "hola"})

    def test_call_unknown_tool_rejected(self):
        with self.assertRaises(MCPError):
            self.client.call_tool("unknown", {})

    def test_call_missing_argument_rejected(self):
        with self.assertRaises(MCPError):
            self.client.call_tool("echo", {})


if __name__ == "__main__":
    unittest.main()
