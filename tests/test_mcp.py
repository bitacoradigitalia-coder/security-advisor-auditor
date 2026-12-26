"""Tests del MCP server y client (Fase 6 ARTEX)."""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.engine.tools import ToolResult
from scripts.graph.db import GraphDB
from scripts.graph.exploration import ExplorationGraph
from scripts.mcp.client import MCPClient
from scripts.mcp.server import MCPServer


def fake_runner(tool, target, scope):
    return ToolResult(
        ok=True,
        tool=tool,
        target=target,
        findings=[{"id": "F1", "name": "SQLi", "severity": "high", "location": {}}],
    )


class MCPBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "graph.db")
        with GraphDB(self.db_path) as db:
            graph = ExplorationGraph(db)
            company = graph.assets.add_company("Acme", handle="acme")
            graph.assets.observe_asset(company.id, "endpoint", "https://api.example.com/login")
            self.task = graph.create_task("Demo", company_id=company.id, goal="G")
            self.task_id = self.task.id
        self.server = MCPServer(self.db_path, tool_runner=fake_runner)

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, name, arguments=None, mid=1):
        return self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": mid,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {}},
            }
        )


class TestProtocol(MCPBase):
    def test_initialize(self):
        response = self.server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(response["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(response["result"]["serverInfo"]["name"], "security-advisor-auditor")

    def test_tools_list(self):
        response = self.server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = {tool["name"] for tool in response["result"]["tools"]}
        self.assertIn("run_task", names)
        self.assertIn("approve_intent", names)
        self.assertIn("list_findings", names)

    def test_notification_returns_none(self):
        self.assertIsNone(self.server.handle_message({"jsonrpc": "2.0", "method": "ping"}))

    def test_unknown_method_error(self):
        response = self.server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "bogus"})
        self.assertIn("error", response)


class TestTools(MCPBase):
    def test_list_tasks(self):
        response = self.call("list_tasks")
        tasks = response["result"]
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0]["id"], self.task_id)

    def test_run_approve_resume_and_findings(self):
        response = self.call("run_task", {"task_id": self.task_id})
        self.assertEqual(response["result"]["stop_reason"], "awaiting_approval")
        detail = self.call("get_task", {"task_id": self.task_id})["result"]
        intent = [node for node in detail["nodes"] if node["type"] == "intent"][0]
        response = self.call(
            "approve_intent",
            {
                "task_id": self.task_id,
                "intent_id": intent["id"],
                "decision": "allow",
                "actor": "mcp-test",
            },
        )
        self.assertIn("decision_id", response["result"])
        response = self.call("run_task", {"task_id": self.task_id})
        self.assertEqual(response["result"]["stop_reason"], "completed")
        findings = self.call("list_findings", {"task_id": self.task_id})["result"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["content"]["name"], "SQLi")

    def test_unknown_tool_error(self):
        response = self.call("bogus_tool")
        self.assertIn("error", response)


class TestMCPClientSubprocess(unittest.TestCase):
    def test_client_handshake_and_tools_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "g.db")
            GraphDB(db_path).close()
            client = MCPClient(
                [sys.executable, "-m", "scripts.mcp.cli", "--db", db_path, "serve"],
                cwd=ROOT,
            )
            with client:
                result = client.request("initialize", {})
                self.assertEqual(result["serverInfo"]["name"], "security-advisor-auditor")
                tools = client.request("tools/list")
                self.assertTrue(any(t["name"] == "list_tasks" for t in tools["tools"]))
                tasks = client.request("tools/call", {"name": "list_tasks", "arguments": {}})
                self.assertEqual(tasks, [])


if __name__ == "__main__":
    unittest.main()
