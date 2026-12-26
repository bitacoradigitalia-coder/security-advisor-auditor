"""Tests de reglas de aprobacion y store (Fase 4 ARTEX)."""

import sys
import unittest
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.gates.rules import ApprovalRule, argv_prefix_matches, evaluate_rules
from scripts.gates.store import ApprovalStore
from scripts.graph.db import GraphDB


def rule(type, pattern, effect):
    return ApprovalRule(None, type, pattern, effect)


class TestRuleMatching(unittest.TestCase):
    def test_string_contains(self):
        self.assertTrue(rule("string", "scan", "ask").matches("active_scan https://x.com"))
        self.assertFalse(rule("string", "scan", "ask").matches("other command"))

    def test_regex(self):
        self.assertTrue(rule("regex", r"https?://.*admin", "deny").matches("get https://x.com/admin"))
        self.assertFalse(rule("regex", r"https?://.*admin", "deny").matches("get https://x.com/"))

    def test_regex_invalid_never_matches(self):
        self.assertFalse(rule("regex", "([", "deny").matches("cualquier cosa"))

    def test_argv_prefix_simple_command(self):
        self.assertTrue(argv_prefix_matches("git push", "git push --force"))
        self.assertTrue(argv_prefix_matches("active_scan", "active_scan https://x.com"))
        self.assertFalse(argv_prefix_matches("git push", "git -C /repo push"))
        self.assertFalse(argv_prefix_matches("git push", "git status"))

    def test_argv_prefix_ignores_pipes_and_redirects(self):
        self.assertFalse(argv_prefix_matches("git push", "git push | cat"))
        self.assertFalse(argv_prefix_matches("git push", "git push > out.txt"))
        self.assertFalse(argv_prefix_matches("git push", "git push && git pull"))

    def test_evaluate_precedence(self):
        rules = [rule("string", "scan", "allow"), rule("string", "scan", "deny")]
        self.assertEqual(evaluate_rules(rules, "active_scan x"), "deny")
        rules = [rule("string", "scan", "allow"), rule("string", "scan", "ask")]
        self.assertEqual(evaluate_rules(rules, "active_scan x"), "ask")
        self.assertEqual(evaluate_rules([rule("string", "scan", "allow")], "active_scan x"), "allow")
        self.assertEqual(evaluate_rules([], "active_scan x"), "ask")


class TestApprovalStore(unittest.TestCase):
    def setUp(self):
        self.db = GraphDB(":memory:")
        self.store = ApprovalStore(self.db)

    def tearDown(self):
        self.db.close()

    def test_add_list_remove_rule(self):
        rule = self.store.add_rule("string", "scan", "ask", created_by="ana")
        self.assertIsNotNone(rule.id)
        self.assertEqual(len(self.store.list_rules()), 1)
        self.store.remove_rule(rule.id)
        self.assertEqual(self.store.list_rules(), [])

    def test_add_rule_validations(self):
        with self.assertRaises(ValueError):
            self.store.add_rule("bogus", "x", "ask")
        with self.assertRaises(ValueError):
            self.store.add_rule("string", "x", "bogus")
        with self.assertRaises(ValueError):
            self.store.add_rule("regex", "([", "ask")

    def test_history_and_find_decision(self):
        self.store.record_decision("t1", "n1", "cmd", "http://x", "ask", "system", "system")
        self.store.record_decision("t1", "n1", "cmd", "http://x", "allow", "ana", "human")
        self.store.record_decision("t2", "n2", "cmd", "http://y", "deny", "rule", "rule")
        self.assertEqual(len(self.store.history("t1")), 2)
        self.assertEqual(len(self.store.history()), 3)
        found = self.store.find_decision("t1", "n1")
        self.assertEqual(found["decision"], "allow")
        self.assertEqual(found["decided_by"], "ana")
        self.assertIsNone(self.store.find_decision("t1", "n_inexistente"))

    def test_record_decision_validation(self):
        with self.assertRaises(ValueError):
            self.store.record_decision("t", "n", "cmd", None, "maybe", "x", "human")


if __name__ == "__main__":
    unittest.main()
