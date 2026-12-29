"""Offline tests: run with pytest or unittest; no servers required."""

import json
import tempfile
import unittest
from pathlib import Path

from src.detection import inspect_body, inspect_text, inspect_url, load_rules


class TestOwaspRules(unittest.TestCase):
    def test_sql_union(self):
        self.assertEqual(inspect_text("uNiOn ALL SELECT"), "SQLI_001")

    def test_sql_boolean(self):
        self.assertEqual(inspect_text("1 OR 1=1"), "SQLI_002")

    def test_script_tag(self):
        self.assertEqual(inspect_text("<script>"), "XSS_001")

    def test_html_handler(self):
        self.assertEqual(inspect_text("<img src=x onerror=alert(1)>"), "XSS_002")

    def test_command_signature(self):
        self.assertEqual(inspect_text("example; whoami"), "CMDI_001")

    def test_traversal(self):
        self.assertEqual(inspect_text("../example.txt"), "TRAVERSAL_001")

    def test_sensitive_env_path(self):
        self.assertEqual(inspect_url("/.env", []), "SENSITIVE_001")

    def test_sensitive_git_path(self):
        self.assertEqual(inspect_url("/.git/config", []), "SENSITIVE_001")

    def test_path_only_rule_not_used_for_body(self):
        self.assertIsNone(inspect_body(b'{"content":"The .env file"}', "application/json"))

    def test_duplicate_query_fields(self):
        self.assertEqual(inspect_url("/", [("q", "hello"), ("q", "UNION SELECT")]), "SQLI_001")

    def test_nested_json(self):
        body = b'{"post":{"items":["hello","<script>"]}}'
        self.assertEqual(inspect_body(body, "application/json"), "XSS_001")

    def test_json_media_type(self):
        self.assertEqual(inspect_body(b'{"q":"UNION SELECT"}', "application/ld+json"), "SQLI_001")

    def test_encoded_form(self):
        self.assertEqual(inspect_body(b"q=UNION+SELECT", "application/x-www-form-urlencoded"), "SQLI_001")

    def test_text_body(self):
        self.assertEqual(inspect_body(b"<script>", "text/plain; charset=utf-8"), "XSS_001")

    def test_benign(self):
        self.assertIsNone(inspect_text("Hello world, SQL and Python"))
        self.assertIsNone(inspect_body(b'{"content":"Hello world"}', "application/json"))

    def test_invalid_json(self):
        with self.assertRaises(ValueError):
            inspect_body(b"{", "application/json")

    def test_rule_config_rejects_duplicate_ids(self):
        rule = {"id": "DUP", "scope": "all", "enabled": True, "pattern": "abc"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rules.json"
            path.write_text(json.dumps([rule, rule]), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_rules(path)

    def test_disabled_rule_not_loaded(self):
        rules = [
            {"id": "OFF", "scope": "all", "enabled": False, "pattern": "abc"},
            {"id": "ON", "scope": "all", "enabled": True, "pattern": "def"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rules.json"
            path.write_text(json.dumps(rules), encoding="utf-8")
            self.assertEqual([rule[0] for rule in load_rules(path)], ["ON"])


if __name__ == "__main__":
    unittest.main()
