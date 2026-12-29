"""Educational signature detector with JSON-configurable rules."""

import json
import re
from pathlib import Path
from urllib.parse import parse_qsl

RULE_FILE = Path(__file__).resolve().parents[1] / "rules" / "security_rules.json"


def load_rules(path=RULE_FILE):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, list) or not data:
        raise ValueError("Rule config must contain a nonempty list")

    compiled = []
    seen = set()
    for rule in data:
        rule_id = rule["id"]
        pattern = rule["pattern"]
        scope = rule["scope"]
        enabled = rule["enabled"]

        if not isinstance(rule_id, str) or not rule_id or rule_id in seen:
            raise ValueError("Rule IDs must be unique nonempty strings")
        if not isinstance(pattern, str) or not pattern:
            raise ValueError(f"Invalid pattern: {rule_id}")
        if scope not in {"all", "path"} or not isinstance(enabled, bool):
            raise ValueError(f"Invalid scope or enabled flag: {rule_id}")

        seen.add(rule_id)
        regex = re.compile(pattern, re.IGNORECASE)
        if enabled:
            compiled.append((rule_id, scope, regex))

    if not compiled:
        raise ValueError("At least one rule must be enabled")
    return compiled


RULES = load_rules()


def inspect_text(text, location="field"):
    for rule_id, scope, pattern in RULES:
        if scope == "path" and location != "path":
            continue
        if pattern.search(text):
            return rule_id
    return None


def inspect_url(path, query_params):
    result = inspect_text(path, location="path")
    if result:
        return result

    for name, value in query_params:
        result = inspect_text(name) or inspect_text(value)
        if result:
            return result
    return None


def inspect_json(data):
    """Walk nested objects/lists without recursive Python calls."""
    pending = [data]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            result = inspect_text(item)
            if result:
                return result
        elif isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return None


def inspect_body(body, content_type):
    if not body:
        return None

    media_type = content_type.split(";")[0].strip().lower()

    if media_type == "application/json" or media_type.endswith("+json"):
        return inspect_json(json.loads(body))

    if media_type == "application/x-www-form-urlencoded":
        fields = parse_qsl(
            body.decode("utf-8"),
            keep_blank_values=True,
            errors="strict",
            max_num_fields=1000,
        )
        return inspect_url("", fields)

    if media_type == "text/plain":
        return inspect_text(body.decode("utf-8"))

    # Multipart and other formats are not inspected by this prototype.
    return None
