import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Detection:
    rule_id: str
    name: str
    description: str
    severity: str


class DetectionEngine:
    def __init__(self, rules_path: str):
        self.rules_path = Path(rules_path)
        self.rules: list[dict[str, Any]] = []
        self.reload()

    def reload(self) -> int:
        if not self.rules_path.exists():
            raise FileNotFoundError(self.rules_path)
        loaded = yaml.safe_load(self.rules_path.read_text(encoding="utf-8")) or {}
        rules = loaded.get("rules", [])
        if not rules or not any(r.get("enabled", True) for r in rules):
            raise ValueError("At least one enabled rule is required")
        seen = set()
        for rule in rules:
            if rule.get("id") in seen or rule.get("severity") not in {
                "info",
                "low",
                "medium",
                "high",
                "critical",
            }:
                raise ValueError("Duplicate rule ID or invalid severity")
            seen.add(rule.get("id"))
            allowed = {"event_type", "equals", "contains_any", "one_of", "remote_shell_pipe"}
            match = rule.get("match", {})
            if (
                not isinstance(match, dict)
                or set(match) - allowed
                or "event_type" not in match
                or len(match) < 2
            ):
                raise ValueError("Invalid rule predicate")
            for key in ("id", "name", "severity", "match"):
                if key not in rule:
                    raise ValueError(f"Rule missing '{key}': {rule}")
        self.rules = rules
        return len(rules)

    def evaluate(self, event: dict[str, Any]) -> list[Detection]:
        hits = []
        for rule in self.rules:
            if not rule.get("enabled", True):
                continue
            match = rule["match"]
            if match.get("event_type") != event.get("event_type"):
                continue
            if self._matches(event.get("fields", {}), match):
                hits.append(
                    Detection(
                        rule["id"], rule["name"], rule.get("description", ""), rule["severity"]
                    )
                )
        return hits

    @staticmethod
    def _matches(fields: dict[str, Any], match: dict[str, Any]) -> bool:
        contains_any = match.get("contains_any", {})
        equals = match.get("equals", {})
        one_of = match.get("one_of", {})
        for key, choices in one_of.items():
            if str(fields.get(key, "")).casefold() not in {str(c).casefold() for c in choices}:
                return False
        pipe = match.get("remote_shell_pipe", False)
        if pipe and not re.search(
            r"\b(?:curl|wget)\b[^|\n;]*https?://[^|\n;]*\|\s*(?:/bin/)?(?:bash|sh)\b",
            str(fields.get("command_line", "")),
            re.I,
        ):
            return False
        if not contains_any and not equals and not one_of and not pipe:
            return False
        for name, patterns in contains_any.items():
            value = str(fields.get(name, "")).lower()
            if not any(str(p).lower() in value for p in patterns):
                return False
        for name, expected in equals.items():
            if fields.get(name) != expected:
                return False
        return True
