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
               self.rules = []
               return 0
          loaded = yaml.safe_load(self.rules_path.read_text(encoding="utf-8")) or {}
          rules = loaded.get("rules", [])
          for rule in rules:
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
                    hits.append(Detection(rule["id"], rule["name"], rule.get("description", ""), rule["severity"]))
          return hits
     @staticmethod
     def _matches(fields: dict[str, Any], match: dict[str, Any]) -> bool:
          contains_any = match.get("contains_any", {})
          equals = match.get("equals", {})
          if not contains_any and not equals:
               return False
          for name, patterns in contains_any.items():
               value = str(fields.get(name, "")).lower()
               if not any(str(p).lower() in value for p in patterns):
                    return False
          for name, expected in equals.items():
               if fields.get(name) != expected:
                    return False
          return True
