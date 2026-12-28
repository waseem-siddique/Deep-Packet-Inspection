import re
import threading
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, List

import yaml

from .signatures import SEVERITIES


class RuleEngine:
    """Load, validate, and evaluate custom YAML detection rules."""

    EXACT_FIELDS = {
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "command",
        "severity",
    }
    ALLOWED_FIELDS = EXACT_FIELDS | {
        "details",
        "payload",
        "payload_length",
        "dns_query_length",
    }
    ALLOWED_ACTIONS = {"log", "alert"}

    def __init__(self, rules_file: str = None):
        self._lock = threading.RLock()
        self._rules: List[Dict[str, Any]] = []
        if rules_file:
            self.load_rules(rules_file)
        else:
            default_rules = Path(__file__).parent / "custom_rules.yaml"
            if default_rules.exists():
                self.load_rules(str(default_rules))

    @property
    def rules(self) -> List[Dict[str, Any]]:
        with self._lock:
            return deepcopy(self._rules)

    @rules.setter
    def rules(self, value: List[Dict[str, Any]]):
        validated = self.validate_rules(value)
        with self._lock:
            self._rules = validated

    @classmethod
    def validate_rules(cls, rules: Any) -> List[Dict[str, Any]]:
        if not isinstance(rules, list):
            raise ValueError("Rules must be a list")
        validated = []
        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                raise ValueError("Rule %d must be an object" % index)
            normalized = deepcopy(rule)
            name = normalized.get("name", "Unknown")
            if not isinstance(name, str) or not name.strip():
                raise ValueError("Rule %d has an invalid name" % index)
            normalized["name"] = name.strip()
            message = normalized.get("message", "Rule matched")
            if not isinstance(message, str):
                raise ValueError("Rule %s has an invalid message" % normalized["name"])
            normalized["message"] = message
            conditions = normalized.get("conditions")
            if not isinstance(conditions, dict) or not conditions:
                raise ValueError("Rule %s must have conditions" % normalized["name"])
            for field, condition in conditions.items():
                if field not in cls.ALLOWED_FIELDS:
                    raise ValueError(
                        "Rule %s has unknown field %s" % (normalized["name"], field)
                    )
                cls._validate_condition(condition, normalized["name"], field)
            logic = str(normalized.get("logic", "AND")).upper()
            if logic not in {"AND", "OR"}:
                raise ValueError("Rule %s has invalid logic" % normalized["name"])
            normalized["logic"] = logic
            severity = str(normalized.get("severity", "INFO")).upper()
            if severity not in SEVERITIES:
                raise ValueError("Rule %s has invalid severity" % normalized["name"])
            normalized["severity"] = severity
            action = str(normalized.get("action", "log")).lower()
            if action not in cls.ALLOWED_ACTIONS:
                raise ValueError(
                    "Rule %s has unsupported action %s" % (normalized["name"], action)
                )
            normalized["action"] = action
            validated.append(normalized)
        return validated

    @staticmethod
    def _validate_condition(condition: Any, rule_name: str, field: str):
        if isinstance(condition, dict):
            if len(condition) != 1:
                raise ValueError(
                    "Rule %s condition %s must have one operator" % (rule_name, field)
                )
            operator, value = next(iter(condition.items()))
            if operator == "regex":
                if not isinstance(value, str):
                    raise ValueError("Regex condition must be a string")
                try:
                    re.compile(value)
                except re.error as exc:
                    raise ValueError(
                        "Invalid regex in rule %s: %s" % (rule_name, exc)
                    ) from exc
            elif operator in {"min", "max"}:
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise ValueError("Numeric condition must be a number")
            elif operator in {"min_length", "max_length"}:
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ValueError("Length condition must be a non-negative integer")
            elif operator in {"equals", "contains"}:
                if not isinstance(value, (str, int, float)) or isinstance(value, bool):
                    raise ValueError("Text condition must be a scalar value")
            else:
                raise ValueError("Unknown condition operator %s" % operator)
        elif isinstance(condition, bool) or not isinstance(
            condition, (str, int, float)
        ):
            raise ValueError("Rule %s condition %s is invalid" % (rule_name, field))

    def load_rules(self, rules_file: str):
        """Load and validate rules from a YAML file."""
        try:
            with open(rules_file, "r", encoding="utf-8") as handle:
                config = yaml.safe_load(handle) or {}
        except yaml.YAMLError as exc:
            raise ValueError("Invalid YAML in %s: %s" % (rules_file, exc)) from exc
        if not isinstance(config, dict):
            raise ValueError("Rules file must contain a mapping")
        self.rules = config.get("rules", [])
        return len(self._rules)

    def set_rules(self, rules: List[Dict[str, Any]]):
        """Validate and atomically replace the active rules."""
        validated = self.validate_rules(rules)
        with self._lock:
            self._rules = validated

    def evaluate(self, packet_info: Dict[str, Any]) -> List[Dict[str, str]]:
        alerts = []
        for rule in self.rules:
            if self._check_rule(rule, packet_info):
                alerts.append(
                    {
                        "rule": rule.get("name", "Unknown"),
                        "severity": rule.get("severity", "INFO"),
                        "action": rule.get("action", "log"),
                        "message": rule.get("message", "Rule matched"),
                    }
                )
        return alerts

    def _check_rule(self, rule: Dict, packet: Dict) -> bool:
        conditions = rule.get("conditions", {})
        if not conditions:
            return False
        results = [
            self._condition_matches(field, condition, packet.get(field, ""))
            for field, condition in conditions.items()
        ]
        if rule.get("logic", "AND") == "AND":
            return all(results)
        if rule.get("logic") == "OR":
            return any(results)
        return False

    @classmethod
    def _condition_matches(cls, field: str, condition: Any, actual: Any) -> bool:
        actual_text = "" if actual is None else str(actual)
        if isinstance(condition, dict):
            operator, expected = next(iter(condition.items()))
            if operator == "equals":
                return actual_text.strip().lower() == str(expected).strip().lower()
            if operator == "contains":
                return str(expected).lower() in actual_text.lower()
            if operator == "regex":
                return re.search(str(expected), actual_text, re.IGNORECASE) is not None
            if operator in {"min", "max"}:
                try:
                    number = float(actual_text)
                except (TypeError, ValueError):
                    return False
                return number >= expected if operator == "min" else number <= expected
            if operator in {"min_length", "max_length"}:
                length = len(actual_text)
                return (
                    length >= expected
                    if operator == "min_length"
                    else length <= expected
                )
            return False
        if field in cls.EXACT_FIELDS:
            return actual_text.strip().lower() == str(condition).strip().lower()
        return str(condition).lower() in actual_text.lower()

    def to_dict(self) -> Dict:
        return {"rules": self.rules}
