"""Built-in rule metadata shared by the CLI and the VS Code extension."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib.resources import files
from types import MappingProxyType


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    category: str
    severity: str
    explanation: str
    pattern: re.Pattern[str]
    secret_group: str | int | list[int] = 0
    remediation: str = "Review the value and replace it with a safe placeholder before sharing."
    confidence: str = "MEDIUM"


def _load_rules() -> tuple[Rule, ...]:
    entries = json.loads(files("invisiscan").joinpath("rules.json").read_text(encoding="utf-8"))
    rules = []
    for entry in entries:
        flags = re.IGNORECASE if entry.pop("ignore_case") else 0
        entry["pattern"] = re.compile(entry["pattern"], flags)
        rules.append(Rule(**entry))
    return tuple(rules)


RULES = _load_rules()
RULE_REGISTRY = MappingProxyType({rule.rule_id: rule for rule in RULES})
RULE_MODULES = MappingProxyType({
    category: tuple(rule for rule in RULES if rule.category == category)
    for category in dict.fromkeys(rule.category for rule in RULES)
})
