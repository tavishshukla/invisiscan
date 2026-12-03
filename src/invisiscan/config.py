"""Strict JSON configuration loading for InvisiScan."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .registry import RULE_MODULES, RULE_REGISTRY

MAX_CONFIG_BYTES = 64 * 1024
MAX_ALLOWLIST_VALUES = 1000
MAX_CUSTOM_LITERALS = 100
MAX_FILE_TYPES = 100
_VALID_SEVERITIES = {"HIGH", "MEDIUM", "LOW"}
_VALID_ENGINES = {"invisiscan", "combined"}
_BUILTIN_RULE_IDS = RULE_REGISTRY.keys()
_CUSTOM_ID = re.compile(r"custom_[a-z0-9_]{1,48}\Z")
_FILE_TYPE = re.compile(r"(?:\.[a-z0-9][a-z0-9_.+-]{0,15}|[a-z0-9][a-z0-9_.+-]{0,31})\Z")


class ConfigurationError(ValueError):
    """Raised when a user configuration is invalid or unsafe to load."""


def _metadata_string(value: Any, field: str, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise ConfigurationError(f"Custom rule field {field!r} is invalid.")
    return value


def validate_config(raw: Any) -> dict[str, object]:
    """Validate all configuration values before the scanner consumes them."""
    if not isinstance(raw, dict):
        raise ConfigurationError("Configuration root must be a JSON object.")
    unknown_root = set(raw) - {"rules", "modules", "allowlist", "custom_literals", "file_types", "engine"}
    if unknown_root:
        raise ConfigurationError("Configuration contains unsupported top-level keys.")

    engine = raw.get("engine")
    if engine is not None and (not isinstance(engine, str) or engine not in _VALID_ENGINES):
        raise ConfigurationError("'engine' must be 'invisiscan' or 'combined'.")

    modules = raw.get("modules", {})
    if (
        not isinstance(modules, dict)
        or set(modules) - RULE_MODULES.keys()
        or any(not isinstance(enabled, bool) for enabled in modules.values())
    ):
        raise ConfigurationError("'modules' must map known categories to true or false.")

    rules = raw.get("rules", {})
    if not isinstance(rules, dict):
        raise ConfigurationError("'rules' must be a JSON object.")
    normalized_rules: dict[str, dict[str, object]] = {}
    for rule_id, override in rules.items():
        if not isinstance(rule_id, str) or rule_id not in _BUILTIN_RULE_IDS:
            raise ConfigurationError("Configuration contains an unknown built-in rule id.")
        if not isinstance(override, dict) or set(override) - {"enabled", "severity"}:
            raise ConfigurationError(f"Invalid settings for rule {rule_id!r}.")
        normalized: dict[str, object] = {}
        if "enabled" in override:
            if not isinstance(override["enabled"], bool):
                raise ConfigurationError(f"'enabled' for {rule_id!r} must be true or false.")
            normalized["enabled"] = override["enabled"]
        if "severity" in override:
            severity = override["severity"]
            if not isinstance(severity, str) or severity not in _VALID_SEVERITIES:
                raise ConfigurationError(f"Invalid severity for rule {rule_id!r}.")
            normalized["severity"] = severity
        normalized_rules[rule_id] = normalized

    allowlist = raw.get("allowlist", {})
    if not isinstance(allowlist, dict) or set(allowlist) - {"exact_values"}:
        raise ConfigurationError("'allowlist' must contain only 'exact_values'.")
    exact_values = allowlist.get("exact_values", [])
    if (
        not isinstance(exact_values, list)
        or len(exact_values) > MAX_ALLOWLIST_VALUES
        or any(not isinstance(value, str) or not value or len(value) > 256 for value in exact_values)
    ):
        raise ConfigurationError("'allowlist.exact_values' must be a list of up to 1000 non-empty strings (max 256 characters each).")

    file_types = raw.get("file_types")
    normalized_file_types: list[str] | None = None
    if file_types is not None:
        if not isinstance(file_types, list) or len(file_types) > MAX_FILE_TYPES:
            raise ConfigurationError("'file_types' must be a list of at most 100 extensions or exact filenames.")
        normalized_file_types = []
        for entry in file_types:
            if not isinstance(entry, str):
                raise ConfigurationError("Each file_types entry must be a string.")
            normalized = entry.lower()
            if not _FILE_TYPE.fullmatch(normalized):
                raise ConfigurationError("File types must be extensions such as .py or simple filenames such as dockerfile.")
            if normalized not in normalized_file_types:
                normalized_file_types.append(normalized)

    custom = raw.get("custom_literals", [])
    if not isinstance(custom, list) or len(custom) > MAX_CUSTOM_LITERALS:
        raise ConfigurationError("'custom_literals' must be a list of at most 100 entries.")
    normalized_custom: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    for item in custom:
        required = {"id", "title", "category", "severity", "explanation", "value"}
        optional = {"remediation"}
        if not isinstance(item, dict) or required - set(item) or set(item) - (required | optional):
            raise ConfigurationError("Each custom literal must define id, title, category, severity, explanation, and value.")
        rule_id = item["id"]
        if (
            not isinstance(rule_id, str) or not _CUSTOM_ID.fullmatch(rule_id)
            or rule_id in seen_ids or rule_id in _BUILTIN_RULE_IDS
        ):
            raise ConfigurationError("Custom rule ids must be unique and use the custom_lowercase_name format.")
        seen_ids.add(rule_id)
        title = _metadata_string(item["title"], "title", 100)
        category = _metadata_string(item["category"], "category", 40)
        explanation = _metadata_string(item["explanation"], "explanation", 300)
        value = item["value"]
        if not isinstance(value, str) or not value or len(value) > 1024 or "\x00" in value:
            raise ConfigurationError("Custom rule field 'value' is invalid.")
        severity = item["severity"]
        if not isinstance(severity, str) or severity not in _VALID_SEVERITIES:
            raise ConfigurationError(f"Custom rule {rule_id!r} has an invalid severity.")
        remediation = _metadata_string(
            item.get("remediation", "Remove this value or replace it with a safe example."),
            "remediation",
            300,
        )
        normalized_custom.append({
            "id": rule_id, "title": title, "category": category,
            "severity": severity, "explanation": explanation,
            "value": value, "remediation": remediation,
        })

    return {
        "engine": engine,
        "rules": normalized_rules,
        "modules": dict(modules),
        "allowlist": {"exact_values": list(exact_values)},
        "custom_literals": normalized_custom,
        "file_types": normalized_file_types,
    }


def load_config(path: str | Path) -> dict[str, object]:
    """Read a small UTF-8 config file and reject unsupported options."""
    config_path = Path(path)
    try:
        with config_path.open("rb") as handle:
            raw_bytes = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as error:
        raise ConfigurationError("Could not read the configuration file.") from error
    if len(raw_bytes) > MAX_CONFIG_BYTES:
        raise ConfigurationError("Configuration file exceeds the 64 KiB size limit.")
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ConfigurationError("Configuration must be valid UTF-8 JSON.") from error
    return validate_config(parsed)
