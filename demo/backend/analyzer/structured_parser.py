import json
import math

import yaml
from yaml.tokens import AliasToken, AnchorToken, TagToken

from .manifest_parser import ManifestError, StrictLoader

MAX_SIZE = 65536
MAX_DEPTH = 32


def validate_input(text):
    if not isinstance(text, str):
        raise ManifestError("Manifest must contain text")

    if len(text.encode("utf-8")) > MAX_SIZE:
        raise ManifestError("Manifest exceeds size limit")


def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ManifestError("Duplicate JSON key")

        result[key] = value

    return result


def reject_constant(value):
    raise ManifestError("Invalid JSON constant")


def validate_structure(value, depth=0):
    if depth > MAX_DEPTH:
        raise ManifestError("Manifest nesting exceeds limit")

    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ManifestError("Invalid mapping key")

            validate_structure(item, depth + 1)

    elif isinstance(value, list):
        for item in value:
            validate_structure(item, depth + 1)

    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ManifestError("Invalid numeric value")

    elif value is not None and not isinstance(
        value, (str, int, bool)
    ):
        raise ManifestError("Unsupported value type")


def parse_mcp_json(text):
    validate_input(text)

    try:
        data = json.loads(
            text,
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant
        )

        validate_structure(data)

    except (ValueError, RecursionError) as exc:
        raise ManifestError("Invalid MCP JSON") from exc

    if not isinstance(data, dict):
        raise ManifestError("Expected JSON object")

    servers = data.get("mcpServers")

    if not isinstance(servers, dict) or not servers:
        raise ManifestError("Missing MCP server configuration")

    for name, config in servers.items():
        if not name.strip() or not isinstance(config, dict):
            raise ManifestError("Invalid MCP server entry")

    return {
        "format": "mcp_json",
        "servers": sorted(servers),
        "server_count": len(servers),
        "execution_enabled": False
    }


def parse_openclaw_yaml(text):
    validate_input(text)

    try:
        for token in yaml.scan(text):
            if isinstance(token, (AliasToken, AnchorToken, TagToken)):
                raise ManifestError("Unsafe YAML feature")

        data = yaml.load(text, Loader=StrictLoader)
        validate_structure(data)

    except (yaml.YAMLError, RecursionError) as exc:
        raise ManifestError("Invalid YAML manifest") from exc

    if not isinstance(data, dict) or not data:
        raise ManifestError("Expected nonempty YAML mapping")

    return {
        "format": "openclaw_yaml",
        "declared_fields": sorted(data),
        "execution_enabled": False
    }
