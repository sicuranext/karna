"""Karna's per-service configuration as the console reads and writes it:
defaults, field validation and normalisation, rules, overrides and the
content tags that protect edits from concurrent changes."""
from __future__ import annotations

import hashlib
import json
import re

from .errors import ConsoleError

# ---- static facts the engine carries (not exposed live) ----
CRS_FIX_IMPACT = {
    "pruned": 95, "bridged": 6,
    "buckets": [
        {"name": "Protocol well-formedness (Kong/nginx already enforce)", "count": 38},
        {"name": "Host / Connection semantics (Kong owns routing)", "count": 22},
        {"name": "Browser-nicety, FP-prone on API clients", "count": 18},
        {"name": "Config-as-rule (schema gates are authoritative)", "count": 17},
    ],
}


DEFAULT_RULESETS = {
    "method_enforcement": True, "scanner_detection": True, "protocol_enforcement": False,
    "protocol_attack": True, "multipart_attack": True, "lfi": True, "rfi": True, "rce": True,
    "php": True, "generic": True, "xss": True, "sqli": True, "session_fixation": True, "java": True,
}


def count_json_array(arr) -> int:
    return len(arr) if isinstance(arr, list) else 0


SERVICE_CONFIG_DEFAULTS = {
    "set_karna_headers": False,
    "local_rules_enabled": True,
    "mcp_enabled": False,
    "mcp_routes": [],
    "mcp_detection_heuristic": False,
    "mcp_protocol_versions_allowed": ["2025-11-25", "2025-06-18", "2025-03-26"],
    "mcp_block_legacy_sse_transport": False,
    "mcp_origin_check_enabled": True,
    "mcp_origins_allowed": [],
    "mcp_max_event_size_bytes": 1048576,
    "mcp_max_stream_buffer_bytes": 8388608,
    "mcp_redact_session_id_in_audit": True,
    "mcp_redact_authorization_in_audit": True,
    "ignore_from_local_ips": False,
    "check_invalid_chars_in_path": False,
    "limit_invalid_chars_in_path": 1,
    "check_special_chars_in_path": True,
    "limit_special_chars_in_path": 3,
    "request_methods_allowed": ["GET", "HEAD", "PUT", "POST", "DELETE", "OPTIONS", "PATCH", "PROPFIND"],
    "request_headers_denied": ["content-encoding", "proxy", "lock-token", "content-range", "if"],
    "total_arg_value_length": 64000,
    "restricted_extensions": [],
    "request_content_type_charset_allowed": ["utf-8", "iso-8859-1", "iso-8859-15", "windows-1252"],
    "request_content_type_allowed": [
        "application/x-www-form-urlencoded", "multipart/form-data", "multipart/related",
        "text/xml", "application/xml", "application/soap+xml", "application/json",
        "application/cloudevents+json", "application/cloudevents-batch+json",
    ],
    "request_content_type_enforce": True,
    "limit_arg_name_length": 100,
    "limit_arg_value_length": 400,
    "limit_arg_num": 255,
    "inspection_table_convert": [],
    "validate_utf8_encoding": True,
    "try_bas64decode_if_possible": False,
    "crs_plugins_path": "/opt/coreruleset-plugins/",
    "default_block_response_body": None,
    "default_block_response_headers": {},
    "default_ratelimit_response_body": None,
    "default_ratelimit_response_headers": {},
    "default_50x_response_body": None,
    "default_50x_response_headers": {},
    "auditlog_enabled": True,
    "auditlog_path": "/usr/local/openresty/nginx/logs",
    "auditlog_format": "v2",
    "auditlog_only_on_match": False,
    "auditlog_modsec": False,
    "auditlog_error_log_on_match": False,
    "redis_host": "localhost",
    "redis_port": 6379,
    "redis_inspect_enabled": False,
    "redis_database": 0,
    "redis_timeout_ms": 50,
    "redis_keepalive_pool_size": 64,
    "redis_keepalive_idle_ms": 60000,
    "redis_on_error": "skip",
    "private_debug": False,
}


def public_service_config(cfg: dict) -> dict:
    """Return every service-scoped schema option except rule payloads and secrets."""
    out = {}
    for field, default in SERVICE_CONFIG_DEFAULTS.items():
        value = cfg.get(field, default)
        # Avoid leaking mutable defaults into the cached dashboard payload.
        if isinstance(value, list):
            value = list(value)
        elif isinstance(value, dict):
            value = dict(value)
        out[field] = value
    out["redis_password_configured"] = bool(cfg.get("redis_password"))
    return out


_RULESET_KEYS = set(DEFAULT_RULESETS.keys())


_SERVICE_BOOLEAN_FIELDS = {
    "engine_blocking_mode", "coreruleset_enabled", "engine_fast_path",
    "engine_re2_scan", "engine_ac_pm", "engine_re2_match",
    "set_karna_headers", "local_rules_enabled", "mcp_enabled",
    "mcp_detection_heuristic", "mcp_block_legacy_sse_transport",
    "mcp_origin_check_enabled", "mcp_redact_session_id_in_audit",
    "mcp_redact_authorization_in_audit", "ignore_from_local_ips",
    "check_invalid_chars_in_path", "check_special_chars_in_path",
    "request_content_type_enforce", "validate_utf8_encoding",
    "try_bas64decode_if_possible", "auditlog_enabled",
    "auditlog_only_on_match", "auditlog_modsec",
    "auditlog_error_log_on_match", "redis_inspect_enabled", "private_debug",
}


_SERVICE_ARRAY_FIELDS = {
    "mcp_routes", "mcp_protocol_versions_allowed", "mcp_origins_allowed",
    "request_methods_allowed", "request_headers_denied", "restricted_extensions",
    "request_content_type_charset_allowed", "request_content_type_allowed",
    "inspection_table_convert",
}


_SERVICE_HEADER_MAP_FIELDS = {
    "default_block_response_headers", "default_ratelimit_response_headers",
    "default_50x_response_headers",
}


_SERVICE_OPTIONAL_TEXT_FIELDS = {
    "default_block_response_body", "default_ratelimit_response_body",
    "default_50x_response_body",
}


_SERVICE_REQUIRED_TEXT_FIELDS = {"crs_plugins_path", "auditlog_path", "redis_host"}


_SERVICE_ENUM_FIELDS = {
    "auditlog_format": {"v1", "v2"},
    "redis_on_error": {"skip", "fail_open", "fail_closed"},
}


_SERVICE_NUMBER_RANGES = {
    "mcp_max_event_size_bytes": (1, 67108864),
    "mcp_max_stream_buffer_bytes": (1, 268435456),
    "limit_invalid_chars_in_path": (0, 1000000),
    "limit_special_chars_in_path": (0, 1000000),
    "total_arg_value_length": (0, 2147483647),
    "limit_arg_name_length": (0, 2147483647),
    "limit_arg_value_length": (0, 2147483647),
    "limit_arg_num": (0, 2147483647),
    "redis_port": (1, 65535),
    "redis_database": (0, 65535),
    "redis_timeout_ms": (1, 60000),
    "redis_keepalive_pool_size": (1, 4096),
    "redis_keepalive_idle_ms": (0, 3600000),
}


SERVICE_FIELDS = (
    _SERVICE_BOOLEAN_FIELDS | _SERVICE_ARRAY_FIELDS | _SERVICE_HEADER_MAP_FIELDS |
    _SERVICE_OPTIONAL_TEXT_FIELDS | _SERVICE_REQUIRED_TEXT_FIELDS |
    set(_SERVICE_ENUM_FIELDS) | set(_SERVICE_NUMBER_RANGES) |
    {"paranoia_level", "coreruleset_rulesets", "crs_plugins_enabled", "redis_password"}
)


_NULLABLE_SERVICE_FIELDS = _SERVICE_OPTIONAL_TEXT_FIELDS | {"redis_password"}


_PATH_FIELDS = {"crs_plugins_path", "auditlog_path"}


_MAX_ARRAY_ITEMS = 256


_MAX_ARRAY_ITEM_LENGTH = 1024


_MAX_RESPONSE_BODY_BYTES = 262144


_MAX_HEADER_COUNT = 64


_MAX_HEADER_NAME_LENGTH = 128


_MAX_HEADER_VALUE_LENGTH = 4096


_MAX_SECRET_LENGTH = 4096


_SAFE_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


_REDIS_HOST_RE = re.compile(r"^[^\s/@?#\x00]{1,253}$")


_ABSOLUTE_PATH_RE = re.compile(r"^/[^\x00]*$")


_SERVICE_RULE_FIELDS = {
    "custom_secrules", "rules_request", "rule_action_overrides", "rule_response_overrides",
}


_CRS_PLUGIN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


_MAX_CRS_PLUGINS = 32


def normalize_crs_plugins_enabled(value) -> list[str]:
    if not isinstance(value, list) or len(value) > _MAX_CRS_PLUGINS:
        raise ConsoleError(
            status_code=422,
            detail=f"crs_plugins_enabled must be an array with at most {_MAX_CRS_PLUGINS} entries",
        )
    if any(not isinstance(name, str) or not _CRS_PLUGIN_NAME_RE.fullmatch(name) or name in (".", "..")
           for name in value):
        raise ConsoleError(status_code=422, detail="crs_plugins_enabled contains an invalid plugin name")
    return sorted(set(value))


def _normalize_service_array(field: str, value) -> list[str]:
    if not isinstance(value, list) or len(value) > _MAX_ARRAY_ITEMS:
        raise ConsoleError(
            status_code=422,
            detail=f"{field} must be an array with at most {_MAX_ARRAY_ITEMS} entries",
        )
    if any(not isinstance(item, str) or not item.strip() or
           any(char in item for char in ("\x00", "\r", "\n")) or
           len(item.encode("utf-8")) > _MAX_ARRAY_ITEM_LENGTH
           for item in value):
        raise ConsoleError(status_code=422, detail=f"{field} contains an invalid value")
    return list(dict.fromkeys(item.strip() for item in value))


def _normalize_header_map(field: str, value) -> dict[str, str]:
    if not isinstance(value, dict) or len(value) > _MAX_HEADER_COUNT:
        raise ConsoleError(status_code=422, detail=f"{field} must be an object with at most {_MAX_HEADER_COUNT} headers")
    out = {}
    for name, header_value in value.items():
        if (not isinstance(name, str) or len(name) > _MAX_HEADER_NAME_LENGTH or
                not _SAFE_HEADER_NAME_RE.fullmatch(name)):
            raise ConsoleError(status_code=422, detail=f"{field} contains an invalid header name")
        if (not isinstance(header_value, str) or any(char in header_value for char in ("\x00", "\r", "\n")) or
                len(header_value.encode("utf-8")) > _MAX_HEADER_VALUE_LENGTH):
            raise ConsoleError(status_code=422, detail=f"{field} contains an invalid header value")
        out[name.lower()] = header_value
    return out


def _normalize_service_path(field: str, value: str) -> str:
    if len(value.encode("utf-8")) > 4096 or not _ABSOLUTE_PATH_RE.fullmatch(value):
        raise ConsoleError(status_code=422, detail=f"{field} must be an absolute filesystem path")
    if any(part == ".." for part in value.split("/")):
        raise ConsoleError(status_code=422, detail=f"{field} cannot contain parent-directory segments")
    normalized = re.sub(r"/+", "/", value)
    if field == "crs_plugins_path" and not normalized.endswith("/"):
        normalized += "/"
    return normalized


def normalize_service_changes(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ConsoleError(status_code=422, detail="Karna configuration must be an object")
    unsupported = set(payload) - SERVICE_FIELDS
    if unsupported:
        hint = ""
        if unsupported & _SERVICE_RULE_FIELDS:
            hint = " Rule payloads are managed by the Rules API."
        raise ConsoleError(
            status_code=422,
            detail=f"Unsupported Karna configuration fields: {', '.join(sorted(unsupported))}.{hint}",
        )

    changes = {}
    for field, value in payload.items():
        if field in _NULLABLE_SERVICE_FIELDS and value is None:
            changes[field] = None
        elif field in _SERVICE_BOOLEAN_FIELDS:
            if not isinstance(value, bool):
                raise ConsoleError(status_code=422, detail=f"{field} must be a boolean")
            changes[field] = value
        elif field in _SERVICE_ARRAY_FIELDS:
            changes[field] = _normalize_service_array(field, value)
        elif field in _SERVICE_HEADER_MAP_FIELDS:
            changes[field] = _normalize_header_map(field, value)
        elif field in _SERVICE_OPTIONAL_TEXT_FIELDS:
            if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_RESPONSE_BODY_BYTES:
                raise ConsoleError(status_code=422, detail=f"{field} must be a string up to {_MAX_RESPONSE_BODY_BYTES} bytes")
            changes[field] = value
        elif field in _SERVICE_REQUIRED_TEXT_FIELDS:
            if not isinstance(value, str) or not value.strip():
                raise ConsoleError(status_code=422, detail=f"{field} must be a non-empty string")
            value = value.strip()
            if field in _PATH_FIELDS:
                value = _normalize_service_path(field, value)
            elif field == "redis_host" and not _REDIS_HOST_RE.fullmatch(value):
                raise ConsoleError(status_code=422, detail="redis_host must be a hostname or IP address")
            changes[field] = value
        elif field in _SERVICE_ENUM_FIELDS:
            if value not in _SERVICE_ENUM_FIELDS[field]:
                allowed = ", ".join(sorted(_SERVICE_ENUM_FIELDS[field]))
                raise ConsoleError(status_code=422, detail=f"{field} must be one of: {allowed}")
            changes[field] = value
        elif field in _SERVICE_NUMBER_RANGES:
            if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
                raise ConsoleError(status_code=422, detail=f"{field} must be an integer")
            try:
                number = int(value)
            except (TypeError, ValueError):
                raise ConsoleError(status_code=422, detail=f"{field} must be an integer")
            minimum, maximum = _SERVICE_NUMBER_RANGES[field]
            if number < minimum or number > maximum:
                raise ConsoleError(status_code=422, detail=f"{field} must be between {minimum} and {maximum}")
            changes[field] = number
        elif field == "paranoia_level":
            if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
                raise ConsoleError(status_code=422, detail="paranoia_level must be an integer 1-4")
            try:
                level = int(value)
            except (TypeError, ValueError):
                raise ConsoleError(status_code=422, detail="paranoia_level must be an integer 1-4")
            if level < 1 or level > 4:
                raise ConsoleError(status_code=422, detail="paranoia_level must be 1-4")
            changes[field] = level
        elif field == "coreruleset_rulesets":
            if (not isinstance(value, dict) or
                    any(key not in _RULESET_KEYS or not isinstance(enabled, bool)
                        for key, enabled in value.items())):
                raise ConsoleError(status_code=422, detail="coreruleset_rulesets must map known categories to booleans")
            changes[field] = value
        elif field == "crs_plugins_enabled":
            changes[field] = normalize_crs_plugins_enabled(value)
        elif field == "redis_password":
            if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_SECRET_LENGTH:
                raise ConsoleError(status_code=422, detail=f"redis_password must be a string up to {_MAX_SECRET_LENGTH} bytes")
            changes[field] = value
    return changes


def audit_safe_config(values: dict) -> dict:
    return {
        key: ({"configured": bool(value)} if key == "redis_password" else value)
        for key, value in values.items()
    }


# rule_action_overrides / rule_response_overrides (selector-based virtual patching)
OVERRIDE_FIELD = {"action": "rule_action_overrides", "response": "rule_response_overrides"}


def override_entry(kind, payload):
    sel = payload.get("selector")
    if not isinstance(sel, dict):
        raise ConsoleError(status_code=422, detail="selector must be an object")
    positive = any(sel.get(k) for k in ("ids", "id_ranges", "tags")) or sel.get("any") is True
    if not positive:
        raise ConsoleError(status_code=422, detail="selector needs ids, id_ranges, tags, or any:true")
    if kind == "action":
        act = payload.get("action")
        if not isinstance(act, dict) or act.get("type") not in ("fix", "passthrough", "block"):
            raise ConsoleError(status_code=422, detail="action.type must be fix, passthrough, or block")
        return {"selector": sel, "action": act}
    resp = payload.get("response")
    if not isinstance(resp, dict) or not resp:
        raise ConsoleError(status_code=422, detail="response must be a non-empty object")
    if "status_code" in resp:
        try:
            resp["status_code"] = int(resp["status_code"])
        except (TypeError, ValueError):
            raise ConsoleError(status_code=422, detail="response.status_code must be an integer")
    return {"selector": sel, "response": resp}


def etag(raw) -> str:
    """Content tag of one stored override / rule entry, as Kong keeps it."""
    return hashlib.sha256(str(raw).encode("utf-8")).hexdigest()[:16]


def check_entry(arr: list, index: int, expected: str | None, what: str) -> None:
    """Edit and delete address entries by position in a config array; the
    content tag makes sure the entry is still the one the operator saw, so a
    concurrent change cannot make us replace or delete a different one."""
    if index < 0 or index >= len(arr):
        raise ConsoleError(status_code=404, detail=f"{what} index out of range")
    if not expected:
        raise ConsoleError(status_code=428, detail=f"Missing the {what}'s content tag; reload and try again.")
    if etag(arr[index]) != expected:
        raise ConsoleError(status_code=409, detail=f"This {what} changed since the page loaded; reload and try again.")


def clip(value, limit: int = 8192) -> str:
    text = value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))
    return text if len(text) <= limit else text[:limit] + "…"


# ---- rules: rules_request (native Karna JSON) + custom_secrules (SecLang) ----
RULE_FIELD = {"native": "rules_request", "seclang": "custom_secrules"}


def serialize_rule(kind, rule):
    if kind == "native":
        if not isinstance(rule, dict):
            raise ConsoleError(status_code=422, detail="Native rule must be a JSON object.")
        if not rule.get("id"):
            raise ConsoleError(status_code=422, detail="Rule needs an id.")
        if not isinstance(rule.get("conditions"), list) or not rule["conditions"]:
            raise ConsoleError(status_code=422, detail="Rule needs at least one condition.")
        action = rule.get("action")
        controls = rule.get("rule_control")
        if action is not None and not isinstance(action, dict):
            raise ConsoleError(status_code=422, detail="Rule action must be a JSON object.")
        if controls is not None and not isinstance(controls, list):
            raise ConsoleError(status_code=422, detail="Rule controls must be a JSON array.")
        if isinstance(controls, list) and any(not isinstance(control, dict) for control in controls):
            raise ConsoleError(status_code=422, detail="Every rule control must be a JSON object.")
        if not action and not controls:
            raise ConsoleError(status_code=422, detail="Rule needs an action or at least one rule control.")
        return json.dumps(rule, separators=(",", ":"))
    s = (rule if isinstance(rule, str) else "").strip()
    if not s:
        raise ConsoleError(status_code=422, detail="SecLang rule is empty.")
    if not s.startswith("Sec"):
        raise ConsoleError(status_code=422, detail="SecLang rule must start with a Sec* directive (e.g. SecRule).")
    return s


def rule_label(kind, entry):
    if kind == "native":
        try:
            return str(json.loads(entry).get("id", "?"))
        except ValueError:
            return "?"
    return entry.split('"', 2)[0][:60]
