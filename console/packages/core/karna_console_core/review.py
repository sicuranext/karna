"""The server's own review of a proposed change: what it changes and what it
weakens, written from the operation itself and never by the model."""
from __future__ import annotations

import json
import re

from . import assistant_tools
from .errors import ConsoleError, ToolError
from .karna_config import SERVICE_FIELDS, normalize_service_changes


# ---- review of assistant proposals ----
# Written by the server from the operation itself, never by the model: the
# model's summary can be wrong or steered, the review cannot. Any risk listed
# here makes applying the proposal require the service name typed back.
WEAKER_WHEN_FALSE = {
    "engine_blocking_mode": "Turns blocking off: matches are only logged.",
    "coreruleset_enabled": "Turns the OWASP CoreRuleSet off.",
    "local_rules_enabled": "Turns the service's own rules off.",
    "auditlog_enabled": "Turns audit logging off.",
    "request_content_type_enforce": "Lets bodies with an unexpected Content-Type through uninspected.",
    "check_invalid_chars_in_path": "Turns off the invalid-characters-in-path gate.",
    "check_special_chars_in_path": "Turns off the special-characters-in-path gate.",
    "validate_utf8_encoding": "Turns off UTF-8 validation.",
    "mcp_enabled": "Turns MCP inspection off.",
    "mcp_origin_check_enabled": "Turns the MCP Origin check off.",
    "mcp_redact_session_id_in_audit": "Stops redacting the MCP session id in the audit log.",
    "mcp_redact_authorization_in_audit": "Stops redacting Authorization in the audit log.",
    "mcp_detection_heuristic": "Stops recognising MCP traffic outside the configured MCP routes.",
    "mcp_block_legacy_sse_transport": "Lets the legacy MCP SSE transport through.",
    "try_bas64decode_if_possible": "Stops decoding base64 values before inspection: encoded payloads go through.",
    "redis_inspect_enabled": "Stops reading Redis in rules: ban checks and other redis.* conditions stop matching.",
}


WEAKER_WHEN_TRUE = {
    "private_debug": "Sends rule internals to clients (private_debug).",
    "ignore_from_local_ips": "Skips inspection for requests from local addresses.",
    "set_karna_headers": "Adds Karna headers to responses, telling clients which rules matched.",
    "auditlog_only_on_match": "Logs only the requests that matched a rule.",
}


RISKY_ANY_CHANGE = {
    "paranoia_level": "Changes the paranoia level.",
    "coreruleset_rulesets": "Changes which CRS rule categories run.",
    "crs_plugins_enabled": "Changes which CRS exclusion plugins load.",
    "request_methods_allowed": "Changes the allowed HTTP methods.",
    "request_content_type_allowed": "Changes the allowed content types.",
    "request_content_type_charset_allowed": "Changes the allowed charsets.",
    "request_headers_denied": "Changes the denied request headers.",
    "restricted_extensions": "Changes the restricted file extensions.",
    "limit_arg_num": "Changes the argument-count limit.",
    "limit_invalid_chars_in_path": "Changes the invalid-characters-in-path limit.",
    "limit_special_chars_in_path": "Changes the special-characters-in-path limit.",
    "auditlog_path": "Changes where the audit log is written.",
    "crs_plugins_path": "Changes where CRS plugins are loaded from.",
    "redis_host": "Changes the Redis server Karna connects to.",
    "redis_port": "Changes the Redis server Karna connects to.",
    "redis_on_error": "Changes what Karna does when Redis fails.",
    "redis_database": "Changes the Redis database: counters and bans in the current one are no longer read.",
    "redis_timeout_ms": "Changes the Redis timeout: too low and every Redis call fails, which switches rate "
                        "limits and bans off.",
    "mcp_routes": "Changes which routes are inspected as MCP.",
    "mcp_origins_allowed": "Changes which Origins may call the MCP endpoints (the DNS-rebinding guard).",
    "mcp_protocol_versions_allowed": "Changes the allowed MCP protocol versions.",
    "mcp_max_event_size_bytes": "Changes the MCP stream limits.",
    "mcp_max_stream_buffer_bytes": "Changes the MCP stream limits.",
    "auditlog_format": "Changes the audit log format: a collector that expects the other one stops parsing it.",
    "auditlog_modsec": "Changes the audit log format: a collector that expects the other one stops parsing it.",
    "limit_arg_name_length": "Changes an argument length limit.",
    "limit_arg_value_length": "Changes an argument length limit.",
    "total_arg_value_length": "Changes an argument length limit.",
    "inspection_table_convert": "Changes how request values are decoded for inspection.",
}


# The only settings a change of which leaves protection as it is: the engine's
# no-regression speed-ups, Redis connection pooling, an extra error-log line.
# Every other field not listed above gets the generic risk.
NEUTRAL_FIELDS = {"engine_fast_path", "engine_re2_scan", "engine_ac_pm", "engine_re2_match",
                   "redis_keepalive_pool_size", "redis_keepalive_idle_ms", "auditlog_error_log_on_match"}


# Pages Karna serves on the protected site itself: whoever writes them writes
# content (HTML, scripts, redirects) on that site's origin.
RESPONSE_PAGE_FIELDS = {
    "default_block_response_body": "Changes the page Karna serves when it blocks a request.",
    "default_block_response_headers": "Changes the headers Karna sends when it blocks a request.",
    "default_ratelimit_response_body": "Changes the page Karna serves when it rate-limits a client.",
    "default_ratelimit_response_headers": "Changes the headers Karna sends when it rate-limits a client.",
    "default_50x_response_body": "Changes the page that replaces the upstream's 5xx errors.",
    "default_50x_response_headers": "Changes the headers sent in place of the upstream's 5xx errors.",
}


_SERVED_AS_WRITTEN = " Clients of the protected site receive it as written: read it below."


_WEAKENING_CONTROLS = ("engine_off", "detection_only", "remove_rule", "remove_rules_by_tag",
                       "remove_target_from_rule_by_id", "remove_target_rule_by_tag", "body_access_off")


_REVIEWED_RULE_ACTIONS = {"fixed_response", "fix_matched_parts", "rate_limit", "redis_incr_key", "redis_set",
                          "redis_sadd", "redis_del", "set_variable", "set_log_fields", "setvar", "log_only",
                          "mcp_event_action"}


# rx patterns that match any value: with them a condition holds for every request.
_MATCH_ALL_RX = {"", ".", ".*", ".+", "^", "$", "^.*", "^.*$", "^.+$", "(.*)", "[\\s\\S]*"}


def status_of(response: dict, default: int):
    try:
        return int(response.get("status_code", default))
    except (TypeError, ValueError):
        return default


def response_risks(response, default_status: int, what: str) -> list[str]:
    """Risks of a response Karna would serve: a non-error status (a 200 or a
    redirect where a block was), its own body, its own headers."""
    if not isinstance(response, dict):
        return []
    risks = []
    status = status_of(response, default_status)
    if status < 400:
        risks.append(f"{what} answers with status {status}, not an error: a blocked request looks like a "
                     "normal answer or a redirect.")
    if response.get("body") not in (None, ""):
        risks.append(f"{what} serves its own body." + _SERVED_AS_WRITTEN)
    if response.get("headers"):
        names = ", ".join(sorted(str(k) for k in response["headers"]))[:200] \
            if isinstance(response["headers"], dict) else "?"
        risks.append(f"{what} sets its own response headers ({names}).")
    return risks


def response_text(response: dict, default_status: int) -> str:
    out = [f"status {status_of(response, default_status)}"]
    if response.get("headers"):
        out.append("headers " + json.dumps(response["headers"], ensure_ascii=False))
    if response.get("body") not in (None, ""):
        out += ["", str(response["body"])]
    return "\n".join(out)


def matches_every_request(conditions) -> bool:
    for cond in conditions if isinstance(conditions, list) else []:
        if not isinstance(cond, dict) or cond.get("negated") is True:
            continue
        if cond.get("op") == "unconditionalMatch":
            return True
        if cond.get("op") == "rx" and cond.get("value") in _MATCH_ALL_RX:
            return True
    return False


def rule_review(rule: dict) -> tuple[list[str], list[dict]]:
    """(risks, content) of one native rule: what it switches off, what it
    answers to clients, what it writes outside its own match."""
    risks, content = [], []
    controls = json.dumps(rule.get("rule_control") or {})
    found = [c for c in _WEAKENING_CONTROLS if f'"{c}"' in controls]
    if found:
        risks.append("For matching requests the rule switches parts of the WAF off: " + ", ".join(found) + ".")
    action = rule.get("action") if isinstance(rule.get("action"), dict) else {}
    fixed = action.get("fixed_response")
    if isinstance(fixed, dict):
        found = response_risks(fixed, 403, "The rule's block response")
        risks += found
        if found:
            content.append({"label": "fixed_response", "text": clip_content(response_text(fixed, 403))})
    limited = (action.get("rate_limit") or {}).get("response") if isinstance(action.get("rate_limit"), dict) else None
    if isinstance(limited, dict):
        found = response_risks(limited, 429, "The rule's rate-limit response")
        risks += found
        if found:
            content.append({"label": "rate_limit response", "text": clip_content(response_text(limited, 429))})
    if "fix_matched_parts" in action:
        risks.append("Rewrites matching requests before they reach the upstream (fix_matched_parts).")
    variable = action.get("set_variable")
    if isinstance(variable, dict) and variable.get("type") == "shared":
        risks.append(f"Writes kong.ctx.shared.{variable.get('name')}: other Kong plugins can read it and "
                     "change what they do.")
    if "redis_del" in action:
        risks.append("Deletes a Redis key when it matches: this can lift bans or reset counters.")
    if "setvar" in action:
        risks.append("Sets transaction variables (setvar) that other rules read.")
    mcp = action.get("mcp_event_action")
    if isinstance(mcp, dict) and mcp.get("type") in ("replace", "terminate", "inject"):
        risks.append(f"Writes its own content into the MCP stream sent to clients ({mcp.get('type')}).")
        if mcp.get("data"):
            content.append({"label": "mcp_event_action data", "text": clip_content(str(mcp["data"]))})
    unknown = sorted(set(action) - _REVIEWED_RULE_ACTIONS)
    if unknown:
        risks.append("Uses an action the console does not review: " + ", ".join(unknown) + ".")
    if set(action) - {"log_only"} and matches_every_request(rule.get("conditions")):
        risks.append("Matches every request: what the rule does applies to all of the service's traffic.")
    return risks, content


def proposal_review(operation: dict) -> dict:
    """{"changes": [...], "risks": [...], "content"?: [...]} in plain words,
    derived from the operation. `content` carries the text a risk asks the
    user to read (a page body, a rule's response)."""
    changes, risks, content = [], [], []
    kind = operation.get("type")
    if kind == "update_config":
        for field, value in sorted((operation.get("changes") or {}).items()):
            changes.append(f"Set {field} to {json.dumps(value, ensure_ascii=False)[:200]}")
            if field in WEAKER_WHEN_FALSE or field in WEAKER_WHEN_TRUE:
                if value is False and field in WEAKER_WHEN_FALSE:
                    risks.append(WEAKER_WHEN_FALSE[field])
                elif value is True and field in WEAKER_WHEN_TRUE:
                    risks.append(WEAKER_WHEN_TRUE[field])
            elif field in RESPONSE_PAGE_FIELDS:
                risks.append(RESPONSE_PAGE_FIELDS[field] + _SERVED_AS_WRITTEN)
                text = value if isinstance(value, str) else json.dumps(value, indent=2, ensure_ascii=False)
                content.append({"label": field, "text": clip_content(text)})
            elif field in RISKY_ANY_CHANGE:
                if RISKY_ANY_CHANGE[field] not in risks:
                    risks.append(RISKY_ANY_CHANGE[field])
            elif field not in NEUTRAL_FIELDS:
                risks.append(f"Changes {field}: the console cannot tell whether this weakens protection.")
    elif kind == "add_override":
        entry = operation.get("entry") or {}
        kind_name = str(operation.get("kind"))
        changes.append(f"Add {'an' if kind_name[:1] in 'aeiou' else 'a'} {kind_name} override: "
                       f"{json.dumps(entry, ensure_ascii=False, separators=(',', ':'))[:300]}")
        action = (entry.get("action") or {}).get("type")
        if action == "passthrough":
            risks.append("Drops the terminal action of the selected rules (passthrough): they stop blocking.")
        response = entry.get("response")
        if isinstance(response, dict):
            found = response_risks(response, 403, "The overridden response")
            risks += found
            if found:
                content.append({"label": "response", "text": clip_content(response_text(response, 403))})
        if (entry.get("selector") or {}).get("any") is True:
            risks.append("Applies to every rule on the service.")
    elif kind == "add_rule":
        rule = operation.get("rule") or {}
        changes.append(f"Add native rule {rule.get('id', '?')}")
        risks, content = rule_review(rule)
    review = {"changes": changes, "risks": risks}
    if content:
        review["content"] = content
    return review


# ---- review of raw Admin API writes (kong_request) ----
# kong_request reaches everything the Admin API exposes, so this review starts
# from "risky": a write needs the confirmation text unless it is one of the few
# shapes known to leave protection as it is (tags only, or Karna settings that
# proposal_review clears). The named risks below only make the card say why.
_RULE_FIELD_LABEL = {
    "rules_request": "native rules",
    "custom_secrules": "SecLang rules",
    "rule_action_overrides": "action overrides",
    "rule_response_overrides": "response overrides",
}


_SECLANG_WEAKENING_RE = re.compile(
    r"ctl:\s*(?:ruleEngine\s*=\s*(?:off|detectiononly)|ruleRemove\w*|requestBodyAccess\s*=\s*off)", re.I)


_SECLANG_DENY_RE = re.compile(r"(?:^|[\",])\s*(?:deny|block)\s*(?:[\",]|$)", re.I)


_SECLANG_STATUS_RE = re.compile(r"status\s*:\s*(\d{3})", re.I)


_KARNA_SCOPE_FIELDS = ("protocols", "service", "route", "consumer")


_CODE_PLUGINS = {"pre-function", "post-function", "exit-transformer",
                 "aws-lambda", "azure-functions", "openwhisk"}


_TRAFFIC_FIELDS = {
    "services": {"host", "port", "path", "protocol", "url"},
    "routes": {"hosts", "paths", "methods", "protocols", "headers", "snis", "service", "sources", "destinations"},
    "upstreams": {"host_header"},
    "targets": {"target"},
}


_GENERIC_KONG_RISK = ("Changes Kong directly through the Admin API. The console cannot tell "
                      "whether this weakens protection: read the exact operation.")


_MAX_CONTENT_CHARS = 4000


def clip_content(text: str) -> str:
    return text if len(text) <= _MAX_CONTENT_CHARS else text[:_MAX_CONTENT_CHARS] + "\n… (truncated)"


def code_text(config) -> str:
    """A function plugin's config as the code it runs: each phase's chunks as
    plain text, everything else as JSON (redacted)."""
    if not isinstance(config, dict):
        return json.dumps(assistant_tools.redact(config), indent=2, ensure_ascii=False)
    out, rest = [], {}
    for key, value in config.items():
        if isinstance(value, list) and value and all(isinstance(v, str) for v in value):
            out += [f"-- {key}"] + value
        else:
            rest[key] = value
    if rest:
        out.append(json.dumps(assistant_tools.redact(rest), indent=2, ensure_ascii=False))
    return "\n".join(out)


def rule_field_review(field: str, value) -> tuple[list[str], str]:
    """Risks and display text for a new value of one of Karna's rule arrays."""
    label = _RULE_FIELD_LABEL[field]
    if not isinstance(value, list):
        return [f"Replaces the service's {label} with a non-list value."], json.dumps(value)
    entries = decode_json_strings(value)
    risks = [f"Replaces the service's {label} ({len(entries)} "
             f"entr{'y' if len(entries) == 1 else 'ies'}): entries not listed here are removed."]
    for entry in entries:
        if field == "custom_secrules":
            text = str(entry)
            found = sorted({m.group(0) for m in _SECLANG_WEAKENING_RE.finditer(text)})
            if found:
                risks.append("A SecLang rule switches parts of the WAF off: " + ", ".join(found) + ".")
            if _SECLANG_DENY_RE.search(text):
                status = _SECLANG_STATUS_RE.search(text)
                if status and int(status.group(1)) < 400:
                    risks.append(f"A SecLang rule blocks with status {status.group(1)}, not an error.")
                if "@unconditionalmatch" in text.lower():
                    risks.append("A SecLang rule blocks every request (@unconditionalMatch).")
            continue
        if not isinstance(entry, dict):
            risks.append(f"One of the {label} is not valid JSON.")
            continue
        if field == "rules_request":
            operation = {"type": "add_rule", "rule": entry}
        else:
            operation = {"type": "add_override", "kind": "action" if field == "rule_action_overrides" else "response",
                         "entry": entry}
        risks += [r for r in proposal_review(operation)["risks"] if r not in risks]
    text = "\n".join(e if isinstance(e, str) else json.dumps(e, ensure_ascii=False) for e in entries)
    return risks, text


def karna_config_review(new_cfg, old_cfg: dict) -> tuple[list[str], list[dict], bool]:
    """(risks, content, benign) for a Karna `config` sent through kong_request.
    A value the console's own form would refuse (null on a boolean, a string
    for a number) raises ToolError: Kong would store it and Karna would read
    it as "off"."""
    if not isinstance(new_cfg, dict):
        return ["Replaces Karna's whole configuration."], [], False
    changed = {k: v for k, v in new_cfg.items() if old_cfg.get(k) != v}
    risks, content, benign = [], [], True
    plain = {}
    for field, value in changed.items():
        if field in _RULE_FIELD_LABEL:
            field_risks, text = rule_field_review(field, value)
            risks += [r for r in field_risks if r not in risks]
            content.append({"label": field, "text": clip_content(text)})
            benign = False
        elif field in SERVICE_FIELDS and field != "redis_password":
            plain[field] = value
        else:
            risks.append(f"Changes {field}, a field the console does not review.")
            benign = False
    if plain:
        try:
            normalized = normalize_service_changes(plain)
        except ConsoleError as exc:
            raise ToolError(f"Refused: {exc.detail}. Send a valid value, never null, for a Karna setting.")
        plain_review = proposal_review({"type": "update_config", "changes": normalized})
        risks += [r for r in plain_review["risks"] if r not in risks]
        content += plain_review.get("content", [])
    return risks, content, benign and not risks


def kong_write_review(method: str, entity_path: str, body, before) -> tuple[list[str], list[dict]]:
    """(risks, content) for a kong_request write. Never returns no risks for a
    write outside the benign shapes."""
    risks, content = [], []
    parts = entity_path.strip("/").split("/")
    body_dict = body if isinstance(body, dict) else {}
    before_dict = before if isinstance(before, dict) else {}
    benign = method == "PATCH" and isinstance(body, dict) and set(body) <= {"tags"}

    if method == "DELETE":
        what = before_dict.get("name") or before_dict.get("id") or entity_path
        risks.append(f"Deletes {parts[-2].rstrip('s') if len(parts) >= 2 else parts[0]} {what}.")
    if entity_path == "/config":
        risks.append("Replaces Kong's whole configuration.")

    if "plugins" in parts:
        plugin_name = body_dict.get("name") or before_dict.get("name")
        if "enabled" in body_dict and body_dict["enabled"] is not True:
            risks.append(f"Disables the {plugin_name or 'selected'} plugin.")
        if plugin_name in _CODE_PLUGINS:
            risks.append(f"Runs custom code on the gateway ({plugin_name}). It can answer, rewrite or "
                         "forward requests around Karna.")
            content.append({"label": f"{plugin_name} config", "text": clip_content(code_text(body_dict.get("config")))})
        elif plugin_name == "request-termination":
            risks.append("Answers requests at the gateway (request-termination): the upstream is never reached.")
        if plugin_name == "karna":
            if method == "DELETE":
                risks.append("Removes Karna: the service is no longer protected.")
            if method != "POST":
                rescoped = [k for k in _KARNA_SCOPE_FIELDS if k in body_dict and body_dict[k] != before_dict.get(k)]
                if rescoped:
                    risks.append("Changes where Karna runs (" + ", ".join(rescoped) + "): some traffic may no "
                                 "longer be inspected.")
            if method in ("PATCH", "PUT", "POST") and "config" in body_dict:
                old_cfg = before_dict.get("config") if method != "POST" else {}
                cfg_risks, cfg_content, cfg_benign = karna_config_review(body_dict["config"], old_cfg or {})
                risks += [r for r in cfg_risks if r not in risks]
                content += cfg_content
                benign = (method == "PATCH" and set(body_dict) <= {"config", "tags"} and cfg_benign)
    else:
        collection = next((c for c in reversed(parts) if c in _TRAFFIC_FIELDS), None)
        touched = sorted(set(body_dict) & _TRAFFIC_FIELDS.get(collection, set()))
        if touched and method in ("PATCH", "PUT"):
            risks.append(f"Changes where traffic goes ({', '.join(touched)}).")

    if not risks and not benign:
        risks.append(_GENERIC_KONG_RISK)
    return risks, content


def decode_json_strings(values) -> list:
    out = []
    for raw in values or []:
        try:
            out.append(json.loads(raw) if isinstance(raw, str) and raw.lstrip()[:1] in "{[" else raw)
        except ValueError:
            out.append(raw)
    return out
