"""Assistant input and transcript handling: mentions, typed proposals,
merge patches, digests and transcript trimming."""
from __future__ import annotations

import hashlib
import json

from .errors import ConsoleError
from .karna_config import OVERRIDE_FIELD, normalize_service_changes, override_entry, serialize_rule


def normalize_mentions(raw) -> list[dict]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > 20:
        raise ConsoleError(status_code=422, detail="Mentions must be an array of at most 20 resources.")
    out = []
    seen = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ConsoleError(status_code=422, detail="Each mention must be a resource object.")
        kind, resource_id = item.get("type"), item.get("id")
        if kind not in {"service", "config", "rules", "rule"} or not isinstance(resource_id, str) or not 1 <= len(resource_id) <= 200:
            raise ConsoleError(status_code=422, detail="Unsupported assistant resource mention.")
        key = (kind, resource_id)
        if key not in seen:
            out.append({"type": kind, "id": resource_id})
            seen.add(key)
    return out


def normalize_assistant_proposal(raw, resources: list[dict]) -> dict:
    if not isinstance(raw, dict) or set(raw) != {"summary", "operation"}:
        raise ConsoleError(status_code=422, detail="Proposal must contain only summary and operation.")
    summary, operation = raw["summary"], raw["operation"]
    if not isinstance(summary, str) or not summary.strip() or len(summary.encode("utf-8")) > 500:
        raise ConsoleError(status_code=422, detail="Proposal summary must contain 1–500 UTF-8 bytes.")
    if not isinstance(operation, dict):
        raise ConsoleError(status_code=422, detail="Proposal operation must be an object.")
    allowed_plugin_ids = {
        item.get("plugin_id") or (item.get("rule") or {}).get("plugin_id")
        for item in resources if isinstance(item, dict)
    } - {None}
    plugin_id = operation.get("plugin_id")
    if not isinstance(plugin_id, str) or plugin_id not in allowed_plugin_ids:
        raise ConsoleError(status_code=422, detail="Proposal target must be present in the selected @ context.")

    operation_type = operation.get("type")
    if operation_type == "add_rule":
        if set(operation) != {"type", "plugin_id", "kind", "rule"} or operation.get("kind") != "native":
            raise ConsoleError(status_code=422, detail="Assistant proposals may add one native Karna rule.")
        normalized_rule = json.loads(serialize_rule("native", operation.get("rule")))
        normalized_operation = {"type": "add_rule", "plugin_id": plugin_id,
                                "kind": "native", "rule": normalized_rule}
    elif operation_type == "update_config":
        if set(operation) != {"type", "plugin_id", "changes"}:
            raise ConsoleError(status_code=422, detail="Invalid configuration proposal shape.")
        changes = normalize_service_changes(operation.get("changes"))
        if not changes:
            raise ConsoleError(status_code=422, detail="Configuration proposal is empty.")
        if "redis_password" in changes:
            raise ConsoleError(status_code=422, detail="The assistant cannot propose credentials.")
        normalized_operation = {"type": "update_config", "plugin_id": plugin_id, "changes": changes}
    elif operation_type == "add_override":
        if set(operation) != {"type", "plugin_id", "kind", "entry"} or operation.get("kind") not in OVERRIDE_FIELD:
            raise ConsoleError(status_code=422, detail="Invalid override proposal shape.")
        entry = override_entry(operation["kind"], json.loads(json.dumps(operation.get("entry"))))
        normalized_operation = {"type": "add_override", "plugin_id": plugin_id,
                                "kind": operation["kind"], "entry": entry}
    else:
        raise ConsoleError(status_code=422, detail="Unsupported assistant proposal operation.")
    return {"summary": summary.strip(), "operation": normalized_operation}


def merge_patch(before, body):
    if not isinstance(before, dict) or not isinstance(body, dict):
        return body
    out = dict(before)
    for key, value in body.items():
        out[key] = merge_patch(before.get(key), value) if isinstance(value, dict) and isinstance(before.get(key), dict) else value
    return out


def digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def console_note(text: str) -> dict:
    return {"role": "user", "content": f"[Console] {text}"}


def trim_transcript(items: list[dict], max_items: int = 60, max_chars: int = 160_000) -> list[dict]:
    """The most recent part of the transcript that starts at a user turn."""
    total, start = 0, len(items)
    for index in range(len(items) - 1, -1, -1):
        total += len(json.dumps(items[index], ensure_ascii=False))
        if total > max_chars or len(items) - index > max_items:
            break
        if items[index].get("role") == "user":
            start = index
    return items[start:]
