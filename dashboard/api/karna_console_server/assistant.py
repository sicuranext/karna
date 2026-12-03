"""The assistant: conversations, the tool loop, the actions the user
authorizes and the typed proposals of models without tool calling.

Reads run during the model's turn; writes never do. A write becomes a pending
action, or a proposal, with the server's own review of it (core.review); it
runs only when the user authorizes it, typing the confirmation text when the
review lists risks, and only if the target did not change in between."""
from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from collections import Counter
from typing import Callable

import httpx
from fastapi import HTTPException
from fastapi.responses import StreamingResponse

from karna_console_core import assistant_tools, prompts
from karna_console_core.assistant import (
    console_note, digest, merge_patch, normalize_assistant_proposal, normalize_mentions, trim_transcript,
)
from karna_console_core.auditlog import event_summary
from karna_console_core.errors import ConsoleError, ToolError
from karna_console_core.karna_config import normalize_service_changes, override_entry, serialize_rule
from karna_console_core.review import decode_json_strings, kong_write_review, proposal_review

from . import model_client
from .authz import (
    ASSISTANT_APPLY, CONFIG_READ, CONFIG_WRITE, EVENTS_READ, FORBIDDEN, SETTINGS_READ, SETTINGS_WRITE,
    raw_kong_allowed, require, scoped_inventory,
)
from .config import KarnaConfig
from .deps import Deps, Principal
from .kong import KongAdmin

MAX_AGENT_STEPS = 10
ACTION_TTL_SECONDS = 600


def _since_ms(minutes) -> int | None:
    return int((time.time() - int(minutes) * 60) * 1000) if minutes else None


class Assistant:
    def __init__(self, deps: Deps, kong_for: Callable[[Principal], KongAdmin], config: KarnaConfig,
                 payload: Callable[..., dict], invalidate: Callable[[Principal], None]):
        self.deps = deps
        self.kong_for = kong_for          # the Kong client that serves a principal
        self.config = config
        self.payload = payload            # build_payload(events, inventory, target)
        self.invalidate = invalidate      # drops the principal's dashboard payload and Kong inventory

    def store(self, principal: Principal):
        return self.deps.conversations.for_principal(principal)

    def scope(self, principal: Principal):
        return self.deps.authz.visible_services(principal)

    def events(self, principal: Principal):
        return self.deps.events.for_principal(principal)

    def allowed(self, principal: Principal, action: str) -> bool:
        return self.deps.authz.allows(principal, action)

    async def inventory(self, principal: Principal, refresh: bool = False) -> dict:
        """The Kong inventory limited to what `principal` may see."""
        kong = self.kong_for(principal)
        inventory = await (kong.refresh() if refresh else kong.inventory())
        return scoped_inventory(inventory, self.scope(principal))

    # ---- context the user mentions with @ ----
    async def resources(self, principal: Principal, mentions: list[dict]) -> list[dict]:
        if not mentions:
            return []
        # The context carries services, their configuration, rules and observed events.
        if not (self.allowed(principal, CONFIG_READ) and self.allowed(principal, EVENTS_READ)):
            raise HTTPException(status_code=403, detail=FORBIDDEN)
        payload = self.payload(self.events(principal).recent(self.scope(principal)), await self.inventory(principal),
                               self.kong_for(principal).target)
        services = {item["id"]: item for item in payload["SERVICES"]}
        native = {f"native:{item['plugin_id']}:{item['index']}": item for item in payload["LOCAL_RULES"]}
        seclang = {f"seclang:{item['plugin_id']}:{item['index']}": item for item in payload["CUSTOM_SECRULES"]}
        observed = {}
        for item in payload.get("TOP_RULES") or []:
            rule_id = str(item.get("rule_id") or "").strip() if isinstance(item, dict) else ""
            if rule_id:
                observed[f"observed:{rule_id}"] = {"id": rule_id, "source": "observed",
                                                      "message": item.get("message", ""),
                                                      "hits": int(item.get("hits", 0) or 0),
                                                      "action": item.get("action", "detect")}
        for audit_event in payload.get("EVENTS") or []:
            for match in audit_event.get("matches") or []:
                if not isinstance(match, dict):
                    continue
                rule_id = str(match.get("rule_id") or "").strip()
                if not rule_id:
                    continue
                entry = observed.setdefault(f"observed:{rule_id}", {
                    "id": rule_id, "source": "observed", "message": match.get("message", ""),
                    "hits": 0, "action": match.get("action", "detect"), "tags": match.get("tags") or [],
                })
                if not entry.get("message"):
                    entry["message"] = match.get("message", "")
                if not entry.get("tags"):
                    entry["tags"] = match.get("tags") or []
        rules = {**native, **seclang, **observed}
        resolved = []
        for mention in mentions:
            kind, resource_id = mention["type"], mention["id"]
            if kind in {"service", "config", "rules"}:
                service = services.get(resource_id)
                if not service:
                    raise HTTPException(status_code=404, detail=f"Mentioned service no longer exists: {resource_id}")
                entry = {"type": kind, "id": resource_id, "name": service["name"]}
                entry["plugin_id"] = service["plugin_id"]
                if kind == "service":
                    entry["service"] = service
                    entry["rules"] = [item for item in [*native.values(), *seclang.values()]
                                      if item["plugin_id"] == service["plugin_id"]]
                elif kind == "config":
                    entry["config"] = service["config"]
                else:
                    entry["rules"] = [item for item in [*native.values(), *seclang.values()]
                                      if item["plugin_id"] == service["plugin_id"]]
                resolved.append(entry)
            else:
                rule = rules.get(resource_id)
                if not rule:
                    raise HTTPException(status_code=404, detail=f"Mentioned rule no longer exists: {resource_id}")
                resolved.append({"type": "rule", "id": resource_id, "rule": rule})
        encoded = json.dumps(resolved, ensure_ascii=False)
        if len(encoded.encode("utf-8")) > 250_000:
            raise HTTPException(status_code=413, detail="Selected resources exceed the assistant context limit.")
        return resolved

    # ---- proposals ----
    async def plugin_service_name(self, principal: Principal, plugin_id: str) -> str | None:
        inventory = await self.inventory(principal, refresh=True)
        sid = next((sid for sid, pid in (inventory.get("karna_plugin_id_by_service") or {}).items()
                    if pid == plugin_id), None)
        service = next((svc for svc in inventory.get("services") or [] if svc.get("id") == sid), None)
        return (service or {}).get("name") or sid

    def expire_proposal(self, store, proposal: dict | None) -> dict | None:
        """Proposals expire like actions: a pending one older than ACTION_TTL_SECONDS
        turns "expired" the first time it is read or applied."""
        if not proposal:
            return proposal
        expires_at = int(proposal.get("created_at") or 0) + ACTION_TTL_SECONDS * 1000
        proposal = {**proposal, "expires_at": expires_at}
        if proposal.get("status") == "pending" and int(time.time() * 1000) > expires_at:
            expired = store.transition_assistant_proposal(proposal["id"], "pending", "expired")
            if expired:
                proposal = {**expired, "expires_at": expires_at}
        return proposal

    async def present_proposal(self, principal: Principal, proposal: dict | None) -> dict | None:
        """A proposal as the browser sees it: plus the server's review and, when the
        review lists risks, the service name to type back before applying."""
        if not proposal:
            return proposal
        proposal = {k: v for k, v in self.expire_proposal(self.store(principal), proposal).items()
                    if k != "before_hash"}
        review = proposal_review(proposal.get("operation") or {})
        if review["risks"]:
            review["confirm_service"] = await self.plugin_service_name(
                principal, (proposal.get("operation") or {}).get("plugin_id", ""))
        return {**proposal, "review": review}

    # ---- conversations ----
    def conversations(self, principal: Principal) -> dict:
        return {"conversations": self.store(principal).list_conversations()}

    async def conversation(self, principal: Principal, conversation_id: str) -> dict:
        conversation = self.store(principal).get_conversation(conversation_id)
        if not conversation:
            raise HTTPException(status_code=404, detail="Conversation not found.")
        conversation["proposals"] = [await self.present_proposal(principal, p)
                                     for p in conversation.get("proposals") or []]
        return conversation

    def delete_conversation(self, principal: Principal, conversation_id: str) -> dict:
        removed = self.store(principal).delete_conversation(conversation_id)
        if not removed:
            raise HTTPException(status_code=404, detail="Conversation not found.")
        self.deps.changes.append(principal, {"actor": principal.id, "action": "assistant_conversation_remove", "service": "—",
                                  "detail": removed})
        return {"ok": True}

    # ---- tools: reads run, writes wait for the user (see core.assistant_tools) ----
    async def resolve_service(self, principal: Principal, ref) -> tuple[dict, str | None]:
        inventory = await self.inventory(principal)
        for svc in inventory.get("services") or []:
            if ref in (svc.get("id"), svc.get("name")):
                return svc, (inventory.get("karna_plugin_id_by_service") or {}).get(svc.get("id"))
        raise ToolError(f"No Kong service named {ref!r}. Use list_services.")

    async def karna_plugin_for(self, principal: Principal, ref) -> tuple[dict, str]:
        svc, plugin_id = await self.resolve_service(principal, ref)
        if not plugin_id:
            raise ToolError(f"Karna does not run on service {svc.get('name') or ref!r}.")
        return svc, plugin_id

    async def run_read(self, principal: Principal, name: str, args: dict):
        scope = self.scope(principal)
        kong = self.kong_for(principal)
        if name in ("search_events", "get_event", "rule_stats") and not self.allowed(principal, EVENTS_READ):
            raise ToolError("You are not allowed to read events.")
        if name in ("list_services", "get_karna_config") and not self.allowed(principal, CONFIG_READ):
            raise ToolError("You are not allowed to read the services' configuration.")
        if name == "read_skill":
            try:
                return {"file": args["file"], "content": self.deps.skill.read(args["file"])}
            except OSError:
                raise ToolError("The Karna skill is not bundled with this console.")
        if name == "search_events":
            events = await asyncio.to_thread(
                self.events(principal).query, scope, args.get("service"), args.get("rule_id"), args.get("client_ip"),
                args.get("action"), _since_ms(args.get("since_minutes")), args.get("path_contains"),
                int(args.get("limit") or 20))
            return {"count": len(events), "events": [event_summary(ev) for ev in events]}
        if name == "get_event":
            event = await asyncio.to_thread(self.events(principal).get, scope, args["request_id"])
            if event is None:
                raise ToolError("No stored event with this request_id.")
            return event
        if name == "rule_stats":
            events = await asyncio.to_thread(self.events(principal).query, scope, args.get("service"), None, None, None,
                                             _since_ms(args.get("since_minutes")), None, 5000)
            counts, messages = Counter(), {}
            for ev in events:
                for m in ev.get("matches") or []:
                    if isinstance(m, dict) and m.get("rule_id"):
                        counts[(str(m["rule_id"]), str(m.get("action") or ""))] += 1
                        messages.setdefault(str(m["rule_id"]), str(m.get("message") or "")[:120])
            return {"events_scanned": len(events),
                    "rules": [{"rule_id": rid, "action": action, "hits": n, "message": messages.get(rid, "")}
                              for (rid, action), n in counts.most_common(40)]}
        if name == "list_services":
            inventory = await self.inventory(principal)
            by_service = inventory.get("karna_by_service") or {}
            plugin_ids = inventory.get("karna_plugin_id_by_service") or {}
            out = []
            for svc in inventory.get("services") or []:
                cfg = by_service.get(svc.get("id"))
                out.append({"id": svc.get("id"), "name": svc.get("name"), "host": svc.get("host"),
                            "port": svc.get("port"), "protocol": svc.get("protocol"),
                            "karna": None if cfg is None else {
                                "plugin_id": plugin_ids.get(svc.get("id")),
                                "mode": "blocking" if cfg.get("engine_blocking_mode") else "detection",
                                "paranoia_level": cfg.get("paranoia_level")}})
            return {"connected": inventory.get("connected", False), "services": out}
        if name == "get_karna_config":
            svc, plugin_id = await self.karna_plugin_for(principal, args["service"])
            status, plugin = await kong.call("GET", f"/plugins/{plugin_id}")
            if status != 200 or not isinstance(plugin, dict):
                raise ToolError(f"Kong answered {status} for the Karna plugin.")
            cfg = dict(plugin.get("config") or {})
            for field in ("rules_request", "rule_action_overrides", "rule_response_overrides"):
                if field in cfg:
                    cfg[field] = decode_json_strings(cfg[field])
            return {"service": svc.get("name"), "plugin_id": plugin_id, "enabled": plugin.get("enabled"),
                    "config": cfg}
        if name == "console_get_settings":
            if self.deps.console_settings is None:
                raise ToolError("This console has no settings the assistant can read.")
            if not self.deps.authz.allows(principal, SETTINGS_READ):
                raise ToolError("You are not allowed to read the console settings.")
            return self.deps.console_settings.describe()
        if name == "kong_request":
            if not raw_kong_allowed(self.deps.authz, principal):
                raise ToolError("You are not allowed to call the Kong Admin API directly.")
            status, data = await kong.call("GET", args["path"])
            return {"status": status, "body": data}
        raise ToolError(f"{name} is not a read tool.")

    async def service_name_for(self, principal: Principal, entity: dict | None, path: str) -> str | None:
        inventory = await self.inventory(principal)
        sid = ((entity or {}).get("service") or {}).get("id") if isinstance(entity, dict) else None
        parts = path.strip("/").split("/")
        if not sid and len(parts) >= 2 and parts[0] == "services":
            sid = parts[1]
        if not sid and isinstance(entity, dict) and parts[:1] == ["services"]:
            sid = entity.get("id")
        for svc in inventory.get("services") or []:
            if sid in (svc.get("id"), svc.get("name")):
                return svc.get("name") or svc.get("id")
        return None

    async def review_write(self, principal: Principal, name: str, args: dict) -> tuple[dict, dict]:
        """(args to execute, review). The review is written here from the operation,
        never by the model. Raises ToolError for a change that cannot be valid, or
        that `principal` could not authorize."""
        kong = self.kong_for(principal)
        try:
            if name == "kong_request":
                if not raw_kong_allowed(self.deps.authz, principal):
                    raise ToolError("You are not allowed to call the Kong Admin API directly.")
                method, path, body = args["method"], args["path"], args.get("body")
                entity_path = path.split("?", 1)[0]
                before = None
                if method in ("PATCH", "PUT", "DELETE"):
                    status, current = await kong.call("GET", entity_path)
                    if status == 200 and isinstance(current, dict):
                        before = current
                    elif method != "PUT":
                        raise ToolError(f"Nothing to change at {entity_path} (Kong answered {status}).")
                after = None if method == "DELETE" else (merge_patch(before, body) if method == "PATCH" else body)
                risks, content = kong_write_review(method, entity_path, body, before)
                review = {
                    "title": f"{method} {path}",
                    "changes": [f"{method} {path}"],
                    "risks": risks,
                    "body": assistant_tools.redact(body) if body is not None else None,
                    "before": assistant_tools.redact(before) if before is not None else None,
                    "after": assistant_tools.redact(after) if after is not None else None,
                    "before_hash": digest(before) if before is not None else None,
                }
                if content:
                    review["content"] = content
                if risks:
                    target = before if before is not None else (body if isinstance(body, dict) else None)
                    review["confirm_text"] = (await self.service_name_for(principal, target, entity_path)
                                              or entity_path)
                return dict(args), review

            if name in ("karna_update_config", "karna_add_rule", "karna_add_override"):
                svc, plugin_id = await self.karna_plugin_for(principal, args["service"])
                if not self.deps.authz.allows(principal, CONFIG_WRITE, svc.get("id")):
                    raise ToolError(f"You are not allowed to change service {svc.get('name') or svc.get('id')!r}.")
                if name == "karna_update_config":
                    changes = normalize_service_changes(args["changes"])
                    if not changes:
                        raise ToolError("No supported fields to change.")
                    if "redis_password" in changes:
                        raise ToolError("Credentials cannot be set from the assistant.")
                    operation = {"type": "update_config", "plugin_id": plugin_id, "changes": changes}
                elif name == "karna_add_rule":
                    rule = json.loads(serialize_rule("native", args["rule"]))
                    operation = {"type": "add_rule", "plugin_id": plugin_id, "kind": "native", "rule": rule}
                else:
                    entry = override_entry(args["kind"], json.loads(json.dumps(args["entry"])))
                    operation = {"type": "add_override", "plugin_id": plugin_id, "kind": args["kind"],
                                 "entry": entry}
                review = proposal_review(operation)
                review["title"] = f"{svc.get('name')}: " + (review["changes"][0] if review["changes"] else name)
                review["operation"] = operation
                status, plugin = await kong.call("GET", f"/plugins/{plugin_id}")
                if status != 200 or not isinstance(plugin, dict):
                    raise ToolError(f"Kong answered {status} for the Karna plugin.")
                review["before_hash"] = digest(plugin)
                if review["risks"]:
                    review["confirm_text"] = svc.get("name") or svc.get("id")
                return {"tool_args": args, "operation": operation}, review

            if name == "console_set_retention":
                if self.deps.console_settings is None:
                    raise ToolError("This console has no retention setting.")
                if not self.deps.authz.allows(principal, SETTINGS_WRITE):
                    raise ToolError("You are not allowed to change the console settings.")
                days = int(args["days"])
                current = self.deps.console_settings.retention_days()
                risks = [f"Deletes stored events older than {days} days."] if days < current else []
                review = {"title": f"Keep audit events for {days} days",
                          "changes": [f"Event retention: {current} → {days} days"], "risks": risks}
                if risks:
                    review["confirm_text"] = f"{days} days"
                return {"days": days}, review
        except (HTTPException, ConsoleError) as exc:
            raise ToolError(str(exc.detail))
        raise ToolError(f"{name} is not a write tool.")

    async def execute_action(self, principal: Principal, action: dict):
        name, args, review = action["tool"], action["args"], action["review"]
        kong = self.kong_for(principal)
        if name == "kong_request":
            if not raw_kong_allowed(self.deps.authz, principal):
                raise HTTPException(status_code=403, detail=FORBIDDEN)
            method, path, body = args["method"], args["path"], args.get("body")
            if review.get("before_hash"):
                status, current = await kong.call("GET", path.split("?", 1)[0])
                if status != 200 or digest(current) != review["before_hash"]:
                    raise HTTPException(status_code=409, detail="The entity changed after this action was proposed. "
                                                                "Ask the assistant to propose it again.")
            status, data = await kong.call(method, path, body)
            self.invalidate(principal)
            self.deps.changes.append(principal, {"actor": principal.id, "action": "assistant_kong_request", "service": "—",
                                      "detail": {"method": method, "path": path,
                                                 "body": assistant_tools.redact(body), "status": status}})
            if status >= 400:
                message = data.get("message") if isinstance(data, dict) else str(data)[:300]
                raise HTTPException(status_code=502, detail=f"Kong answered {status}: {message}")
            return {"status": status, "body": data}
        if name in ("karna_update_config", "karna_add_rule", "karna_add_override"):
            op = args["operation"]
            if review.get("before_hash"):
                status, current = await kong.call("GET", f"/plugins/{op['plugin_id']}")
                if status != 200 or digest(current) != review["before_hash"]:
                    raise HTTPException(status_code=409, detail="The Karna configuration changed after this action "
                                                                "was proposed. Ask the assistant to propose it again.")
            if op["type"] == "update_config":
                return await self.config.patch_engine(op["plugin_id"], op["changes"], principal)
            if op["type"] == "add_rule":
                return await self.config.add_rule(op["plugin_id"], {"kind": "native", "rule": op["rule"]}, principal)
            return await self.config.add_override(op["plugin_id"], op["kind"], op["entry"], principal)
        if name == "console_set_retention" and self.deps.console_settings is not None:
            require(self.deps.authz, principal, SETTINGS_WRITE)
            return await self.deps.console_settings.set_retention(args["days"], principal.id)
        raise HTTPException(status_code=422, detail="Unsupported action.")

    async def agent_run(self, principal: Principal, conversation_id: str, run_id: str, profile: dict,
                        api_key: str | None, event, seq: int):
        """The tool loop for one run. Yields NDJSON event lines."""
        store = self.store(principal)
        system = prompts.agent_system_prompt(self.deps.skill.overview())
        specs = assistant_tools.tool_specs()
        endpoint = model_client.endpoint_for(profile)
        for step in range(MAX_AGENT_STEPS):
            items = trim_transcript(store.get_transcript(conversation_id))
            seq += 1
            yield event("activity", {"activity": store.add_assistant_activity(
                conversation_id, run_id, seq, "provider_api", "running", f"Ask {profile['name']} · {profile['model']}",
                {"method": "POST", "endpoint": endpoint, "step": step + 1, "credential_redacted": True})})
            done = None
            async for kind, data in model_client.agent_round(profile, api_key, system, items, specs):
                if kind == "delta":
                    yield event("message.delta", {"run_id": run_id, "delta": data})
                else:
                    done = data
            calls = done["tool_calls"]
            store.append_transcript(conversation_id, [{
                "role": "assistant", "content": done["text"],
                "tool_calls": [{"id": c["id"], "name": c["name"], "arguments": c["arguments"] or {}} for c in calls]}])
            if done["text"].strip():
                record = store.add_assistant_message(conversation_id, "assistant", done["text"].strip())
                yield event("message.completed", {"run_id": run_id, "message": record})
            if not calls:
                return
            waiting = False
            for call in calls:
                name = call["name"]
                if call["arguments"] is None:
                    verdict = assistant_tools.Verdict("blocked", "the arguments are not valid JSON")
                else:
                    verdict = assistant_tools.classify(name, call["arguments"])
                label = f"{name} " + json.dumps(assistant_tools.redact(call["arguments"] or {}),
                                                ensure_ascii=False)[:160]
                if verdict.kind == "blocked":
                    result = {"error": f"Blocked by the console: {verdict.reason}"}
                    seq += 1
                    yield event("activity", {"activity": store.add_assistant_activity(
                        conversation_id, run_id, seq, "tool", "failed", f"Blocked: {label}",
                        {"reason": verdict.reason})})
                elif verdict.kind == "read":
                    try:
                        result = await self.run_read(principal, name, verdict.args)
                        status = "completed"
                    except ToolError as exc:
                        result, status = {"error": str(exc)}, "failed"
                    except (HTTPException, ConsoleError) as exc:
                        result, status = {"error": str(exc.detail)}, "failed"
                    except httpx.HTTPError:
                        result, status = {"error": "Kong is unreachable."}, "failed"
                    seq += 1
                    yield event("activity", {"activity": store.add_assistant_activity(
                        conversation_id, run_id, seq, "tool", status, f"Read: {label}", {})})
                elif waiting:
                    result = {"error": "Only one change can wait for authorization at a time. Propose the next one "
                                       "after the user decides on the pending one."}
                else:
                    try:
                        exec_args, review = await self.review_write(principal, name, verdict.args)
                        action = store.add_assistant_action(conversation_id, call["id"], name, exec_args,
                                                                 assistant_tools.args_hash(name, exec_args), review,
                                                                 ACTION_TTL_SECONDS)
                        yield event("action.created", {"action": action})
                        result = {"status": "waiting_for_user_authorization", "action_id": action["id"],
                                  "note": "The user sees this change in the chat with an Authorize button. Do not "
                                          "call it again and do not claim it ran; a [Console] note will say what "
                                          "happened."}
                        waiting = True
                    except ToolError as exc:
                        result = {"error": f"Not proposed: {exc}"}
                        seq += 1
                        yield event("activity", {"activity": store.add_assistant_activity(
                            conversation_id, run_id, seq, "tool", "failed", f"Refused: {label}",
                            {"reason": str(exc)})})
                    except httpx.HTTPError:
                        result = {"error": "Kong is unreachable."}
                store.append_transcript(conversation_id, [{
                    "role": "tool", "tool_call_id": call["id"], "name": name,
                    "content": assistant_tools.to_result(result)}])
            if waiting:
                return
        seq += 1
        yield event("activity", {"activity": store.add_assistant_activity(
            conversation_id, run_id, seq, "run", "failed", f"Stopped after {MAX_AGENT_STEPS} steps", {})})

    # ---- actions ----
    async def authorize_action(self, principal: Principal, action_id: str, payload: dict | None) -> dict:
        require(self.deps.authz, principal, ASSISTANT_APPLY)
        store = self.store(principal)
        action = store.get_assistant_action(action_id)
        if not action:
            raise HTTPException(status_code=404, detail="Action not found.")
        if action["status"] != "pending":
            raise HTTPException(status_code=409, detail=f"This action is {action['status']}.")
        if int(time.time() * 1000) > action["expires_at"]:
            store.transition_assistant_action(action_id, "pending", "expired")
            store.append_transcript(action["conversation_id"], [console_note(
                f"Action {action_id} ({action['tool']}) expired before the user authorized it. It did not run.")])
            raise HTTPException(status_code=410, detail="This action expired. Ask the assistant to propose it again.")
        review = action["review"] or {}
        if review.get("risks"):
            typed = (payload or {}).get("confirm")
            if not isinstance(typed, str) or typed.strip() != review.get("confirm_text"):
                raise HTTPException(status_code=428,
                                    detail="This change is risky: type the confirmation text to authorize it.")
        if assistant_tools.args_hash(action["tool"], action["args"]) != action["args_hash"]:
            raise HTTPException(status_code=409, detail="The stored action does not match what was reviewed.")
        claimed = store.transition_assistant_action(action_id, "pending", "executing")
        if not claimed:
            raise HTTPException(status_code=409, detail="This action is no longer pending.")
        try:
            result = await self.execute_action(principal, claimed)
        except (HTTPException, ConsoleError, httpx.HTTPError) as exc:
            detail = str(exc.detail) if isinstance(exc, (HTTPException, ConsoleError)) else "Kong is unreachable."
            failed = store.transition_assistant_action(action_id, "executing", "failed", error=detail[:500])
            store.append_transcript(action["conversation_id"], [console_note(
                f"The user authorized action {action_id} ({action['tool']}), but it failed: {detail}")])
            return {"ok": False, "action": failed}
        result_text = assistant_tools.to_result(result)
        executed = store.transition_assistant_action(action_id, "executing", "executed", result=result_text)
        store.append_transcript(action["conversation_id"], [console_note(
            f"The user authorized action {action_id} ({action['tool']}). It ran. Result: {result_text}")])
        self.deps.changes.append(principal, {"actor": principal.id, "action": "assistant_action_execute", "service": "—",
                                  "detail": {"action_id": action_id, "tool": action["tool"],
                                             "title": review.get("title")}})
        return {"ok": True, "action": executed}

    async def reject_action(self, principal: Principal, action_id: str) -> dict:
        store = self.store(principal)
        rejected = store.transition_assistant_action(action_id, "pending", "rejected")
        if not rejected:
            if not store.get_assistant_action(action_id):
                raise HTTPException(status_code=404, detail="Action not found.")
            raise HTTPException(status_code=409, detail="This action is no longer pending.")
        store.append_transcript(rejected["conversation_id"], [console_note(
            f"The user rejected action {action_id} ({rejected['tool']}). It did not run.")])
        self.deps.changes.append(principal, {"actor": principal.id, "action": "assistant_action_reject", "service": "—",
                                  "detail": {"action_id": action_id, "tool": rejected["tool"],
                                             "title": (rejected["review"] or {}).get("title")}})
        return {"ok": True, "action": rejected}

    # ---- chat ----
    async def chat(self, principal: Principal, payload: dict) -> StreamingResponse:
        store = self.store(principal)
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Chat request must be an object.")
        resume = payload.get("resume") is True
        message = payload.get("message")
        if not resume:
            if not isinstance(message, str) or not message.strip() or len(message.encode("utf-8")) > 20_000:
                raise HTTPException(status_code=422, detail="Message must contain 1–20,000 UTF-8 bytes.")
            message = message.strip()
        mentions = [] if resume else normalize_mentions(payload.get("mentions"))
        profile_id = payload.get("profile_id")
        if not isinstance(profile_id, str):
            raise HTTPException(status_code=422, detail="Select an AI profile.")
        profile, api_key = self.deps.models.resolve(principal, profile_id)

        conversation_id = payload.get("conversation_id")
        if conversation_id:
            conversation = store.get_conversation(str(conversation_id))
            if not conversation:
                raise HTTPException(status_code=404, detail="Conversation not found.")
            if conversation["profile_id"] != profile_id:
                store.set_conversation_profile(conversation["id"], profile_id)
                conversation["profile_id"] = profile_id
        elif resume:
            raise HTTPException(status_code=422, detail="Resume needs a conversation.")
        else:
            title = re.sub(r"\s+", " ", message)[:80]
            conversation = store.create_conversation(profile_id, title)
        conversation_id = conversation["id"]
        history = list(conversation.get("messages") or [])

        user_record = None
        notes = []
        if not resume:
            # A new message moves on: pending actions are not authorized anymore.
            for expired in store.expire_pending_actions(conversation_id):
                notes.append(f"Action {expired['id']} ({expired['tool']}) was not authorized; the user sent a new "
                             "message instead. It did not run.")
            user_record = store.add_assistant_message(conversation_id, "user", message, mentions)
            # Conversations from before tool use have no transcript: seed it from the messages.
            if not store.get_transcript(conversation_id) and history:
                store.append_transcript(conversation_id, [{"role": m["role"], "content": m["content"]}
                                                          for m in history if m.get("role") in ("user", "assistant")])
        run_id = str(uuid.uuid4())

        def event(event_type: str, data: dict) -> bytes:
            return (json.dumps({"type": event_type, **data}, ensure_ascii=False,
                               separators=(",", ":")) + "\n").encode("utf-8")

        async def stream():
            seq = 0
            try:
                yield event("run.started", {"run_id": run_id, "conversation_id": conversation_id,
                                             "message": user_record,
                                             "profile": {k: profile[k] for k in ("id", "name", "provider", "model")}})
                resources = []
                if mentions:
                    seq += 1
                    yield event("activity", {"activity": store.add_assistant_activity(
                        conversation_id, run_id, seq, "context", "running", "Resolve mentioned Karna resources",
                        {"mentions": mentions})})
                    resources = await self.resources(principal, mentions)
                    seq += 1
                    yield event("activity", {"activity": store.add_assistant_activity(
                        conversation_id, run_id, seq, "context", "completed",
                        f"Loaded {len(resources)} context resource(s)",
                        {"resources": [{"type": item["type"], "id": item["id"], "name": item.get("name")}
                                       for item in resources]})})
                if not resume:
                    content = message
                    if resources:
                        context = json.dumps(assistant_tools.redact(resources), ensure_ascii=False,
                                             separators=(",", ":"))
                        content = "<karna_resources>\n" + context + "\n</karna_resources>\n\n" + message
                    store.append_transcript(conversation_id, [console_note(n) for n in notes]
                                            + [{"role": "user", "content": content}])
                try:
                    async for line in self.agent_run(principal, conversation_id, run_id, profile, api_key, event,
                                                     seq):
                        yield line
                except model_client.ToolsUnsupported:
                    if resume:
                        raise HTTPException(status_code=502, detail="This model no longer accepts tools.")
                    seq += 20
                    yield event("activity", {"activity": store.add_assistant_activity(
                        conversation_id, run_id, seq, "provider_api", "completed",
                        "This model does not support tools: answering without them, changes as proposals", {})})
                    async for line in self.legacy_run(principal, conversation_id, run_id, profile, api_key, history,
                                                      message, resources, event, seq):
                        yield line
                yield event("run.completed", {"run_id": run_id, "conversation_id": conversation_id})
            except asyncio.CancelledError:
                store.add_assistant_activity(conversation_id, run_id, seq + 1, "run", "cancelled",
                                             "Run cancelled by client")
                raise
            except (HTTPException, ConsoleError) as exc:
                activity = store.add_assistant_activity(conversation_id, run_id, seq + 1, "run", "failed",
                                                        exc.detail, {"status_code": exc.status_code})
                yield event("activity", {"activity": activity})
                yield event("run.failed", {"run_id": run_id, "conversation_id": conversation_id,
                                            "error": exc.detail, "status_code": exc.status_code})
            except Exception:
                activity = store.add_assistant_activity(conversation_id, run_id, seq + 1, "run", "failed",
                                                        "Assistant run failed")
                yield event("activity", {"activity": activity})
                yield event("run.failed", {"run_id": run_id, "conversation_id": conversation_id,
                                            "error": "Assistant run failed", "status_code": 500})

        return StreamingResponse(stream(), media_type="application/x-ndjson",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    async def legacy_run(self, principal: Principal, conversation_id, run_id, profile, api_key, history, message,
                         resources, event, seq):
        """Models without tool calling: one answer, at most one typed proposal."""
        store = self.store(principal)
        endpoint = model_client.endpoint_for(profile)
        messages = prompts.build_messages(history, message, resources)
        model_chunks = []
        visible_filter = prompts.ProposalStreamFilter()
        async for chunk in model_client.stream_complete(profile, api_key, messages):
            model_chunks.append(chunk)
            visible = visible_filter.feed(chunk)
            if visible:
                yield event("message.delta", {"run_id": run_id, "delta": visible})
        visible = visible_filter.finish()
        if visible:
            yield event("message.delta", {"run_id": run_id, "delta": visible})
        answer, raw_proposal = prompts.extract_proposal("".join(model_chunks))
        seq += 1
        yield event("activity", {"activity": store.add_assistant_activity(
            conversation_id, run_id, seq, "provider_api", "completed", "Model response received",
            {"endpoint": endpoint})})
        assistant_record = store.add_assistant_message(conversation_id, "assistant", answer)
        store.append_transcript(conversation_id, [{"role": "assistant", "content": answer}])
        yield event("message.completed", {"run_id": run_id, "message": assistant_record})
        if raw_proposal is not None:
            try:
                normalized = normalize_assistant_proposal(raw_proposal, resources)
                status, plugin = await self.kong_for(principal).call(
                    "GET", f"/plugins/{normalized['operation']['plugin_id']}")
                if status != 200 or not isinstance(plugin, dict):
                    raise HTTPException(status_code=502, detail=f"Kong answered {status} for the Karna plugin.")
                proposal = store.add_assistant_proposal(
                    conversation_id, assistant_record["id"], normalized["summary"], normalized["operation"],
                    before_hash=digest(plugin))
                yield event("proposal.created", {"proposal": await self.present_proposal(principal, proposal)})
            except (HTTPException, ConsoleError, httpx.HTTPError) as exc:
                seq += 1
                reason = exc.detail if isinstance(exc, (HTTPException, ConsoleError)) else "Kong is unreachable."
                yield event("activity", {"activity": store.add_assistant_activity(
                    conversation_id, run_id, seq, "proposal", "failed",
                    "Unsafe or invalid model proposal was not saved", {"reason": reason})})

    # ---- typed proposals ----
    async def apply_proposal(self, principal: Principal, proposal_id: str, payload: dict | None) -> dict:
        require(self.deps.authz, principal, ASSISTANT_APPLY)
        store = self.store(principal)
        proposal = store.get_assistant_proposal(proposal_id)
        if not proposal:
            raise HTTPException(status_code=404, detail="Assistant proposal not found.")
        presented = await self.present_proposal(principal, proposal)
        if presented["status"] == "expired":
            raise HTTPException(status_code=410, detail="This proposal expired. Ask the assistant to propose it again.")
        expected = presented["review"].get("confirm_service")
        if presented["review"]["risks"]:
            if not expected:
                raise HTTPException(status_code=503, detail="The service for this plugin cannot be resolved; "
                                                            "refresh the Kong inventory.")
            typed = (payload or {}).get("confirm_service")
            if not isinstance(typed, str) or typed.strip() != expected:
                raise HTTPException(status_code=428, detail="This change needs the service name typed back to apply it.")
        claimed = store.transition_assistant_proposal(proposal_id, "pending", "applying")
        if not claimed:
            raise HTTPException(status_code=409, detail="Assistant proposal is no longer pending.")
        operation = claimed["operation"]
        if claimed.get("before_hash"):
            try:
                status, current = await self.kong_for(principal).call("GET", f"/plugins/{operation['plugin_id']}")
            except httpx.HTTPError:
                store.transition_assistant_proposal(proposal_id, "applying", "pending", "Kong is unreachable.")
                raise HTTPException(status_code=502, detail="Kong is unreachable.")
            if status != 200 or digest(current) != claimed["before_hash"]:
                detail = "The Karna configuration changed after this proposal was made. Ask the assistant to propose it again."
                store.transition_assistant_proposal(proposal_id, "applying", "expired", detail)
                raise HTTPException(status_code=409, detail=detail)
        try:
            if operation["type"] == "add_rule":
                result = await self.config.add_rule(operation["plugin_id"],
                                                    {"kind": operation["kind"], "rule": operation["rule"]}, principal)
            elif operation["type"] == "update_config":
                result = await self.config.patch_engine(operation["plugin_id"], operation["changes"], principal)
            elif operation["type"] == "add_override":
                result = await self.config.add_override(operation["plugin_id"], operation["kind"],
                                                        operation["entry"], principal)
            else:
                raise HTTPException(status_code=422, detail="Unsupported stored proposal operation.")
        except (HTTPException, ConsoleError) as exc:
            store.transition_assistant_proposal(proposal_id, "applying", "pending", str(exc.detail)[:500])
            raise
        except Exception:
            store.transition_assistant_proposal(proposal_id, "applying", "pending", "Karna API request failed.")
            raise
        applied = store.transition_assistant_proposal(proposal_id, "applying", "applied")
        self.deps.changes.append(principal, {"actor": principal.id, "action": "assistant_proposal_apply", "service": "—",
                                  "plugin_id": operation["plugin_id"],
                                  "detail": {"proposal_id": proposal_id, "type": operation["type"]}})
        return {"ok": True, "proposal": await self.present_proposal(principal, applied), "result": result}

    async def reject_proposal(self, principal: Principal, proposal_id: str) -> dict:
        store = self.store(principal)
        rejected = store.transition_assistant_proposal(proposal_id, "pending", "rejected")
        if not rejected:
            proposal = store.get_assistant_proposal(proposal_id)
            if not proposal:
                raise HTTPException(status_code=404, detail="Assistant proposal not found.")
            raise HTTPException(status_code=409, detail="Assistant proposal is no longer pending.")
        self.deps.changes.append(principal, {"actor": principal.id, "action": "assistant_proposal_reject", "service": "—",
                                  "plugin_id": rejected["operation"].get("plugin_id"),
                                  "detail": {"proposal_id": proposal_id, "type": rejected["operation"].get("type")}})
        return {"ok": True, "proposal": await self.present_proposal(principal, rejected)}
