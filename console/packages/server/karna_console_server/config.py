"""Writes to Karna's per-service configuration: engine settings, rules and
overrides. Each write reads the plugin, changes it, writes it back, records
the change and drops the cached views. The routers and the assistant (when the
user authorizes a change) both go through here."""
from __future__ import annotations

import json
from typing import Callable

from fastapi import HTTPException

from karna_console_core.karna_config import (
    DEFAULT_RULESETS, OVERRIDE_FIELD, RULE_FIELD, audit_safe_config, check_entry, clip, normalize_service_changes,
    override_entry, rule_label, serialize_rule,
)

from .authz import CONFIG_WRITE, require
from .deps import Authz, ChangeLog, Principal
from .kong import PLUGIN_NOT_FOUND, KongAdmin


class KarnaConfig:
    def __init__(self, kong_for: Callable[[Principal], KongAdmin], authz: Authz, changes: ChangeLog,
                 invalidate: Callable[[Principal], None]):
        self.kong_for = kong_for          # the Kong client that serves a principal
        self.authz = authz
        self.changes = changes
        self.invalidate = invalidate      # drops the principal's dashboard payload and Kong inventory

    def authorize(self, principal: Principal, plugin: dict) -> None:
        """config.write on the plugin's service. A plugin of a service outside the
        principal's scope answers like a missing one (404), so ids cannot be probed.
        A plugin bound to no service applies to all of them: only a principal who
        sees every service may change it."""
        service_id = (plugin.get("service") or {}).get("id")
        scope = self.authz.visible_services(principal)
        if scope is not None and (service_id is None or service_id not in scope):
            raise HTTPException(status_code=404, detail=PLUGIN_NOT_FOUND)
        require(self.authz, principal, CONFIG_WRITE, service_id)

    async def patch_engine(self, plugin_id: str, payload: dict, principal: Principal) -> dict:
        changes_req = normalize_service_changes(payload)
        if not changes_req:
            raise HTTPException(status_code=422, detail="No supported fields to update")

        kong = self.kong_for(principal)
        async with kong.client(timeout=6.0) as client:
            plugin = await kong.get_plugin(client, plugin_id)
            self.authorize(principal, plugin)
            cfg = plugin.get("config", {})
            if "crs_plugins_enabled" in changes_req and "crs_plugins_path" not in changes_req:
                inventory_response = await client.get(f"{kong.url()}/karna/crs-plugins/{plugin_id}")
                if inventory_response.status_code != 200:
                    raise HTTPException(status_code=502, detail="Could not inspect installed CoreRuleSet plugins")
                try:
                    inventory = inventory_response.json()
                except ValueError:
                    raise HTTPException(status_code=502, detail="Kong returned an invalid CoreRuleSet plugin inventory")
                available = {
                    item.get("name") for item in (inventory.get("plugins") or [])
                    if isinstance(item, dict) and isinstance(item.get("name"), str)
                }
                missing = sorted(set(changes_req["crs_plugins_enabled"]) - available)
                if missing:
                    raise HTTPException(
                        status_code=422,
                        detail=f"CoreRuleSet plugin is not installed on Kong: {', '.join(missing)}",
                    )
            before = {}
            for k, v in changes_req.items():
                if k == "coreruleset_rulesets":
                    merged = dict(cfg.get("coreruleset_rulesets") or DEFAULT_RULESETS)
                    before[k] = {kk: merged.get(kk) for kk in v}
                    merged.update(v)
                    cfg[k] = merged
                elif v is None:
                    before[k] = cfg.get(k)
                    cfg.pop(k, None)
                else:
                    before[k] = cfg.get(k)
                    cfg[k] = v
            r = await client.patch(f"{kong.url()}/plugins/{plugin_id}", json={"config": cfg})
            if r.status_code not in (200, 201):
                raise HTTPException(status_code=502, detail=f"Admin API rejected the change: {r.text[:200]}")
            svc_name = await kong.service_name(client, (plugin.get("service") or {}).get("id"))

        self.changes.append(principal, {"actor": principal.id, "action": "engine_update", "service": svc_name,
                                        "service_id": (plugin.get("service") or {}).get("id"),
                             "plugin_id": plugin_id, "before": audit_safe_config(before),
                             "after": audit_safe_config(changes_req)})
        self.invalidate(principal)
        return {"ok": True, "updated": audit_safe_config(changes_req)}

    # ---- rule_action_overrides / rule_response_overrides (selector-based virtual patching) ----
    async def add_override(self, plugin_id: str, kind: str, payload: dict, principal: Principal) -> dict:
        if kind not in OVERRIDE_FIELD:
            raise HTTPException(status_code=422, detail="kind must be 'action' or 'response'")
        entry = override_entry(kind, payload)
        field = OVERRIDE_FIELD[kind]
        kong = self.kong_for(principal)
        async with kong.client(timeout=6.0) as client:
            plugin = await kong.get_plugin(client, plugin_id)
            self.authorize(principal, plugin)
            cfg = plugin.get("config", {})
            arr = list(cfg.get(field) or [])
            arr.append(json.dumps(entry, separators=(",", ":")))
            cfg[field] = arr
            await kong.patch_config(client, plugin_id, cfg)
            svc_name = await kong.service_name(client, (plugin.get("service") or {}).get("id"))
        self.changes.append(principal, {"actor": principal.id, "action": f"{kind}_override_add", "service": svc_name,
                                        "service_id": (plugin.get("service") or {}).get("id"),
                             "plugin_id": plugin_id, "detail": entry})
        self.invalidate(principal)
        return {"ok": True, "count": len(arr)}

    async def edit_override(self, plugin_id: str, kind: str, index: int, payload: dict,
                            expected: str | None, principal: Principal) -> dict:
        if kind not in OVERRIDE_FIELD:
            raise HTTPException(status_code=422, detail="kind must be 'action' or 'response'")
        entry = override_entry(kind, payload)
        field = OVERRIDE_FIELD[kind]
        kong = self.kong_for(principal)
        async with kong.client(timeout=6.0) as client:
            plugin = await kong.get_plugin(client, plugin_id)
            self.authorize(principal, plugin)
            cfg = plugin.get("config", {})
            arr = list(cfg.get(field) or [])
            check_entry(arr, index, expected, "override")
            arr[index] = json.dumps(entry, separators=(",", ":"))
            cfg[field] = arr
            await kong.patch_config(client, plugin_id, cfg)
            svc_name = await kong.service_name(client, (plugin.get("service") or {}).get("id"))
        self.changes.append(principal, {"actor": principal.id, "action": f"{kind}_override_update", "service": svc_name,
                                        "service_id": (plugin.get("service") or {}).get("id"),
                             "plugin_id": plugin_id, "detail": {"index": index, "entry": entry}})
        self.invalidate(principal)
        return {"ok": True}

    async def delete_override(self, plugin_id: str, kind: str, index: int, expected: str | None,
                              principal: Principal) -> dict:
        if kind not in OVERRIDE_FIELD:
            raise HTTPException(status_code=422, detail="kind must be 'action' or 'response'")
        field = OVERRIDE_FIELD[kind]
        kong = self.kong_for(principal)
        async with kong.client(timeout=6.0) as client:
            plugin = await kong.get_plugin(client, plugin_id)
            self.authorize(principal, plugin)
            cfg = plugin.get("config", {})
            arr = list(cfg.get(field) or [])
            check_entry(arr, index, expected, "override")
            removed = arr.pop(index)
            cfg[field] = arr
            await kong.patch_config(client, plugin_id, cfg)
            svc_name = await kong.service_name(client, (plugin.get("service") or {}).get("id"))
        self.changes.append(principal, {"actor": principal.id, "action": f"{kind}_override_remove", "service": svc_name,
                                        "service_id": (plugin.get("service") or {}).get("id"),
                             "plugin_id": plugin_id, "detail": {"index": index, "removed": removed}})
        self.invalidate(principal)
        return {"ok": True, "count": len(arr)}

    # ---- rules: rules_request (native Karna JSON) + custom_secrules (SecLang) ----
    async def add_rule(self, plugin_id: str, payload: dict, principal: Principal) -> dict:
        kind = payload.get("kind")
        if kind not in RULE_FIELD:
            raise HTTPException(status_code=422, detail="kind must be 'native' or 'seclang'")
        entry = serialize_rule(kind, payload.get("rule"))
        field = RULE_FIELD[kind]
        kong = self.kong_for(principal)
        async with kong.client(timeout=6.0) as client:
            plugin = await kong.get_plugin(client, plugin_id)
            self.authorize(principal, plugin)
            cfg = plugin.get("config", {})
            arr = list(cfg.get(field) or [])
            arr.append(entry)
            cfg[field] = arr
            await kong.patch_config(client, plugin_id, cfg)
            svc_name = await kong.service_name(client, (plugin.get("service") or {}).get("id"))
        self.changes.append(principal, {"actor": principal.id, "action": "rule_add", "service": svc_name,
                                        "service_id": (plugin.get("service") or {}).get("id"), "plugin_id": plugin_id,
                             "detail": {"kind": kind, "id": rule_label(kind, entry)}})
        self.invalidate(principal)
        return {"ok": True, "count": len(arr)}

    async def edit_rule(self, plugin_id: str, kind: str, index: int, payload: dict,
                        expected: str | None, principal: Principal) -> dict:
        if kind not in RULE_FIELD:
            raise HTTPException(status_code=422, detail="kind must be 'native' or 'seclang'")
        entry = serialize_rule(kind, payload.get("rule"))
        field = RULE_FIELD[kind]
        kong = self.kong_for(principal)
        async with kong.client(timeout=6.0) as client:
            plugin = await kong.get_plugin(client, plugin_id)
            self.authorize(principal, plugin)
            cfg = plugin.get("config", {})
            arr = list(cfg.get(field) or [])
            check_entry(arr, index, expected, "rule")
            before = arr[index]
            arr[index] = entry
            cfg[field] = arr
            await kong.patch_config(client, plugin_id, cfg)
            svc_name = await kong.service_name(client, (plugin.get("service") or {}).get("id"))
        self.changes.append(principal, {"actor": principal.id, "action": "rule_update", "service": svc_name,
                                        "service_id": (plugin.get("service") or {}).get("id"), "plugin_id": plugin_id,
                             "detail": {"kind": kind, "index": index, "id": rule_label(kind, entry)},
                             "before": clip(before), "after": clip(entry)})
        self.invalidate(principal)
        return {"ok": True}

    async def delete_rule(self, plugin_id: str, kind: str, index: int, expected: str | None, principal: Principal) -> dict:
        if kind not in RULE_FIELD:
            raise HTTPException(status_code=422, detail="kind must be 'native' or 'seclang'")
        field = RULE_FIELD[kind]
        kong = self.kong_for(principal)
        async with kong.client(timeout=6.0) as client:
            plugin = await kong.get_plugin(client, plugin_id)
            self.authorize(principal, plugin)
            cfg = plugin.get("config", {})
            arr = list(cfg.get(field) or [])
            check_entry(arr, index, expected, "rule")
            removed = arr.pop(index)
            cfg[field] = arr
            await kong.patch_config(client, plugin_id, cfg)
            svc_name = await kong.service_name(client, (plugin.get("service") or {}).get("id"))
        self.changes.append(principal, {"actor": principal.id, "action": "rule_remove", "service": svc_name,
                                        "service_id": (plugin.get("service") or {}).get("id"), "plugin_id": plugin_id,
                             "detail": {"kind": kind, "index": index, "id": rule_label(kind, removed)},
                             "before": clip(removed), "after": None})
        self.invalidate(principal)
        return {"ok": True}
