"""Authorization in the shared routers.

Every shared route names the action it performs and, when the action concerns
one service, that service; the edition's `Authz` decides. Reads are limited to
the principal's scope: services outside it are left out of the inventory, the
dashboard and the assistant's context, and their events never come back from
the EventSource.
"""
from __future__ import annotations

from collections import defaultdict

from fastapi import HTTPException

from .deps import Authz, Principal, Scope

EVENTS_READ = "events.read"            # traffic, events, statistics
CONFIG_READ = "config.read"            # services and their Karna configuration, rules, overrides
CONFIG_WRITE = "config.write"          # change Karna's configuration, rules or overrides of a service
AUDIT_READ = "audit.read"              # the console change log
ASSISTANT_USE = "assistant.use"        # talk to the assistant, read its conversations
ASSISTANT_APPLY = "assistant.apply"    # authorize the assistant's actions, apply its proposals
KONG_RAW = "kong.raw"                  # the assistant's kong_request tool: any Admin API path
SETTINGS_READ = "settings.read"        # console settings the assistant can read
SETTINGS_WRITE = "settings.write"      # console settings the assistant can change

ACTIONS = (EVENTS_READ, CONFIG_READ, CONFIG_WRITE, AUDIT_READ, ASSISTANT_USE, ASSISTANT_APPLY, KONG_RAW,
           SETTINGS_READ, SETTINGS_WRITE)

FORBIDDEN = "You are not allowed to do this."


class AllowAll:
    """Every action on every service: the self-hosted console's one admin."""

    def allows(self, principal: Principal, action: str, service_id: str | None = None) -> bool:
        return True

    def visible_services(self, principal: Principal) -> Scope:
        return None


def require(authz: Authz, principal: Principal, action: str, service_id: str | None = None) -> None:
    """403 unless `principal` may do `action`. A service outside the principal's
    scope is refused too, whatever the edition's `allows` says."""
    if service_id is not None:
        scope = authz.visible_services(principal)
        if scope is not None and service_id not in scope:
            raise HTTPException(status_code=403, detail=FORBIDDEN)
    if not authz.allows(principal, action, service_id):
        raise HTTPException(status_code=403, detail=FORBIDDEN)


def raw_kong_allowed(authz: Authz, principal: Principal) -> bool:
    """kong.raw reaches any Admin API path, so it cannot be limited to some
    services: it holds only for a principal who sees every service."""
    return authz.visible_services(principal) is None and authz.allows(principal, KONG_RAW)


def permissions(authz: Authz, principal: Principal) -> dict:
    """What GET /api/me reports: the actions allowed on the principal's scope,
    and the scope itself (null for every service)."""
    scope = authz.visible_services(principal)
    actions = [action for action in ACTIONS if action != KONG_RAW and authz.allows(principal, action)]
    if raw_kong_allowed(authz, principal):
        actions.append(KONG_RAW)
    return {"actions": [action for action in ACTIONS if action in actions],
            "services": None if scope is None else sorted(scope)}


def in_scope(service_id: str | None, scope: Scope) -> bool:
    return scope is None or service_id in scope


def scoped_inventory(inventory: dict, scope: Scope) -> dict:
    """The Kong inventory limited to `scope`. With no scope it is returned as is."""
    if scope is None:
        return inventory
    services = [svc for svc in inventory.get("services") or [] if svc.get("id") in scope]
    plugin_ids = {sid: pid for sid, pid in (inventory.get("karna_plugin_id_by_service") or {}).items()
                  if sid in scope}
    routes = defaultdict(list)
    for sid, rows in (inventory.get("routes_by_service") or {}).items():
        if sid in scope:
            routes[sid] = rows
    out = {
        **inventory,
        "services": services,
        "karna_by_service": {sid: cfg for sid, cfg in (inventory.get("karna_by_service") or {}).items()
                             if sid in scope},
        "routes_by_service": routes,
        "crs_inventory_by_plugin": {pid: inv for pid, inv in (inventory.get("crs_inventory_by_plugin") or {}).items()
                                    if pid in set(plugin_ids.values())},
    }
    if "karna_plugin_id_by_service" in inventory:
        out["karna_plugin_id_by_service"] = plugin_ids
    return out
