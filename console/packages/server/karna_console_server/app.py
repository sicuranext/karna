"""`create_app(deps)`: the console API shared by every edition.

The shared routes (dashboard, Karna configuration, assistant) live here and
reach the outside only through `deps`. An edition adds its own routes
(sign-in, settings that only it has) with `routers`, and its background work
with `lifespan`; both receive the `Console`, so they can use the same Kong
client and drop the same caches."""
from __future__ import annotations

import asyncio
import time
import weakref
from contextlib import asynccontextmanager
from typing import AsyncContextManager, Callable, Iterable

from fastapi import APIRouter, Body, Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from karna_console_core.errors import ConsoleError
from karna_console_core.payload import build_payload
from karna_console_core.stats import window

from . import capabilities as edition_capabilities
from .assistant import Assistant
from .authz import (
    ASSISTANT_APPLY, ASSISTANT_USE, AUDIT_READ, CONFIG_READ, CONFIG_WRITE, EVENTS_READ, permissions, require,
    scoped_inventory,
)
from .config import KarnaConfig
from .deps import Deps, Principal
from .kong import KongAdmin


class Console:
    """The shared services of one console instance."""

    def __init__(self, deps: Deps):
        self.deps = deps
        # The Kong client of the edition's default access; other accesses (one per
        # tenant, in an edition that has tenants) get their own, see kong_for.
        self.kong = KongAdmin(deps.kong, deps.settings.kong_inventory_ttl)
        # Caches are keyed by the objects themselves (a Kong access, a Kong client, an
        # event source), which keeps them alive: an id() could be reused.
        self.kong_clients: dict = {}        # KongAccess -> KongAdmin
        self.dashboard_cache: dict = {}     # (KongAdmin, event source, scope) -> {"ts", "value"}
        self.statistics_cache: dict = {}    # (event source, scope) -> {"ts", "value": (start_ms, statistics)}
        # One computation at a time per cache key; a lock lives only while someone holds or waits on it.
        self.cache_locks: weakref.WeakValueDictionary = weakref.WeakValueDictionary()
        # Looked up on each call, so an edition (or a test) can replace them on the instance.
        self.config = KarnaConfig(lambda principal: self.kong_for(principal), deps.authz, deps.changes,
                                  lambda principal: self.invalidate(principal))
        self.assistant = Assistant(deps, lambda principal: self.kong_for(principal), self.config,
                                   lambda principal: self.cached_payload(principal),
                                   lambda principal: self.invalidate(principal))

    def kong_for(self, principal: Principal) -> KongAdmin:
        access = self.deps.kong.for_principal(principal)
        if access is self.deps.kong:
            return self.kong
        client = self.kong_clients.get(access)
        if client is None:
            client = self.kong_clients[access] = KongAdmin(access, self.deps.settings.kong_inventory_ttl)
        return client

    def scope(self, principal: Principal):
        return self.deps.authz.visible_services(principal)

    def invalidate_dashboard(self, events: bool = False) -> None:
        """Drop the cached dashboard payloads; with `events`, the cached statistics
        too: after events were added or deleted, when the edition knows it (the
        self-hosted ingester does). Otherwise statistics are recomputed after
        Settings.statistics_ttl."""
        self.dashboard_cache.clear()
        if events:
            self.statistics_cache.clear()

    async def _cached(self, cache: dict, key, ttl: float, compute):
        entry = cache.get(key)
        if entry is not None and time.monotonic() - entry["ts"] < ttl:
            return entry["value"]
        lock = self.cache_locks.setdefault((id(cache), key), asyncio.Lock())
        async with lock:
            entry = cache.get(key)
            if entry is not None and time.monotonic() - entry["ts"] < ttl:
                return entry["value"]
            started = time.monotonic()
            value = await compute()
            cache[key] = {"ts": started, "done": time.monotonic(), "value": value}
            return value

    def invalidate(self, principal: Principal | None = None) -> None:
        """After a change to Kong: drop the dashboard payloads and the Kong inventory
        (of the principal's Kong access, or of every one)."""
        self.invalidate_dashboard()
        if principal is None:
            self.kong.invalidate()
            for client in self.kong_clients.values():
                client.invalidate()
        else:
            self.kong_for(principal).invalidate()

    def payload(self, events: list[dict], statistics: dict, inventory: dict, start_ms: int, access=None) -> dict:
        """The dashboard payload from its parts. `access` is the Kong access the
        inventory came from (default: the edition's): it decides what the browser
        sees of the connection."""
        settings = self.deps.settings
        log_store, log_sources = self.deps.events.describe()
        connection = inventory.get("connection")
        public = ((access or self.deps.kong).public(connection)
                  if isinstance(connection, dict) and connection.get("id") else None)
        return build_payload(events, statistics, inventory, start_ms=start_ms, crs_version=settings.crs_version,
                             log_store=log_store, log_sources=log_sources, connection=public)

    async def payload_for(self, principal: Principal) -> dict:
        """The dashboard payload `principal` may see: statistics over the last 24
        hours and the newest events of its scope, and its scoped Kong inventory."""
        kong, scope = self.kong_for(principal), self.scope(principal)
        source = self.deps.events.for_principal(principal)

        async def compute_statistics():
            start_ms, end_ms = window()
            return start_ms, await asyncio.to_thread(source.statistics, scope, start_ms, end_ms)

        start_ms, statistics = await self._cached(self.statistics_cache, (source, scope),
                                                  self.deps.settings.statistics_ttl, compute_statistics)
        events = await asyncio.to_thread(source.query, scope, None, None, None, None, None, None,
                                         self.deps.settings.max_events)
        inventory = scoped_inventory(await kong.inventory(), scope)
        return self.payload(events, statistics, inventory, start_ms, kong.access)

    FRESH_MIN_INTERVAL = 5.0   # seconds: "fresh" never recomputes more often than this

    async def cached_payload(self, principal: Principal, fresh: bool = False) -> dict:
        """payload_for, reused for Settings.cache_ttl by every principal with the
        same Kong client, event source and scope. `fresh` (the Refresh data
        button) recomputes it and its statistics, unless they are younger than
        FRESH_MIN_INTERVAL."""
        source, scope = self.deps.events.for_principal(principal), self.scope(principal)
        key = (self.kong_for(principal), source, scope)
        if fresh:
            now = time.monotonic()
            for cache, cache_key in ((self.dashboard_cache, key), (self.statistics_cache, (source, scope))):
                entry = cache.get(cache_key)
                # counted from when the last computation ended, so a slow one cannot
                # be restarted back to back
                if entry is not None and now - entry["done"] >= self.FRESH_MIN_INTERVAL:
                    cache.pop(cache_key, None)
        return await self._cached(self.dashboard_cache, key, self.deps.settings.cache_ttl,
                                  lambda: self.payload_for(principal))

    async def dashboard(self, principal: Principal, fresh: bool = False) -> JSONResponse:
        require(self.deps.authz, principal, EVENTS_READ)
        require(self.deps.authz, principal, CONFIG_READ)
        return JSONResponse(await self.cached_payload(principal, fresh))

    async def refresh_inventory(self, principal: Principal) -> dict:
        """Force a complete inventory refresh after out-of-band Kong changes."""
        require(self.deps.authz, principal, CONFIG_READ)
        kong = scoped_inventory(await self.kong_for(principal).inventory(force=True), self.scope(principal))
        self.invalidate_dashboard(events=True)     # the statistics too: the user asked for fresh numbers
        protected = len(kong.get("karna_by_service", {}))
        services = len(kong.get("services", []))
        self.deps.changes.append(principal, {"actor": principal.id, "action": "kong_inventory_refresh", "service": "—",
                                             "detail": {"connected": kong.get("connected", False),
                                                        "services": services, "protected_services": protected}})
        return {"ok": True, "connected": kong.get("connected", False),
                "services": services, "protected_services": protected}

    def require_auth(self):
        """A route dependency: the caller's Principal, or 401."""
        identity = self.deps.identity

        async def dependency(request: Request) -> Principal:
            principal = identity.principal(request)
            if not principal:
                raise HTTPException(status_code=401, detail="Authentication required")
            return principal
        return dependency


def _shared_router(console: Console) -> APIRouter:
    router = APIRouter()
    auth = Depends(console.require_auth())
    config, assistant, authz = console.config, console.assistant, console.deps.authz

    @router.get("/api/healthz")
    async def healthz():
        # Liveness only. Internal topology is deliberately not disclosed on this
        # unauthenticated endpoint.
        return {"ok": True}

    @router.get("/api/capabilities")
    async def capabilities():
        """What this edition offers. Public: the sign-in screen needs it."""
        return edition_capabilities.resolve(console.deps.capabilities)

    @router.get("/api/me")
    async def me(principal: Principal = auth):
        """The caller and what they may do: the UI hides what is not allowed, the
        server refuses it anyway."""
        return {"id": principal.id, "name": principal.name, **permissions(authz, principal)}

    # ---- read ----
    @router.get("/api/dashboard")
    async def dashboard(fresh: bool = False, principal: Principal = auth):
        return await console.dashboard(principal, fresh)

    @router.get("/api/changes")
    async def changes(principal: Principal = auth):
        require(authz, principal, AUDIT_READ)
        return {"changes": console.deps.changes.read(principal, 100)}

    @router.post("/api/kong/inventory/refresh")
    async def refresh_kong_inventory(principal: Principal = auth):
        return await console.refresh_inventory(principal)

    # ---- Karna configuration (config.write is checked again on the plugin's service) ----
    @router.patch("/api/plugins/{plugin_id}/engine")
    async def patch_engine(plugin_id: str, payload: dict = Body(...), principal: Principal = auth):
        require(authz, principal, CONFIG_WRITE)
        return await config.patch_engine(plugin_id, payload, principal)

    @router.post("/api/plugins/{plugin_id}/overrides/{kind}")
    async def add_override(plugin_id: str, kind: str, payload: dict = Body(...), principal: Principal = auth):
        require(authz, principal, CONFIG_WRITE)
        return await config.add_override(plugin_id, kind, payload, principal)

    @router.patch("/api/plugins/{plugin_id}/overrides/{kind}/{index}")
    async def edit_override(plugin_id: str, kind: str, index: int, payload: dict = Body(...),
                            expected: str | None = None, principal: Principal = auth):
        require(authz, principal, CONFIG_WRITE)
        return await config.edit_override(plugin_id, kind, index, payload, expected, principal)

    @router.delete("/api/plugins/{plugin_id}/overrides/{kind}/{index}")
    async def delete_override(plugin_id: str, kind: str, index: int, expected: str | None = None,
                              principal: Principal = auth):
        require(authz, principal, CONFIG_WRITE)
        return await config.delete_override(plugin_id, kind, index, expected, principal)

    @router.post("/api/plugins/{plugin_id}/rules")
    async def add_rule(plugin_id: str, payload: dict = Body(...), principal: Principal = auth):
        require(authz, principal, CONFIG_WRITE)
        return await config.add_rule(plugin_id, payload, principal)

    @router.patch("/api/plugins/{plugin_id}/rules/{kind}/{index}")
    async def edit_rule(plugin_id: str, kind: str, index: int, payload: dict = Body(...),
                        expected: str | None = None, principal: Principal = auth):
        require(authz, principal, CONFIG_WRITE)
        return await config.edit_rule(plugin_id, kind, index, payload, expected, principal)

    @router.delete("/api/plugins/{plugin_id}/rules/{kind}/{index}")
    async def delete_rule(plugin_id: str, kind: str, index: int, expected: str | None = None,
                          principal: Principal = auth):
        require(authz, principal, CONFIG_WRITE)
        return await config.delete_rule(plugin_id, kind, index, expected, principal)

    # ---- assistant ----
    @router.get("/api/assistant/conversations")
    async def assistant_conversations(principal: Principal = auth):
        require(authz, principal, ASSISTANT_USE)
        return assistant.conversations(principal)

    @router.get("/api/assistant/conversations/{conversation_id}")
    async def assistant_conversation(conversation_id: str, principal: Principal = auth):
        require(authz, principal, ASSISTANT_USE)
        return await assistant.conversation(principal, conversation_id)

    @router.delete("/api/assistant/conversations/{conversation_id}")
    async def assistant_conversation_delete(conversation_id: str, principal: Principal = auth):
        require(authz, principal, ASSISTANT_USE)
        return assistant.delete_conversation(principal, conversation_id)

    @router.get("/api/assistant/profiles")
    async def assistant_profiles(principal: Principal = auth):
        require(authz, principal, ASSISTANT_USE)
        return {"profiles": console.deps.models.list(principal)}

    @router.post("/api/assistant/actions/{action_id}/authorize")
    async def assistant_action_authorize(action_id: str, payload: dict | None = Body(default=None),
                                         principal: Principal = auth):
        require(authz, principal, ASSISTANT_USE)
        return await assistant.authorize_action(principal, action_id, payload)

    @router.post("/api/assistant/actions/{action_id}/reject")
    async def assistant_action_reject(action_id: str, principal: Principal = auth):
        require(authz, principal, ASSISTANT_USE)
        return await assistant.reject_action(principal, action_id)

    @router.post("/api/assistant/chat")
    async def assistant_chat(payload: dict = Body(...), principal: Principal = auth):
        require(authz, principal, ASSISTANT_USE)
        return await assistant.chat(principal, payload)

    @router.post("/api/assistant/proposals/{proposal_id}/apply")
    async def assistant_proposal_apply(proposal_id: str, payload: dict | None = Body(default=None),
                                       principal: Principal = auth):
        require(authz, principal, ASSISTANT_USE)
        require(authz, principal, ASSISTANT_APPLY)
        return await assistant.apply_proposal(principal, proposal_id, payload)

    @router.post("/api/assistant/proposals/{proposal_id}/reject")
    async def assistant_proposal_reject(proposal_id: str, principal: Principal = auth):
        require(authz, principal, ASSISTANT_USE)
        return await assistant.reject_proposal(principal, proposal_id)

    return router


def create_app(deps: Deps, *,
               routers: Callable[[Console], Iterable[APIRouter]] = lambda console: (),
               lifespan: Callable[[Console], AsyncContextManager] | None = None) -> FastAPI:
    console = Console(deps)

    @asynccontextmanager
    async def app_lifespan(_app: FastAPI):
        if lifespan is None:
            yield
            return
        async with lifespan(console):
            yield

    # No trailing-slash redirects: behind nginx they would point at port 80.
    app = FastAPI(title="Karna dashboard API", docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=app_lifespan, redirect_slashes=False)
    app.state.console = console

    @app.exception_handler(ConsoleError)
    async def console_error(_request: Request, exc: ConsoleError):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    app.include_router(_shared_router(console))
    for router in routers(console):
        app.include_router(router)
    return app
