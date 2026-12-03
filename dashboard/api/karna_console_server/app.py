"""`create_app(deps)`: the console API shared by every edition.

The shared routes (dashboard, Karna configuration, assistant) live here and
reach the outside only through `deps`. An edition adds its own routes
(sign-in, settings that only it has) with `routers`, and its background work
with `lifespan`; both receive the `Console`, so they can use the same Kong
client and drop the same caches."""
from __future__ import annotations

import time
from contextlib import asynccontextmanager
from typing import AsyncContextManager, Callable, Iterable

from fastapi import APIRouter, Body, Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from karna_console_core.errors import ConsoleError
from karna_console_core.payload import build_payload

from .assistant import Assistant
from .config import KarnaConfig
from .deps import Deps
from .kong import KongAdmin


class Console:
    """The shared services of one console instance."""

    def __init__(self, deps: Deps):
        self.deps = deps
        self.kong = KongAdmin(deps.kong, deps.settings.kong_inventory_ttl)
        self.dashboard_cache: dict = {"ts": 0.0, "data": None}
        # Looked up on each call, so an edition (or a test) can replace them on the instance.
        self.config = KarnaConfig(self.kong, deps.changes, lambda: self.invalidate())
        self.assistant = Assistant(deps, self.kong, self.config,
                                   lambda events, inventory: self.payload(events, inventory),
                                   lambda: self.invalidate())

    def invalidate_dashboard(self) -> None:
        self.dashboard_cache["data"] = None
        self.dashboard_cache["ts"] = 0.0

    def invalidate(self) -> None:
        """After a change to Kong: drop the dashboard payload and the Kong inventory."""
        self.invalidate_dashboard()
        self.kong.invalidate()

    def payload(self, events: list[dict], inventory: dict) -> dict:
        settings = self.deps.settings
        log_store, log_sources = self.deps.events.describe()
        connection = inventory.get("connection")
        public = (self.deps.kong.public(connection)
                  if isinstance(connection, dict) and connection.get("id") else None)
        return build_payload(events, inventory, crs_version=settings.crs_version, max_events=settings.max_events,
                             log_store=log_store, log_sources=log_sources, connection=public)

    async def dashboard(self) -> JSONResponse:
        now = time.monotonic()
        cache = self.dashboard_cache
        if cache["data"] is not None and (now - cache["ts"]) < self.deps.settings.cache_ttl:
            return JSONResponse(cache["data"])
        events = self.deps.events.recent()
        inventory = await self.kong.inventory()
        payload = self.payload(events, inventory)
        cache["data"] = payload
        cache["ts"] = now
        return JSONResponse(payload)

    async def refresh_inventory(self, sub: str) -> dict:
        """Force a complete inventory refresh after out-of-band Kong changes."""
        kong = await self.kong.inventory(force=True)
        self.invalidate_dashboard()
        protected = len(kong.get("karna_by_service", {}))
        services = len(kong.get("services", []))
        self.deps.changes.append({"actor": sub, "action": "kong_inventory_refresh", "service": "—",
                                  "detail": {"connected": kong.get("connected", False),
                                             "services": services, "protected_services": protected}})
        return {"ok": True, "connected": kong.get("connected", False),
                "services": services, "protected_services": protected}

    def require_auth(self):
        """A route dependency: the caller's identity, or 401."""
        identity = self.deps.identity

        async def dependency(request: Request) -> str:
            sub = identity.principal(request)
            if not sub:
                raise HTTPException(status_code=401, detail="Authentication required")
            return sub
        return dependency


def _shared_router(console: Console) -> APIRouter:
    router = APIRouter()
    auth = Depends(console.require_auth())
    config, assistant = console.config, console.assistant

    @router.get("/api/healthz")
    async def healthz():
        # Liveness only. Internal topology is deliberately not disclosed on this
        # unauthenticated endpoint.
        return {"ok": True}

    # ---- read ----
    @router.get("/api/dashboard")
    async def dashboard(sub: str = auth):
        return await console.dashboard()

    @router.get("/api/changes")
    async def changes(sub: str = auth):
        return {"changes": console.deps.changes.read(100)}

    @router.post("/api/kong/inventory/refresh")
    async def refresh_kong_inventory(sub: str = auth):
        return await console.refresh_inventory(sub)

    # ---- Karna configuration ----
    @router.patch("/api/plugins/{plugin_id}/engine")
    async def patch_engine(plugin_id: str, payload: dict = Body(...), sub: str = auth):
        return await config.patch_engine(plugin_id, payload, sub)

    @router.post("/api/plugins/{plugin_id}/overrides/{kind}")
    async def add_override(plugin_id: str, kind: str, payload: dict = Body(...), sub: str = auth):
        return await config.add_override(plugin_id, kind, payload, sub)

    @router.patch("/api/plugins/{plugin_id}/overrides/{kind}/{index}")
    async def edit_override(plugin_id: str, kind: str, index: int, payload: dict = Body(...),
                            expected: str | None = None, sub: str = auth):
        return await config.edit_override(plugin_id, kind, index, payload, expected, sub)

    @router.delete("/api/plugins/{plugin_id}/overrides/{kind}/{index}")
    async def delete_override(plugin_id: str, kind: str, index: int, expected: str | None = None,
                              sub: str = auth):
        return await config.delete_override(plugin_id, kind, index, expected, sub)

    @router.post("/api/plugins/{plugin_id}/rules")
    async def add_rule(plugin_id: str, payload: dict = Body(...), sub: str = auth):
        return await config.add_rule(plugin_id, payload, sub)

    @router.patch("/api/plugins/{plugin_id}/rules/{kind}/{index}")
    async def edit_rule(plugin_id: str, kind: str, index: int, payload: dict = Body(...),
                        expected: str | None = None, sub: str = auth):
        return await config.edit_rule(plugin_id, kind, index, payload, expected, sub)

    @router.delete("/api/plugins/{plugin_id}/rules/{kind}/{index}")
    async def delete_rule(plugin_id: str, kind: str, index: int, expected: str | None = None, sub: str = auth):
        return await config.delete_rule(plugin_id, kind, index, expected, sub)

    # ---- assistant ----
    @router.get("/api/assistant/conversations")
    async def assistant_conversations(sub: str = auth):
        return assistant.conversations()

    @router.get("/api/assistant/conversations/{conversation_id}")
    async def assistant_conversation(conversation_id: str, sub: str = auth):
        return await assistant.conversation(conversation_id)

    @router.delete("/api/assistant/conversations/{conversation_id}")
    async def assistant_conversation_delete(conversation_id: str, sub: str = auth):
        return assistant.delete_conversation(conversation_id, sub)

    @router.post("/api/assistant/actions/{action_id}/authorize")
    async def assistant_action_authorize(action_id: str, payload: dict | None = Body(default=None),
                                         sub: str = auth):
        return await assistant.authorize_action(action_id, payload, sub)

    @router.post("/api/assistant/actions/{action_id}/reject")
    async def assistant_action_reject(action_id: str, sub: str = auth):
        return await assistant.reject_action(action_id, sub)

    @router.post("/api/assistant/chat")
    async def assistant_chat(payload: dict = Body(...), sub: str = auth):
        return await assistant.chat(payload, sub)

    @router.post("/api/assistant/proposals/{proposal_id}/apply")
    async def assistant_proposal_apply(proposal_id: str, payload: dict | None = Body(default=None),
                                       sub: str = auth):
        return await assistant.apply_proposal(proposal_id, payload, sub)

    @router.post("/api/assistant/proposals/{proposal_id}/reject")
    async def assistant_proposal_reject(proposal_id: str, sub: str = auth):
        return await assistant.reject_proposal(proposal_id, sub)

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
