"""The self-hosted implementations of the shared server's interfaces: one
admin with a bearer token, events in the local SQLite store, Kong through the
saved connections, AI profiles the admin configures."""
from __future__ import annotations

import asyncio
import os
from typing import Callable

from fastapi import HTTPException, Request

from karna_console_core.stats import StatisticsBuilder, count_rule_actions
from karna_console_server.authz import AllowAll
from karna_console_server.deps import Deps, Principal, Scope, Settings
from karna_console_server.skill import SkillDirectory

from . import ai_profiles, auth, store
from .connections import KongConnections


class BearerIdentity:
    """The one admin, signed in with the bearer token auth.py issues. The
    principal's id is the admin's email, as the change log has always recorded."""

    def principal(self, request: Request) -> Principal | None:
        authorization = request.headers.get("authorization")
        token = None
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        email = auth.verify_token(token)
        return Principal(id=email, name=email) if email else None


class FileChangeLog:
    def append(self, principal: Principal, entry: dict) -> None:
        auth.append_change(entry)

    def read(self, principal: Principal, limit: int) -> list[dict]:
        return auth.read_changes(limit)


def _in_scope(event: dict, scope: Scope) -> bool:
    return scope is None or ((event.get("service") or {}).get("id") in scope)


class SqliteEvents:
    """The local event store. The admin sees every service, so the scope is
    always None here; a narrower one is applied after the query (fewer than
    `limit` records may come back) to keep the interface's promise."""

    SCOPED_QUERY_FACTOR = 10
    RULE_ACTIONS_SCAN = 5000       # recent events the rule_stats tool counts

    def for_principal(self, principal: Principal) -> "SqliteEvents":
        return self       # one admin: every stored event

    def statistics(self, scope: Scope, start_ms: int, end_ms: int) -> dict:
        """Every stored event of the window, read in batches and counted here."""
        builder = StatisticsBuilder(start_ms, end_ms)
        for ev in store.events_between(start_ms, end_ms):
            if _in_scope(ev, scope):
                builder.add(ev)
        return builder.result()

    def rule_actions(self, scope: Scope, service, since_ms, limit) -> tuple[int, list[dict]]:
        events = self.query(scope, service, None, None, None, since_ms, None, self.RULE_ACTIONS_SCAN)
        return count_rule_actions(events, limit)

    def query(self, scope: Scope, service, rule_id, client_ip, action, since_ms, path_contains,
              limit) -> list[dict]:
        if scope is None:
            return store.query_events(service, rule_id, client_ip, action, since_ms, path_contains, limit)
        events = store.query_events(service, rule_id, client_ip, action, since_ms, path_contains,
                                    limit * self.SCOPED_QUERY_FACTOR)
        return [ev for ev in events if _in_scope(ev, scope)][:limit]

    def get(self, scope: Scope, request_id: str) -> dict | None:
        event = store.get_event(request_id)
        return event if event is not None and _in_scope(event, scope) else None

    def describe(self) -> tuple[dict, list[dict]]:
        st = store.stats()
        ttl_days = store.get_ttl_days()
        log_store = {"engine": "sqlite", "ttl_days": ttl_days, "count": st["count"],
                     "oldest": st["oldest"], "newest": st["newest"], "db_bytes": st["db_bytes"]}
        log_sources = [{"id": "sqlite", "name": "Event store (SQLite)",
                        "detail": f"{st['count']} events · {ttl_days}-day TTL",
                        "format": "audit v2 · ingested from files", "on": True}]
        return log_store, log_sources


class StoreConversations:
    """One admin: every conversation is theirs."""

    def for_principal(self, principal: Principal) -> "StoreConversationsView":
        return StoreConversationsView()


class StoreConversationsView:
    """The store module's assistant functions, looked up on each call. Only the
    Conversations interface is reachable: the shared server never gets the rest
    of the store (events, settings, AI profiles)."""

    METHODS = frozenset({
        "list_conversations", "get_conversation", "create_conversation", "set_conversation_profile",
        "delete_conversation", "add_assistant_message", "add_assistant_activity", "add_assistant_proposal",
        "get_assistant_proposal", "transition_assistant_proposal", "append_transcript", "get_transcript",
        "add_assistant_action", "get_assistant_action", "transition_assistant_action", "expire_pending_actions",
    })

    def __getattr__(self, name: str):
        if name not in self.METHODS:
            raise AttributeError(name)
        return getattr(store, name)


class SavedProfiles:
    def list(self, principal: Principal) -> list[dict]:
        return [{"id": p["id"], "name": p["name"], "model": p["model"], "is_default": bool(p["is_default"]),
                 "local": bool(ai_profiles.PROVIDERS.get(p["provider"], {}).get("local"))}
                for p in store.list_ai_profiles()]

    def resolve(self, principal: Principal, profile_id: str) -> tuple[dict, str | None]:
        return ai_profiles.saved_with_key(profile_id)


class Retention:
    """Event retention: read and changed from Settings, and by the assistant
    when the user authorizes it."""

    def __init__(self, kong: KongConnections, auditlog_dir: str):
        self.kong = kong
        self.auditlog_dir = auditlog_dir
        self.invalidate_dashboard: Callable[..., None] = lambda events=False: None   # set once the console exists

    def describe(self) -> dict:
        st = store.stats()
        connection = self.kong.connection()
        return {"event_retention_days": store.get_ttl_days(), "stored_events": st["count"],
                "kong_connection": {"name": connection["name"], "url": self.kong.url(connection)}}

    def retention_days(self) -> int:
        return store.get_ttl_days()

    async def set_retention(self, days, actor: str) -> dict:
        before = store.get_ttl_days()
        try:
            days = store.set_ttl_days(int(days))
        except (ValueError, TypeError) as e:
            raise HTTPException(status_code=422, detail=str(e) or "ttl_days must be an integer")
        removed = await asyncio.to_thread(store.cleanup_ttl)
        self.invalidate_dashboard(events=True)
        auth.append_change({"actor": actor, "action": "logs_ttl_update", "service": "—",
                            "before": {"ttl_days": before}, "after": {"ttl_days": days},
                            "detail": {"pruned": removed}})
        return {"ok": True, "ttl_days": days, "pruned": removed}


def build_deps() -> tuple[Deps, KongConnections, Retention]:
    """Everything configured from the environment, as the container sets it."""
    kong = KongConnections()
    retention = Retention(kong, os.getenv("KARNA_AUDITLOG_DIR", "/var/log/karna"))
    deps = Deps(
        identity=BearerIdentity(),
        authz=AllowAll(),
        changes=FileChangeLog(),
        events=SqliteEvents(),
        kong=kong,
        conversations=StoreConversations(),
        models=SavedProfiles(),
        skill=SkillDirectory(os.getenv("KARNA_SKILL_DIR", "/app/skills/karna")),
        settings=Settings(
            crs_version=os.getenv("KARNA_CRS_VERSION", "4.x"),
            max_events=int(os.getenv("KARNA_MAX_EVENTS", "300")),
            cache_ttl=float(os.getenv("KARNA_CACHE_TTL", "4")),
            statistics_ttl=float(os.getenv("KARNA_STATS_TTL", "10")),
            kong_inventory_ttl=float(os.getenv("KARNA_KONG_INVENTORY_TTL", "300")),
        ),
        console_settings=retention,
        capabilities={
            "identity": "single-admin",
            "setup": True,
            "kong_connections": True,
            "ai_profiles": True,
            "retention": {"editable": True, "min_days": store.TTL_MIN_DAYS, "max_days": store.TTL_MAX_DAYS},
        },
    )
    return deps, kong, retention
