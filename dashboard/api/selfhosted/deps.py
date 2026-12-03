"""The self-hosted implementations of the shared server's interfaces: one
admin with a bearer token, events in the local SQLite store, Kong through the
saved connections, AI profiles the admin configures."""
from __future__ import annotations

import asyncio
import os
from typing import Callable

from fastapi import HTTPException, Request

from karna_console_server.deps import Deps, Settings
from karna_console_server.skill import SkillDirectory

from . import ai_profiles, auth, store
from .connections import KongConnections


class BearerIdentity:
    def principal(self, request: Request) -> str | None:
        authorization = request.headers.get("authorization")
        token = None
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        return auth.verify_token(token)


class FileChangeLog:
    def append(self, entry: dict) -> None:
        auth.append_change(entry)

    def read(self, limit: int) -> list[dict]:
        return auth.read_changes(limit)


class SqliteEvents:
    def __init__(self, max_files: int):
        self.max_files = max_files

    def recent(self) -> list[dict]:
        """Newest audit log v2 records first, from the SQLite store, capped."""
        return store.recent_events(self.max_files)

    def query(self, service, rule_id, client_ip, action, since_ms, path_contains, limit) -> list[dict]:
        return store.query_events(service, rule_id, client_ip, action, since_ms, path_contains, limit)

    def get(self, request_id: str) -> dict | None:
        return store.get_event(request_id)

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
    def resolve(self, profile_id: str) -> tuple[dict, str | None]:
        return ai_profiles.saved_with_key(profile_id)


class Retention:
    """Event retention: read and changed from Settings, and by the assistant
    when the user authorizes it."""

    def __init__(self, kong: KongConnections, auditlog_dir: str):
        self.kong = kong
        self.auditlog_dir = auditlog_dir
        self.invalidate_dashboard: Callable[[], None] = lambda: None   # set once the console exists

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
        self.invalidate_dashboard()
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
        changes=FileChangeLog(),
        events=SqliteEvents(int(os.getenv("KARNA_MAX_AUDIT_FILES", "3000"))),
        kong=kong,
        conversations=StoreConversations(),
        models=SavedProfiles(),
        skill=SkillDirectory(os.getenv("KARNA_SKILL_DIR", "/app/skills/karna")),
        settings=Settings(
            crs_version=os.getenv("KARNA_CRS_VERSION", "4.x"),
            max_events=int(os.getenv("KARNA_MAX_EVENTS", "300")),
            cache_ttl=float(os.getenv("KARNA_CACHE_TTL", "4")),
            kong_inventory_ttl=float(os.getenv("KARNA_KONG_INVENTORY_TTL", "300")),
        ),
        console_settings=retention,
    )
    return deps, kong, retention
