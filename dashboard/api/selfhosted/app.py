"""The self-hosted console: the shared server with the self-hosted
implementations, its own routes, and a background loop that ingests Karna's
audit log files into the SQLite store."""
from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI

from karna_console_server import Console, create_app

from . import auth, store
from .deps import build_deps
from .routers import account_router, ai_profiles_router, kong_connections_router, settings_router


def _announce_setup_token() -> None:
    """Print how to create the admin while none exists (docker logs reads stdout)."""
    try:
        token, from_env = auth.ensure_setup_token()
    except auth.AuthError as exc:
        print(f"[karna-console] {exc.detail}", flush=True)
        return
    if not token:
        return
    shown = "the value of KARNA_DASH_SETUP_TOKEN" if from_env else token
    bar = "=" * 72
    print(f"""
{bar}
 Karna Console: first-run setup

 No administrator exists yet. Open the console in your browser and, to
 create the admin account, enter this one-time setup token:

     {shown}

 Only someone who can read this log can create the admin. The token stops
 working as soon as the admin exists.
{bar}
""", flush=True)


def _announce_config_warnings() -> None:
    secret = os.getenv("KARNA_DASH_SECRET")
    if secret and len(secret) < auth.SECRET_MIN_LENGTH:
        print(f"[karna-console] ERROR: KARNA_DASH_SECRET is shorter than {auth.SECRET_MIN_LENGTH} "
              "characters; sign-in will fail until it is fixed or unset.", flush=True)
    if not os.getenv("KARNA_DASH_CREDENTIAL_KEY"):
        print("[karna-console] note: KARNA_DASH_CREDENTIAL_KEY is not set, so the key that encrypts "
              "AI provider credentials is stored on the same /data volume as the credentials. "
              "Set it from a secret manager to keep the two apart.", flush=True)


async def ingest_loop(console: Console, auditlog_dir: str, interval: float):
    """Consume audit-log files into the SQLite store and prune by TTL."""
    while True:
        try:
            res = await asyncio.to_thread(store.ingest_dir, auditlog_dir)
            removed = await asyncio.to_thread(store.cleanup_ttl)
            # New or deleted events: the statistics are stale too. This console knows
            # when events arrive, so it never shows numbers older than one scan.
            if res.get("ingested") or removed:
                console.invalidate_dashboard(events=True)
        except Exception:
            pass
        await asyncio.sleep(interval)


def build_app() -> FastAPI:
    deps, kong, retention = build_deps()
    interval = float(os.getenv("KARNA_INGEST_INTERVAL", "5"))

    @asynccontextmanager
    async def lifespan(console: Console):
        try:
            store.init()
        except Exception:
            pass
        _announce_config_warnings()
        _announce_setup_token()
        task = asyncio.create_task(ingest_loop(console, retention.auditlog_dir, interval))
        try:
            yield
        finally:
            task.cancel()

    def routers(console: Console):
        retention.invalidate_dashboard = console.invalidate_dashboard
        return [account_router(console), ai_profiles_router(console),
                kong_connections_router(console, kong), settings_router(console, retention)]

    return create_app(deps, routers=routers, lifespan=lifespan)
