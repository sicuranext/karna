"""Routes only the self-hosted console has: the admin account, AI provider
profiles, Kong connections, the first-run setup flag and the event store."""
from __future__ import annotations

import asyncio
import sqlite3

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from karna_console_server import Console
from karna_console_server.deps import Principal

from . import ai_profiles, auth, setup, store
from . import kong_connection as kong_target
from .connections import KongConnections, probe_metadata, public_connection, validate_entry
from .deps import Retention


def _auth_error(e: auth.AuthError):
    return JSONResponse({"detail": e.detail}, status_code=e.status)


def account_router(console: Console) -> APIRouter:
    router = APIRouter()
    require = Depends(console.require_auth())
    throttle = auth.Throttle()

    async def throttled(request: Request, fn, *args):
        """Run a blocking credential check off the event loop, counting failures.
        The lockout is global (see auth.Throttle)."""
        wait = throttle.wait()
        if wait:
            return JSONResponse({"detail": f"Sign-in is locked after too many failed attempts. Try again in {wait} s."},
                                status_code=429, headers={"Retry-After": str(wait)})
        try:
            result = await asyncio.to_thread(fn, *args)
        except auth.AuthError as e:
            if e.status in (401, 403):
                throttle.failure()
            return _auth_error(e)
        throttle.success()
        return result

    @router.get("/api/auth/status")
    async def auth_status():
        registered = auth.account_exists()
        return {"registered": registered, "setup_token_required": not registered}

    @router.post("/api/auth/register")
    async def auth_register(request: Request, payload: dict = Body(...)):
        email = payload.get("email", "")
        out = await throttled(request, auth.register, email, payload.get("password", ""),
                              payload.get("setup_token", ""))
        if isinstance(out, JSONResponse):
            return out
        return {"token": out, "email": email.strip().lower()}

    @router.post("/api/auth/login")
    async def auth_login(request: Request, payload: dict = Body(...)):
        email = payload.get("email", "")
        out = await throttled(request, auth.check_login, email, payload.get("password", ""))
        if isinstance(out, JSONResponse):
            return out
        return {"token": out, "email": email.strip().lower()}

    @router.post("/api/auth/logout")
    async def auth_logout(principal: Principal = require):
        """Sign out everywhere: every token issued so far stops working."""
        auth.revoke_sessions()
        auth.append_change({"actor": principal.id, "action": "sessions_revoked", "service": "—", "before": None, "after": None})
        return {"ok": True}

    @router.post("/api/auth/password")
    async def auth_password(request: Request, payload: dict = Body(...), principal: Principal = require):
        out = await throttled(request, auth.change_password, principal.id, payload.get("current_password", ""),
                              payload.get("new_password", ""))
        if isinstance(out, JSONResponse):
            return out
        auth.append_change({"actor": principal.id, "action": "password_changed", "service": "—", "before": None, "after": None})
        return {"token": out, "email": principal.id}

    @router.get("/api/auth/me")
    async def auth_me(principal: Principal = require):
        return {"email": principal.id}

    return router


def ai_profiles_router(console: Console) -> APIRouter:
    router = APIRouter()
    require = Depends(console.require_auth())

    @router.get("/api/ai/providers")
    async def ai_provider_catalog(principal: Principal = require):
        return {"providers": ai_profiles.provider_catalog()}

    @router.get("/api/ai/profiles")
    async def ai_profile_list(principal: Principal = require):
        return {"profiles": store.list_ai_profiles()}

    @router.post("/api/ai/profiles")
    async def ai_profile_save(payload: dict = Body(...), principal: Principal = require):
        existing = None
        if payload.get("id"):
            existing = store.get_ai_profile(str(payload["id"]))
            if not existing:
                raise HTTPException(status_code=404, detail="AI profile not found.")
        profile, cipher, keep_key = ai_profiles.normalize(payload, existing)
        try:
            saved = store.save_ai_profile(profile, cipher, keep_api_key=keep_key)
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="An AI profile with this name already exists.") from exc
        auth.append_change({
            "actor": principal.id,
            "action": "ai_profile_update" if existing else "ai_profile_create",
            "service": "—",
            "detail": {
                "id": saved["id"], "name": saved["name"], "provider": saved["provider"],
                "model": saved["model"], "api_key_configured": saved["api_key_configured"],
                "is_default": saved["is_default"],
            },
        })
        return {"ok": True, "profile": saved}

    @router.post("/api/ai/profiles/test")
    async def ai_profile_test(payload: dict = Body(...), principal: Principal = require):
        existing = store.get_ai_profile(str(payload.get("id"))) if payload.get("id") else None
        if payload.get("id") and not existing:
            raise HTTPException(status_code=404, detail="AI profile not found.")
        profile, cipher, keep_key = ai_profiles.normalize(payload, existing)
        if cipher:
            api_key = auth.decrypt_credential(cipher)
        elif keep_key and existing:
            _, api_key = ai_profiles.saved_with_key(existing["id"])
        else:
            api_key = None
        return await ai_profiles.probe(profile, api_key)

    @router.delete("/api/ai/profiles/{profile_id}")
    async def ai_profile_delete(profile_id: str, principal: Principal = require):
        removed = store.delete_ai_profile(profile_id)
        if not removed:
            raise HTTPException(status_code=404, detail="AI profile not found.")
        auth.append_change({"actor": principal.id, "action": "ai_profile_remove", "service": "—",
                            "detail": removed})
        return {"ok": True}

    return router


def kong_connections_router(console: Console, kong: KongConnections) -> APIRouter:
    router = APIRouter()
    require = Depends(console.require_auth())

    @router.get("/api/kong/connection")
    async def kong_connection(principal: Principal = require):
        return kong.connection_response()

    @router.get("/api/kong/connections")
    async def kong_connections(principal: Principal = require):
        records, active_id = kong.state()
        return {
            "active_id": active_id,
            "connections": [public_connection(record, active_id) for record in records],
            "token_configured": bool(kong.token),
        }

    @router.post("/api/kong/connections")
    async def save_kong_connection(payload: dict = Body(...), principal: Principal = require):
        entry = validate_entry(payload)
        record, _ = kong.upsert(entry)
        console.invalidate()
        auth.append_change({"actor": principal.id, "action": "kong_connection_save", "service": "—",
                            "detail": {"id": record["id"], "name": record["name"], "url": kong_target.url(record)}})
        records, active_id = kong.state()
        return {"ok": True, "connection": public_connection(record, active_id),
                "connections": [public_connection(item, active_id) for item in records], "active_id": active_id}

    @router.post("/api/kong/connections/test-activate")
    @router.post("/api/kong/connection/test")
    async def test_kong_connection(payload: dict = Body(...), principal: Principal = require):
        entry = validate_entry(payload)
        result = await kong.probe(entry)
        candidate = {**entry, "id": entry.get("id") or "candidate", "source": "candidate"}
        if not result.get("connected"):
            return {**public_connection(candidate), **result, "activated": False}
        record, before_active = kong.upsert(entry, probe=result, activate=True)
        console.invalidate()
        auth.append_change({"actor": principal.id, "action": "kong_connection_activate", "service": "—",
                            "before": {"name": before_active["name"], "url": kong_target.url(before_active)},
                            "after": {"name": record["name"], "url": kong_target.url(record)}})
        return {**public_connection(record, record["id"]), **result, "activated": True, "ok": True}

    @router.post("/api/kong/connections/{connection_id}/activate")
    async def activate_kong_connection(connection_id: str, principal: Principal = require):
        record, records, active_id = kong.saved(connection_id)
        result = await kong.probe(record)
        if not result.get("connected"):
            return {**public_connection(record, active_id), **result, "activated": False}
        before_active = next(item for item in records if item["id"] == active_id)
        index = next(index for index, item in enumerate(records) if item["id"] == connection_id)
        record["metadata"] = probe_metadata(result)
        record["last_tested_at"] = result["last_tested_at"]
        records[index] = record
        kong.persist(records, connection_id)
        console.invalidate()
        auth.append_change({"actor": principal.id, "action": "kong_connection_activate", "service": "—",
                            "before": {"name": before_active["name"], "url": kong_target.url(before_active)},
                            "after": {"name": record["name"], "url": kong_target.url(record)}})
        return {**public_connection(record, connection_id), **result, "activated": True, "ok": True}

    @router.delete("/api/kong/connections/{connection_id}")
    async def delete_kong_connection(connection_id: str, principal: Principal = require):
        record, records, active_id = kong.saved(connection_id)
        if connection_id == active_id:
            raise HTTPException(status_code=409, detail="Activate another Kong before removing this connection")
        records = [item for item in records if item["id"] != connection_id]
        kong.persist(records, active_id)
        auth.append_change({"actor": principal.id, "action": "kong_connection_remove", "service": "—",
                            "detail": {"id": record["id"], "name": record["name"], "url": kong_target.url(record)}})
        return {"ok": True}

    @router.patch("/api/kong/connection")
    async def update_kong_connection(payload: dict = Body(...), principal: Principal = require):
        current = kong.connection()
        entry = validate_entry({"id": current["id"], "name": payload.get("name", current["name"]),
                                "protocol": payload.get("protocol"), "host": payload.get("host"),
                                "port": payload.get("port")})
        before = kong.connection_response(current)
        saved, _ = kong.upsert(entry, activate=True)
        after = kong.connection_response(saved)
        console.invalidate()
        auth.append_change({"actor": principal.id, "action": "kong_connection_update", "service": "—",
                            "before": {"name": before["name"], "url": before["url"]},
                            "after": {"name": after["name"], "url": after["url"]}})
        return {"ok": True, **after}

    return router


def settings_router(console: Console, retention: Retention) -> APIRouter:
    router = APIRouter()
    require = Depends(console.require_auth())

    # ---- first-run setup ----
    @router.get("/api/setup")
    async def setup_state(principal: Principal = require):
        return await setup.setup_state(principal.id)

    @router.post("/api/setup/complete")
    async def setup_complete(payload: dict = Body(default={}), principal: Principal = require):
        return await setup.setup_complete(payload, principal.id)

    # ---- log store: retention (TTL) + purge ----
    @router.get("/api/logs/config")
    async def logs_config(principal: Principal = require):
        st = store.stats()
        return {"ttl_days": store.get_ttl_days(), "count": st["count"], "max_events": st["max_events"],
                "oldest": st["oldest"], "newest": st["newest"], "db_bytes": st["db_bytes"]}

    @router.patch("/api/logs/config")
    async def logs_set_ttl(payload: dict = Body(...), principal: Principal = require):
        if "ttl_days" not in payload:
            raise HTTPException(status_code=422, detail="ttl_days required")
        return await retention.set_retention(payload["ttl_days"], principal.id)

    @router.post("/api/logs/purge")
    async def logs_purge(payload: dict = Body(default={}), principal: Principal = require):
        if payload.get("confirm") is not True:
            raise HTTPException(status_code=400, detail="purge requires confirm:true")
        res = await asyncio.to_thread(store.purge, retention.auditlog_dir)
        console.invalidate_dashboard(events=True)
        auth.append_change({"actor": principal.id, "action": "logs_purge", "service": "—",
                            "detail": {"events": res["events"], "files": res["files"]}})
        return {"ok": True, **res}

    return router
