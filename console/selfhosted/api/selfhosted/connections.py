"""Kong connections of the self-hosted console: the saved Admin API endpoints,
which one is active, and the Admin API token, which is bound to one origin
chosen by the operator. `KongConnections` is the KongAccess the shared server
uses."""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
import uuid

import httpx
from fastapi import HTTPException

from karna_console_core import egress
from karna_console_server.kong import fetch_pages

from . import kong_connection as kong_target
from . import store

_KONG_LEGACY_KEYS = ("kong_protocol", "kong_host", "kong_port")
_KONG_CONNECTIONS_KEY = "kong_connections"
_KONG_ACTIVE_KEY = "kong_active_id"
_KONG_ALL_SETTING_KEYS = (*_KONG_LEGACY_KEYS, _KONG_CONNECTIONS_KEY, _KONG_ACTIVE_KEY)
KONG_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
MAX_KONG_CONNECTIONS = 32
_KONG_VERSION_RE = re.compile(r"[0-9][0-9A-Za-z.+_-]{0,63}")
_KONG_HOSTNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")


class KongConnections:
    def __init__(self, default_url: str | None = None, token: str | None = None, token_origin: str | None = None):
        self.default_url = (default_url if default_url is not None
                            else os.getenv("KONG_ADMIN_URL", "http://kong:8001")).rstrip("/")
        self.token = token if token is not None else os.getenv("KONG_ADMIN_TOKEN", "")
        # The Admin API token is bound to one origin chosen by the operator, never to
        # whatever host the active (UI-editable) connection points at: otherwise a
        # session could send the token to any server it names.
        self.token_origin_setting = (token_origin if token_origin is not None
                                     else os.getenv("KONG_ADMIN_TOKEN_ORIGIN", ""))

    # ---- saved connections ----
    def fallback(self, saved: dict[str, str]) -> dict:
        default = kong_target.from_url(self.default_url)
        source = "environment"
        connection = default
        if all(key in saved for key in _KONG_LEGACY_KEYS):
            try:
                connection = kong_target.validate({
                    "protocol": saved["kong_protocol"],
                    "host": saved["kong_host"],
                    "port": saved["kong_port"],
                })
                source = "legacy"
            except ValueError:
                pass
        return {
            "id": source,
            "name": "Default Kong" if source == "environment" else "Kong",
            **connection,
            "source": source,
        }

    @staticmethod
    def normalize_record(raw) -> dict | None:
        if not isinstance(raw, dict):
            return None
        record_id = raw.get("id")
        if not isinstance(record_id, str) or not KONG_ID_RE.fullmatch(record_id):
            return None
        try:
            name = kong_target.validate_name(raw.get("name"))
            connection = kong_target.validate({key: raw.get(key) for key in ("protocol", "host", "port")})
        except ValueError:
            return None
        record = {"id": record_id, "name": name, **connection, "source": "settings"}
        metadata = raw.get("metadata")
        if isinstance(metadata, dict):
            clean = {}
            for key in ("version", "hostname"):
                value = metadata.get(key)
                if isinstance(value, str) and value:
                    clean[key] = value[:128]
            for key in ("services_count", "karna_plugins_count"):
                value = metadata.get(key)
                if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                    clean[key] = value
            if clean:
                record["metadata"] = clean
        tested = raw.get("last_tested_at")
        if isinstance(tested, int) and not isinstance(tested, bool) and tested > 0:
            record["last_tested_at"] = tested
        return record

    def state(self) -> tuple[list[dict], str]:
        saved = store.get_settings(_KONG_ALL_SETTING_KEYS)
        records = []
        try:
            raw_records = json.loads(saved.get(_KONG_CONNECTIONS_KEY, "[]"))
        except (TypeError, ValueError):
            raw_records = []
        if isinstance(raw_records, list):
            for raw in raw_records[:MAX_KONG_CONNECTIONS]:
                record = self.normalize_record(raw)
                if record and all(existing["id"] != record["id"] for existing in records):
                    records.append(record)
        if not records:
            records = [self.fallback(saved)]
        active_id = saved.get(_KONG_ACTIVE_KEY)
        if not isinstance(active_id, str) or all(record["id"] != active_id for record in records):
            active_id = records[0]["id"]
        return records, active_id

    @staticmethod
    def persist(records: list[dict], active_id: str) -> None:
        persisted = []
        for record in records:
            persisted.append({key: value for key, value in record.items() if key != "source"})
        store.set_settings({
            _KONG_CONNECTIONS_KEY: json.dumps(persisted, separators=(",", ":")),
            _KONG_ACTIVE_KEY: active_id,
        })

    # ---- KongAccess ----
    def for_principal(self, principal) -> "KongConnections":
        return self       # one admin, one active connection

    def connection(self) -> dict:
        records, active_id = self.state()
        return next(record for record in records if record["id"] == active_id)

    def url(self, connection: dict | None = None) -> str:
        return kong_target.url(connection or self.connection())

    def token_origin(self) -> str | None:
        """The only origin that receives the Admin API token (None when no token is set)."""
        if not self.token:
            return None
        raw = self.token_origin_setting or self.default_url
        try:
            return kong_target.url(kong_target.parse_url(raw))
        except ValueError:
            return None          # misconfigured: send the token nowhere

    def headers(self, connection: dict | None = None) -> dict:
        """Admin API headers for a request to `connection` (default: the active one)."""
        origin = self.token_origin()
        target = kong_target.url(connection or self.connection())
        return {"Kong-Admin-Token": self.token} if origin and target == origin else {}

    def public(self, connection: dict) -> dict:
        return public_connection(connection, connection["id"])

    # ---- management ----
    def connection_response(self, connection: dict | None = None) -> dict:
        connection = connection or self.connection()
        return {
            **public_connection(connection, connection["id"]),
            "token_configured": bool(self.token),
            "token_applies": bool(self.headers(connection)),
        }

    async def probe(self, connection: dict) -> dict:
        """Confirm a Kong Admin API and collect a small, non-sensitive inventory."""
        url = kong_target.url(connection)
        try:
            async with egress.client(timeout=4.0, headers=self.headers(connection)) as client:
                response = await client.get(f"{url}/")
                response.raise_for_status()
                body = response.json()
                services, plugins = await asyncio.gather(
                    fetch_pages(client, url, "services"),
                    fetch_pages(client, url, "plugins"),
                    return_exceptions=True,
                )
            # Only values shaped like Kong's go back to the browser, so the probe
            # cannot be used to read arbitrary content from another server.
            version = body.get("version") if isinstance(body, dict) else None
            if not isinstance(version, str) or not _KONG_VERSION_RE.fullmatch(version):
                return {"connected": False, "detail": "The endpoint responded but does not look like a Kong Admin API."}
            result = {
                "connected": True,
                "detail": "Kong Admin API reachable",
                "version": version,
                "last_tested_at": int(time.time()),
            }
            hostname = body.get("hostname")
            if isinstance(hostname, str) and _KONG_HOSTNAME_RE.fullmatch(hostname):
                result["hostname"] = hostname
            if isinstance(services, list):
                result["services_count"] = len(services)
            if isinstance(plugins, list):
                result["karna_plugins_count"] = sum(1 for plugin in plugins if plugin.get("name") == "karna")
            return result
        except httpx.HTTPStatusError as exc:
            return {"connected": False, "detail": f"Kong Admin API returned HTTP {exc.response.status_code}."}
        except (httpx.HTTPError, TypeError, ValueError):
            return {"connected": False, "detail": "Could not reach a Kong Admin API at this endpoint."}

    def upsert(self, entry: dict, probe: dict | None = None, activate: bool = False) -> tuple[dict, dict]:
        records, active_id = self.state()
        before_active = dict(next(item for item in records if item["id"] == active_id))
        record_id = entry.get("id")
        existing_index = (next((index for index, record in enumerate(records) if record["id"] == record_id), None)
                          if record_id else None)
        if record_id and existing_index is None:
            raise HTTPException(status_code=404, detail="Saved Kong connection not found")
        if any(record["name"].casefold() == entry["name"].casefold() and record["id"] != record_id
               for record in records):
            raise HTTPException(status_code=409, detail="A Kong connection with this name already exists")
        if existing_index is None:
            if len(records) >= MAX_KONG_CONNECTIONS:
                raise HTTPException(status_code=409,
                                    detail=f"At most {MAX_KONG_CONNECTIONS} Kong connections can be saved")
            record_id = uuid.uuid4().hex
            record = {"id": record_id, "name": entry["name"],
                      **{key: entry[key] for key in ("protocol", "host", "port")}, "source": "settings"}
            records.append(record)
            existing_index = len(records) - 1
        else:
            previous = records[existing_index]
            record = {
                "id": record_id,
                "name": entry["name"],
                **{key: entry[key] for key in ("protocol", "host", "port")},
                "source": "settings",
            }
            if "metadata" in previous:
                record["metadata"] = previous["metadata"]
            if "last_tested_at" in previous:
                record["last_tested_at"] = previous["last_tested_at"]
            records[existing_index] = record
        if probe and probe.get("connected"):
            record["metadata"] = probe_metadata(probe)
            record["last_tested_at"] = probe["last_tested_at"]
            records[existing_index] = record
        if activate:
            active_id = record_id
        self.persist(records, active_id)
        return record, before_active

    def saved(self, connection_id: str) -> tuple[dict, list[dict], str]:
        if not KONG_ID_RE.fullmatch(connection_id):
            raise HTTPException(status_code=404, detail="Saved Kong connection not found")
        records, active_id = self.state()
        record = next((item for item in records if item["id"] == connection_id), None)
        if not record:
            raise HTTPException(status_code=404, detail="Saved Kong connection not found")
        return record, records, active_id


def public_connection(connection: dict, active_id: str | None = None) -> dict:
    return {
        "id": connection["id"],
        "name": connection["name"],
        "protocol": connection["protocol"],
        "host": connection["host"],
        "port": connection["port"],
        "url": kong_target.url(connection),
        "source": connection.get("source", "settings"),
        "active": connection["id"] == active_id if active_id is not None else False,
        "metadata": connection.get("metadata", {}),
        "last_tested_at": connection.get("last_tested_at"),
    }


def validate_entry(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Connection settings must be an object")
    unsupported = set(payload) - {"id", "name", "protocol", "host", "port"}
    if unsupported:
        raise HTTPException(status_code=422, detail=f"Unsupported connection fields: {', '.join(sorted(unsupported))}")
    try:
        name = kong_target.validate_name(payload.get("name"))
        connection = kong_target.validate({key: payload.get(key) for key in ("protocol", "host", "port")})
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    record_id = payload.get("id")
    if record_id is not None and (not isinstance(record_id, str) or not KONG_ID_RE.fullmatch(record_id)):
        raise HTTPException(status_code=422, detail="id is invalid")
    return {"id": record_id, "name": name, **connection}


def probe_metadata(result: dict) -> dict:
    metadata = {}
    for key in ("version", "hostname", "services_count", "karna_plugins_count"):
        if key in result:
            metadata[key] = result[key]
    return metadata
