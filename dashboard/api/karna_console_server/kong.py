"""The console's Kong Admin API client: the cached inventory of services,
routes and Karna plugins, and the calls the routers make. Where Kong is and
which headers it gets come from the edition's KongTarget."""
from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from urllib.parse import urljoin, urlsplit

import httpx
from fastapi import HTTPException

from karna_console_core import egress

from .deps import KongTarget

PLUGIN_NOT_FOUND = "Karna plugin not found"

KONG_FORCE_REFRESH_MIN_INTERVAL = 5.0
KONG_PAGE_SIZE = 1000
KONG_MAX_PAGES = 100


def page_url(admin_url: str, next_value: str) -> str:
    """Resolve a Kong pagination cursor without allowing it to change origin."""
    base = admin_url.rstrip("/") + "/"
    candidate = urljoin(base, next_value)
    expected = urlsplit(base)
    actual = urlsplit(candidate)
    if actual.scheme != expected.scheme or actual.netloc != expected.netloc:
        raise ValueError("Kong pagination cursor changed origin")
    return candidate


async def fetch_pages(client: httpx.AsyncClient, admin_url: str, resource: str) -> list[dict]:
    """Read every cursor page for one Kong Admin API collection."""
    url = f"{admin_url.rstrip('/')}/{resource.lstrip('/')}?size={KONG_PAGE_SIZE}"
    rows: list[dict] = []
    seen: set[str] = set()
    for _ in range(KONG_MAX_PAGES):
        if url in seen:
            raise ValueError("Kong returned a repeated pagination cursor")
        seen.add(url)
        response = await client.get(url)
        response.raise_for_status()
        body = response.json()
        if not isinstance(body, dict):
            raise ValueError("Kong collection response is not an object")
        page = body.get("data", [])
        if not isinstance(page, list):
            raise ValueError("Kong collection data is not an array")
        rows.extend(item for item in page if isinstance(item, dict))
        next_value = body.get("next")
        if not next_value:
            return rows
        if not isinstance(next_value, str):
            raise ValueError("Kong pagination cursor is not a string")
        url = page_url(admin_url, next_value)
    raise ValueError("Kong pagination exceeded the safety limit")


def crs_inventory_groups(plugins: list[dict]) -> dict[str, list[dict]]:
    """Group Karna instances that read the same CRS plugin directory."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for plugin in plugins:
        if plugin.get("name") != "karna" or not plugin.get("id"):
            continue
        path = (plugin.get("config") or {}).get("crs_plugins_path") or "/opt/coreruleset-plugins/"
        if not isinstance(path, str) or not path:
            path = "/opt/coreruleset-plugins/"
        normalized = path if path.endswith("/") else f"{path}/"
        groups[normalized].append(plugin)
    return groups


class KongAdmin:
    def __init__(self, target: KongTarget, inventory_ttl: float = 300.0):
        self.target = target
        self.inventory_ttl = max(1.0, inventory_ttl)
        self.cache: dict = {"ts": 0.0, "key": None, "data": None, "task": None, "generation": 0}
        self.lock = asyncio.Lock()

    def url(self) -> str:
        return self.target.url()

    def headers(self, connection: dict | None = None) -> dict:
        return self.target.headers(connection)

    def client(self, timeout: float) -> httpx.AsyncClient:
        """A guarded client with the active target's headers."""
        return egress.client(timeout=timeout, headers=self.headers())

    # ---- inventory ----
    def empty_inventory(self) -> dict:
        return {
            "services": [],
            "karna_by_service": {},
            "routes_by_service": defaultdict(list),
            "crs_inventory_by_plugin": {},
            "connection": self.target.connection(),
            "connected": False,
        }

    async def load_inventory(self) -> dict:
        """Load the complete Kong topology and Karna configuration once."""
        headers = self.headers()
        out = self.empty_inventory()
        admin_url = self.url()
        try:
            async with egress.client(timeout=10.0, headers=headers) as client:
                svcs, routes, plugins = await asyncio.gather(
                    fetch_pages(client, admin_url, "services"),
                    fetch_pages(client, admin_url, "routes"),
                    fetch_pages(client, admin_url, "plugins"),
                )
        except (httpx.HTTPError, ValueError):
            return out
        out["connected"] = True
        out["services"] = svcs
        for r in routes:
            sid = (r.get("service") or {}).get("id")
            if sid:
                out["routes_by_service"][sid].append(r)
        out["karna_plugin_id_by_service"] = {}
        for p in plugins:
            if p.get("name") == "karna":
                sid = (p.get("service") or {}).get("id")
                if sid:
                    out["karna_by_service"][sid] = p.get("config", {})
                    out["karna_plugin_id_by_service"][sid] = p.get("id")

        inventory_groups = crs_inventory_groups(plugins)
        if inventory_groups:
            representatives = [group[0] for group in inventory_groups.values()]
            async with egress.client(timeout=10.0, headers=headers) as client:
                inventory_results = await asyncio.gather(*(
                    client.get(f"{admin_url}/karna/crs-plugins/{plugin['id']}")
                    for plugin in representatives
                ), return_exceptions=True)
            for group, result in zip(inventory_groups.values(), inventory_results):
                if isinstance(result, httpx.Response) and result.status_code == 200:
                    try:
                        inventory = result.json()
                    except ValueError:
                        continue
                    if isinstance(inventory, dict) and isinstance(inventory.get("plugins"), list):
                        for plugin in group:
                            out["crs_inventory_by_plugin"][plugin["id"]] = inventory
        return out

    async def refresh(self, force: bool = False) -> dict:
        """Refresh the shared inventory cache, coalescing concurrent refreshes."""
        async with self.lock:
            key = self.url()
            now = time.monotonic()
            max_age = KONG_FORCE_REFRESH_MIN_INTERVAL if force else self.inventory_ttl
            if (self.cache["data"] is not None
                    and self.cache["key"] == key
                    and (now - self.cache["ts"]) < max_age):
                return self.cache["data"]
            generation = self.cache["generation"]
            data = await self.load_inventory()
            # Do not publish a response under a different target if the active
            # connection or plugin configuration changed while it was in flight.
            if key == self.url() and generation == self.cache["generation"]:
                self.cache.update({"ts": time.monotonic(), "key": key, "data": data})
            return data

    def _refresh_done(self, task: asyncio.Task) -> None:
        if self.cache.get("task") is task:
            self.cache["task"] = None
        try:
            task.result()
        except Exception:
            pass

    async def inventory(self, force: bool = False) -> dict:
        """Return cached topology; refresh stale data in the background."""
        key = self.url()
        now = time.monotonic()
        cached = self.cache.get("data")
        same_target = cached is not None and self.cache.get("key") == key
        fresh = same_target and (now - self.cache["ts"]) < self.inventory_ttl
        if force or not same_target:
            return await self.refresh(force=force)
        if fresh:
            return cached

        task = self.cache.get("task")
        if task is None or task.done():
            task = asyncio.create_task(self.refresh())
            self.cache["task"] = task
            task.add_done_callback(self._refresh_done)
        return cached

    def invalidate(self) -> None:
        self.cache.update({
            "ts": 0.0,
            "key": None,
            "data": None,
            "generation": self.cache["generation"] + 1,
        })

    # ---- calls ----
    async def call(self, method: str, path: str, body=None) -> tuple[int, object]:
        async with egress.client(timeout=8.0, headers=self.headers()) as client:
            response = await client.request(method, f"{self.url()}{path}",
                                            json=body if body is not None else None)
        try:
            data = response.json() if response.content else None
        except ValueError:
            data = response.text[:2000]
        return response.status_code, data

    async def get_plugin(self, client, plugin_id):
        r = await client.get(f"{self.url()}/plugins/{plugin_id}")
        if r.status_code != 200:
            raise HTTPException(status_code=404, detail=PLUGIN_NOT_FOUND)
        plugin = r.json()
        if plugin.get("name") != "karna":
            raise HTTPException(status_code=404, detail=PLUGIN_NOT_FOUND)
        return plugin

    async def service_name(self, client, service_id):
        if not service_id:
            return "—"
        try:
            r = await client.get(f"{self.url()}/services/{service_id}")
            return r.json().get("name") or service_id
        except (httpx.HTTPError, ValueError):
            return service_id

    async def patch_config(self, client, plugin_id, cfg):
        r = await client.patch(f"{self.url()}/plugins/{plugin_id}", json={"config": cfg})
        if r.status_code not in (200, 201):
            raise HTTPException(status_code=502, detail=f"Admin API rejected the change: {r.text[:200]}")
