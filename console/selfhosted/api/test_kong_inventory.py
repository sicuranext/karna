import unittest
from unittest.mock import AsyncMock, patch

import httpx

import app
from karna_console_server import kong as server_kong


class KongInventoryPaginationTests(unittest.IsolatedAsyncioTestCase):
    async def test_follows_all_same_origin_cursor_pages(self):
        requested = []

        def handler(request):
            requested.append(str(request.url))
            if request.url.params.get("offset") == "page-2":
                return httpx.Response(200, json={"data": [{"id": "second"}]})
            return httpx.Response(200, json={
                "data": [{"id": "first"}],
                "next": "/plugins?offset=page-2&size=1000",
            })

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            rows = await server_kong.fetch_pages(client, "https://kong.example.test:8444", "plugins")

        self.assertEqual([row["id"] for row in rows], ["first", "second"])
        self.assertEqual(len(requested), 2)

    async def test_rejects_cross_origin_pagination_cursor(self):
        def handler(_request):
            return httpx.Response(200, json={
                "data": [],
                "next": "https://attacker.example.test/plugins?offset=stolen",
            })

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            with self.assertRaisesRegex(ValueError, "changed origin"):
                await server_kong.fetch_pages(client, "https://kong.example.test", "plugins")

    def test_groups_crs_inventory_by_normalized_path(self):
        groups = server_kong.crs_inventory_groups([
            {"id": "one", "name": "karna", "config": {"crs_plugins_path": "/plugins"}},
            {"id": "two", "name": "karna", "config": {"crs_plugins_path": "/plugins/"}},
            {"id": "three", "name": "karna", "config": {}},
            {"id": "ignored", "name": "other", "config": {"crs_plugins_path": "/plugins"}},
        ])

        self.assertEqual(set(groups), {"/plugins/", "/opt/coreruleset-plugins/"})
        self.assertEqual([plugin["id"] for plugin in groups["/plugins/"]], ["one", "two"])

    async def test_repeated_forced_refresh_is_coalesced_for_a_short_interval(self):
        cached = {"connected": True, "services": []}
        previous = dict(app.console.kong.cache)
        app.console.kong.cache.update({
            "ts": server_kong.time.monotonic(),
            "key": "https://kong.example.test",
            "data": cached,
            "task": None,
            "generation": 0,
        })
        try:
            with patch.object(app.console.kong, "url", return_value="https://kong.example.test"), \
                    patch.object(app.console.kong, "load_inventory", new=AsyncMock()) as load:
                result = await app.console.kong.refresh(force=True)
            self.assertIs(result, cached)
            load.assert_not_awaited()
        finally:
            app.console.kong.cache.clear()
            app.console.kong.cache.update(previous)


if __name__ == "__main__":
    unittest.main()
