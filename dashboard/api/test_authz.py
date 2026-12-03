"""Authorization in the shared server, with a restricted principal.

The self-hosted edition allows everything to its one admin, so these tests
build the shared app with test doubles: an identity picked by a header, an
Authz with per-user actions and service scope, in-memory events, and the fake
Kong of the contract test with Karna on both of its services."""
from __future__ import annotations

import asyncio
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "contract"))

import fakes  # noqa: E402
from fastapi import HTTPException  # noqa: E402

from karna_console_core.errors import ToolError  # noqa: E402
from karna_console_core.stats import count_rule_actions, statistics_from_events  # noqa: E402
from karna_console_server import Deps, Settings, create_app  # noqa: E402
from karna_console_server.authz import ACTIONS, KONG_RAW  # noqa: E402
from karna_console_server.deps import Principal  # noqa: E402
from test_http_contract import _version_mismatch  # noqa: E402

SHOP, API = fakes.SHOP_ID, fakes.API_ID
API_KARNA = "66666666-6666-4666-8666-666666666666"
GLOBAL_KARNA = "77777777-7777-4777-8777-777777777777"


class HeaderIdentity:
    def principal(self, request):
        user = request.headers.get("x-test-user")
        return Principal(id=user, name=user.title()) if user else None


class TableAuthz:
    """user -> (allowed actions, visible services or None)."""

    def __init__(self, table):
        self.table = table

    def allows(self, principal, action, service_id=None):
        return action in self.table[principal.id][0]

    def visible_services(self, principal):
        return self.table[principal.id][1]


class MemoryChanges:
    def __init__(self):
        self.entries = []

    def append(self, principal, entry):
        self.entries.insert(0, entry)

    def read(self, principal, limit):
        return self.entries[:limit]


class MemoryEvents:
    def __init__(self, events):
        self.events = events

    def for_principal(self, principal):
        return self

    def _scoped(self, scope):
        return [e for e in self.events if scope is None or e["service"]["id"] in scope]

    def statistics(self, scope, start_ms, end_ms):
        return statistics_from_events(self._scoped(scope), start_ms, end_ms)

    def rule_actions(self, scope, service, since_ms, limit):
        return count_rule_actions(self._scoped(scope), limit)

    def query(self, scope, service, rule_id, client_ip, action, since_ms, path_contains, limit):
        out = [e for e in self._scoped(scope) if service in (None, e["service"]["name"], e["service"]["id"])]
        return out[:limit]

    def get(self, scope, request_id):
        return next((e for e in self._scoped(scope) if e["request_id"] == request_id), None)

    def describe(self):
        return {"engine": "memory"}, []


class FakeKongAccess:
    def __init__(self, url):
        self._url = url

    def for_principal(self, principal):
        return self

    def connection(self):
        return {"id": "fake", "name": "Fake Kong"}

    def url(self, connection=None):
        return self._url

    def headers(self, connection=None):
        return {}

    def public(self, connection):
        return {"id": connection["id"], "name": connection["name"]}


class NoConversations:
    def for_principal(self, principal):
        raise AssertionError("not used in these tests")


class NoModels:
    def list(self, principal):
        return []

    def resolve(self, principal, profile_id):
        raise AssertionError("not used in these tests")


class NoSkill:
    def overview(self):
        return ""

    def read(self, name):
        raise OSError


def event(rid, service_id, service_name):
    return {"request_id": rid, "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "service": {"id": service_id, "name": service_name}, "client": {"ip": "198.51.100.1"},
            "request": {"method": "GET", "uri": "/"}, "response": {"status": 403},
            "matches": [{"rule_id": "942100", "action": "block", "message": "SQL injection"}]}


ALL = set(ACTIONS)
USERS = {
    "owner": (ALL, None),
    "api-member": (ALL - {KONG_RAW}, frozenset({API})),
    "reader": ({"events.read", "config.read", "audit.read", "assistant.use"}, None),
    "blind": ({"config.read"}, None),
    "talker": ({"assistant.use"}, None),
    "scoped-raw": (ALL, frozenset({API})),
}


@unittest.skipIf(_version_mismatch(), _version_mismatch() or "")
class AuthzTests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        self.kong = fakes.FakeKong()
        api_rule = json.dumps({"id": "3001", "conditions": [{"variables": ["request.raw_path"], "op": "contains",
                                                              "value": "x"}], "action": {"log_only": {}}})
        self.kong.state["plugins"] += [
            {"id": API_KARNA, "name": "karna", "enabled": True, "service": {"id": API},
             "config": {"rules_request": [api_rule]}},
            {"id": GLOBAL_KARNA, "name": "karna", "enabled": True, "service": None, "config": {}},
        ]
        self.changes = MemoryChanges()
        deps = Deps(identity=HeaderIdentity(), authz=TableAuthz(USERS), changes=self.changes,
                    events=MemoryEvents([event("shop-1", SHOP, "shop"), event("api-1", API, "api")]),
                    kong=FakeKongAccess(self.kong.url), conversations=NoConversations(), models=NoModels(),
                    skill=NoSkill(), settings=Settings())
        self.app = create_app(deps)
        self.console = self.app.state.console
        self.client = TestClient(self.app)

    def tearDown(self):
        self.client.close()
        self.kong.stop()

    def get(self, user, path):
        return self.client.get(path, headers={"x-test-user": user})

    def send(self, user, method, path, body=None, params=None):
        return self.client.request(method, path, json=body, params=params, headers={"x-test-user": user})

    def kong_writes(self):
        return [e for e in self.kong.recorder.take() if e["method"] != "GET"]

    # ---- reads limited to the scope ----
    def test_dashboard_shows_only_the_services_in_scope(self):
        owner = self.get("owner", "/api/dashboard").json()
        member = self.get("api-member", "/api/dashboard").json()
        self.assertEqual({s["id"] for s in owner["SERVICES"]}, {SHOP, API})
        self.assertEqual([s["id"] for s in member["SERVICES"]], [API])
        self.assertEqual({r["plugin_id"] for r in member["LOCAL_RULES"]}, {API_KARNA})
        self.assertEqual([e["request_id"] for e in member["EVENTS"]], ["api-1"])
        self.assertEqual(sum(b["requests"] for b in member["TRAFFIC"]), 1)
        self.assertEqual(sum(b["requests"] for b in owner["TRAFFIC"]), 2)
        self.assertFalse(any(o["plugin_id"] == fakes.KARNA_ID for o in member["RULE_ACTION_OVERRIDES"]))

    def test_cached_dashboard_is_not_shared_across_scopes(self):
        self.get("owner", "/api/dashboard")
        member = self.get("api-member", "/api/dashboard").json()
        self.assertEqual([s["id"] for s in member["SERVICES"]], [API])

    def test_inventory_refresh_counts_only_the_scope(self):
        out = self.send("api-member", "POST", "/api/kong/inventory/refresh").json()
        self.assertEqual((out["services"], out["protected_services"]), (1, 1))

    def test_me_reports_actions_and_scope(self):
        me = self.get("api-member", "/api/me").json()
        self.assertEqual(me["id"], "api-member")
        self.assertEqual(me["services"], [API])
        self.assertNotIn(KONG_RAW, me["actions"])
        self.assertIsNone(self.get("owner", "/api/me").json()["services"])
        self.assertEqual(self.client.get("/api/me").status_code, 401)

    # ---- refused actions ----
    def test_action_not_allowed_is_403(self):
        self.assertEqual(self.get("blind", "/api/dashboard").status_code, 403)
        self.assertEqual(self.get("blind", "/api/changes").status_code, 403)
        self.assertEqual(self.get("blind", "/api/assistant/conversations").status_code, 403)
        r = self.send("blind", "POST", "/api/assistant/chat", {"message": "hi", "profile_id": "x"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.get("reader", "/api/dashboard").status_code, 200)

    def test_writes_need_config_write_and_never_reach_kong(self):
        self.kong.recorder.take()
        for method, path, body in [
            ("PATCH", f"/api/plugins/{API_KARNA}/engine", {"paranoia_level": 2}),
            ("POST", f"/api/plugins/{API_KARNA}/rules", {"kind": "seclang", "rule": 'SecRule ARGS "@rx x" "id:1"'}),
            ("POST", f"/api/plugins/{API_KARNA}/overrides/action", {"selector": {"any": True},
                                                                    "action": {"type": "block"}}),
            ("DELETE", f"/api/plugins/{API_KARNA}/rules/native/0", None),
        ]:
            with self.subTest(method=method, path=path):
                self.assertEqual(self.send("reader", method, path, body).status_code, 403)
        self.assertEqual(self.kong.recorder.take(), [])

    def test_write_outside_the_scope_answers_like_a_missing_plugin(self):
        self.kong.recorder.take()
        r = self.send("api-member", "PATCH", f"/api/plugins/{fakes.KARNA_ID}/engine", {"paranoia_level": 2})
        self.assertEqual((r.status_code, r.json()["detail"]), (404, "Karna plugin not found"))
        r = self.send("api-member", "DELETE", f"/api/plugins/{fakes.KARNA_ID}/rules/native/0",
                      params={"expected": "x"})
        self.assertEqual(r.status_code, 404)
        missing = self.send("api-member", "PATCH", "/api/plugins/00000000-0000-4000-8000-000000000000/engine",
                            {"paranoia_level": 2})
        self.assertEqual(missing.json(), r.json())
        self.assertEqual(self.kong_writes(), [])
        self.assertEqual(self.changes.entries, [])

    def test_plugin_on_no_service_needs_the_whole_scope(self):
        r = self.send("api-member", "PATCH", f"/api/plugins/{GLOBAL_KARNA}/engine", {"paranoia_level": 2})
        self.assertEqual(r.status_code, 404)
        r = self.send("owner", "PATCH", f"/api/plugins/{GLOBAL_KARNA}/engine", {"paranoia_level": 2})
        self.assertEqual(r.status_code, 200)

    def test_write_inside_the_scope_works_and_is_logged(self):
        r = self.send("api-member", "PATCH", f"/api/plugins/{API_KARNA}/engine", {"paranoia_level": 2})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual([e["method"] for e in self.kong_writes()], ["PATCH"])
        self.assertEqual((self.changes.entries[0]["actor"], self.changes.entries[0]["service_id"]),
                         ("api-member", API))

    # ---- the assistant's tools see the same scope ----
    def run_read(self, user, name, args):
        return asyncio.run(self.console.assistant.run_read(Principal(user, user), name, args))

    def review(self, user, name, args):
        return asyncio.run(self.console.assistant.review_write(Principal(user, user), name, args))

    def test_read_tools_are_limited_to_the_scope(self):
        services = self.run_read("api-member", "list_services", {})["services"]
        self.assertEqual([s["id"] for s in services], [API])
        stats = self.run_read("api-member", "rule_stats", {})
        self.assertEqual(stats["events_scanned"], 1)
        found = self.run_read("api-member", "search_events", {"limit": 10})
        self.assertEqual([e["request_id"] for e in found["events"]], ["api-1"])
        with self.assertRaises(ToolError):
            self.run_read("api-member", "get_event", {"request_id": "shop-1"})
        with self.assertRaises(ToolError):
            self.run_read("api-member", "get_karna_config", {"service": "shop"})
        self.assertEqual(self.run_read("api-member", "get_karna_config", {"service": "api"})["plugin_id"], API_KARNA)

    def test_read_tools_need_the_read_actions(self):
        for name, args in [("search_events", {}), ("get_event", {"request_id": "api-1"}), ("rule_stats", {}),
                           ("list_services", {}), ("get_karna_config", {"service": "api"})]:
            with self.subTest(tool=name), self.assertRaises(ToolError):
                self.run_read("talker", name, args)
        with self.assertRaises(HTTPException) as ctx:
            asyncio.run(self.console.assistant.resources(Principal("talker", "talker"),
                                                          [{"type": "config", "id": API}]))
        self.assertEqual(ctx.exception.status_code, 403)

    def test_raw_kong_needs_the_whole_scope(self):
        with self.assertRaises(ToolError):
            self.run_read("scoped-raw", "kong_request", {"path": "/services"})
        self.assertNotIn(KONG_RAW, self.get("scoped-raw", "/api/me").json()["actions"])
        self.assertIn(KONG_RAW, self.get("owner", "/api/me").json()["actions"])

    def test_raw_kong_requests_need_kong_raw(self):
        with self.assertRaises(ToolError):
            self.run_read("api-member", "kong_request", {"path": "/services"})
        with self.assertRaises(ToolError):
            self.review("api-member", "kong_request", {"method": "PATCH", "path": f"/services/{API}",
                                                       "body": {"tags": ["x"]}})
        self.assertEqual(self.run_read("owner", "kong_request", {"path": "/services"})["status"], 200)

    def test_proposed_changes_need_config_write_on_a_visible_service(self):
        change = {"changes": {"paranoia_level": 2}}
        with self.assertRaises(ToolError):
            self.review("api-member", "karna_update_config", {"service": "shop", **change})
        with self.assertRaises(ToolError):
            self.review("reader", "karna_update_config", {"service": "api", **change})
        _, review = self.review("api-member", "karna_update_config", {"service": "api", **change})
        self.assertEqual(review["operation"]["plugin_id"], API_KARNA)



class CountingEvents(MemoryEvents):
    def __init__(self, events):
        super().__init__(events)
        self.statistics_calls = 0

    def statistics(self, scope, start_ms, end_ms):
        self.statistics_calls += 1
        return super().statistics(scope, start_ms, end_ms)


class TenantEvents:
    """One event source per tenant; principals "t1-..." and "t2-..."."""

    def __init__(self):
        self.sources = {"t1": CountingEvents([event("t1-ev", API, "api")]),
                        "t2": CountingEvents([event("t2-ev", API, "api")])}

    def for_principal(self, principal):
        return self.sources[principal.id.split("-")[0]]

    def describe(self):
        return {"engine": "memory"}, []


@unittest.skipIf(_version_mismatch(), _version_mismatch() or "")
class TenantCacheTests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        self.kong = fakes.FakeKong()
        self.events = TenantEvents()
        users = {"t1-owner": (ALL, None), "t2-owner": (ALL, None)}
        deps = Deps(identity=HeaderIdentity(), authz=TableAuthz(users), changes=MemoryChanges(), events=self.events,
                    kong=FakeKongAccess(self.kong.url), conversations=NoConversations(), models=NoModels(),
                    skill=NoSkill(), settings=Settings())
        self.app = create_app(deps)
        self.console = self.app.state.console
        self.client = TestClient(self.app)

    def tearDown(self):
        self.client.close()
        self.kong.stop()

    def test_same_target_and_scope_do_not_share_the_cache_across_tenants(self):
        one = self.client.get("/api/dashboard", headers={"x-test-user": "t1-owner"}).json()
        two = self.client.get("/api/dashboard", headers={"x-test-user": "t2-owner"}).json()
        self.assertEqual([e["request_id"] for e in one["EVENTS"]], ["t1-ev"])
        self.assertEqual([e["request_id"] for e in two["EVENTS"]], ["t2-ev"])

    def test_long_statistics_cache_is_dropped_by_an_inventory_refresh(self):
        self.console.deps.settings = Settings(statistics_ttl=3600)
        principal = Principal("t1-owner", "T1")
        asyncio.run(self.console.cached_payload(principal))
        self.console.invalidate_dashboard()                  # a config change: statistics stay cached
        asyncio.run(self.console.cached_payload(principal))
        self.assertEqual(self.events.sources["t1"].statistics_calls, 1)
        asyncio.run(self.console.refresh_inventory(principal))
        asyncio.run(self.console.cached_payload(principal))
        self.assertEqual(self.events.sources["t1"].statistics_calls, 2)

    def test_fresh_recomputes_but_not_more_often_than_the_minimum_interval(self):
        principal = Principal("t1-owner", "T1")
        calls = lambda: self.events.sources["t1"].statistics_calls  # noqa: E731
        asyncio.run(self.console.cached_payload(principal))
        asyncio.run(self.console.cached_payload(principal, fresh=True))     # too soon: reused
        self.assertEqual(calls(), 1)
        for cache in (self.console.dashboard_cache, self.console.statistics_cache):
            for entry in cache.values():
                entry["ts"] -= self.console.FRESH_MIN_INTERVAL
                entry["done"] -= self.console.FRESH_MIN_INTERVAL
        asyncio.run(self.console.cached_payload(principal, fresh=True))
        self.assertEqual(calls(), 2)

    def test_capabilities_publish_only_the_documented_keys(self):
        from karna_console_server import capabilities
        out = capabilities.resolve({"identity": "sso", "secret_url": "https://internal",
                                    "retention": {"editable": True, "where": "/data"}})
        self.assertEqual(set(out), set(capabilities.DEFAULTS))
        self.assertEqual(set(out["retention"]), set(capabilities.DEFAULTS["retention"]))
        self.assertEqual((out["identity"], out["retention"]["editable"]), ("sso", True))

    def test_fresh_counts_from_the_end_of_the_last_computation(self):
        self.console.deps.settings = Settings(cache_ttl=3600, statistics_ttl=3600)
        principal = Principal("t1-owner", "T1")
        asyncio.run(self.console.cached_payload(principal))
        for cache in (self.console.dashboard_cache, self.console.statistics_cache):
            for entry in cache.values():
                entry["ts"] -= 60                       # started long ago, finished just now
        asyncio.run(self.console.cached_payload(principal, fresh=True))
        self.assertEqual(self.events.sources["t1"].statistics_calls, 1)
        self.assertEqual(len(self.console.cache_locks), 0)

    def test_capabilities_are_public_and_default_to_nothing_extra(self):
        caps = self.client.get("/api/capabilities").json()
        self.assertEqual(caps["identity"], "single-admin")
        self.assertFalse(caps["kong_connections"] or caps["ai_profiles"] or caps["setup"])
        self.assertEqual(caps["retention"], {"editable": False, "min_days": None, "max_days": None})

    def test_concurrent_requests_compute_the_statistics_once(self):
        principal = Principal("t1-owner", "T1")

        async def many():
            return await asyncio.gather(*(self.console.cached_payload(principal) for _ in range(8)))

        payloads = asyncio.run(many())
        self.assertEqual(self.events.sources["t1"].statistics_calls, 1)
        self.assertTrue(all(p is payloads[0] for p in payloads))


if __name__ == "__main__":
    unittest.main()
