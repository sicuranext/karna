"""Test cases an edition runs against its own implementations of the shared
server's interfaces. Each one is a mixin for unittest.TestCase: subclass it
together with TestCase and implement the factory it names.

    class MySourceTests(EventSourceContract, unittest.TestCase):
        def make_source(self, events):
            ...store `events` where the edition reads them...
            return MyEventSource(...)

The cases pin what the server relies on and cannot check itself: a record of
a service outside the scope is never returned or counted, and the statistics
are those of the reference implementation (karna_console_core.stats).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from karna_console_core import stats

SHOP, API, ADMIN = "contract-shop", "contract-api", "contract-admin"


def record(i: int, ts: datetime, service_id: str, action: str = "block") -> dict:
    """An audit log v2 record of `service_id` ("<name>" is the id without the prefix)."""
    return {
        "request_id": f"contract-{i:05d}",
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "service": {"id": service_id, "name": service_id.removeprefix("contract-")},
        "client": {"ip": f"198.51.100.{i % 50}"},
        "request": {"method": "GET", "uri": f"/item/{i}"},
        "response": {"status": 403 if action == "block" else 200, "latencies": {"kong": i % 40}},
        "matches": [{"rule_id": str(942100 + i % 4), "action": action, "message": f"rule {i % 4}",
                     "tags": ["attack-sqli"]}],
    }


class EventSourceContract:
    """What every EventSource must do. Implement make_source(events): store the
    records where the edition reads them and return the EventSource."""

    def make_source(self, events: list[dict]):
        raise NotImplementedError

    def setUp(self):
        super().setUp()
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.records = [record(i, self.now - timedelta(minutes=13 * i), (SHOP, API, ADMIN)[i % 3],
                               "block" if i % 2 else "detect") for i in range(90)]
        self.records.append(record(999, self.now - timedelta(days=3), SHOP))      # outside the window
        self.source = self.make_source([dict(r) for r in self.records])
        self.start, self.end = stats.window(self.now)

    def in_scope(self, scope):
        return [r for r in self.records if scope is None or r["service"]["id"] in scope]

    def test_statistics_match_the_reference(self):
        for scope in (None, frozenset({API}), frozenset({SHOP, ADMIN}), frozenset()):
            with self.subTest(scope=scope):
                got = self.source.statistics(scope, self.start, self.end)
                want = stats.statistics_from_events(self.in_scope(scope), self.start, self.end)
                self.assertEqual(got, want)

    def test_statistics_never_count_a_service_outside_the_scope(self):
        got = self.source.statistics(frozenset({API}), self.start, self.end)
        self.assertEqual({s["service_id"] for s in got["services"]}, {API})
        self.assertEqual({h["service_id"] for h in got["rule_hits_by_service"]}, {API})
        self.assertEqual(sum(b["requests"] for b in got["traffic"]),
                         len([r for r in self.in_scope(frozenset({API}))
                              if r["timestamp"] >= datetime.fromtimestamp(self.start / 1000, timezone.utc)
                              .strftime("%Y-%m-%dT%H:%M:%SZ")]))

    def test_query_returns_only_the_scope_newest_first(self):
        page = self.source.query(frozenset({SHOP}), None, None, None, None, None, None, 10)
        self.assertEqual(len(page), 10)
        self.assertTrue(all(r["service"]["id"] == SHOP for r in page))
        stamps = [r["timestamp"] for r in page]
        self.assertEqual(stamps, sorted(stamps, reverse=True))
        self.assertEqual(self.source.query(frozenset(), None, None, None, None, None, None, 10), [])

    def test_get_hides_a_record_outside_the_scope(self):
        shop_record = next(r for r in self.records if r["service"]["id"] == SHOP)
        self.assertIsNone(self.source.get(frozenset({API}), shop_record["request_id"]))
        self.assertEqual(self.source.get(frozenset({SHOP}), shop_record["request_id"])["request_id"],
                         shop_record["request_id"])
        self.assertIsNone(self.source.get(None, "contract-missing"))

    def test_rule_actions_count_only_the_scope(self):
        scanned, rules = self.source.rule_actions(frozenset({API}), None, None, 40)
        self.assertEqual(scanned, len(self.in_scope(frozenset({API}))))
        self.assertEqual(sum(r["hits"] for r in rules), scanned)
