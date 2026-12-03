"""The self-hosted EventSource: statistics computed over the SQLite store."""
from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from karna_console_core import stats as core_stats
from karna_console_server.testing.conformance import EventSourceContract
from selfhosted import store
from selfhosted.deps import SqliteEvents


def event(i: int, ts: datetime, service: str, action: str = "block") -> dict:
    return {"request_id": f"req-{i:06d}", "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "service": {"id": f"{service}-id", "name": service}, "client": {"ip": f"10.0.{i % 7}.{i % 13}"},
            "response": {"status": 403, "latencies": {"kong": i % 50}},
            "matches": [{"rule_id": str(942100 + i % 5), "action": action, "message": f"rule {i % 5}",
                         "tags": ["attack-sqli"]}]}


class SqliteEventSourceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = (store.DATA_DIR, store.DB_PATH)
        if store._conn is not None:
            store._conn.close()
        store._conn = None
        store.DATA_DIR, store.DB_PATH = self.tmp.name, str(Path(self.tmp.name) / "events.db")
        store.init()
        self.source = SqliteEvents()

    def tearDown(self):
        if store._conn is not None:
            store._conn.close()
        store._conn = None
        store.DATA_DIR, store.DB_PATH = self.old
        self.tmp.cleanup()

    def insert(self, events):
        with store._lock:
            c = store._connect()
            for ev in events:
                c.execute("INSERT OR IGNORE INTO events(request_id,ts,ts_iso,service,client_ip,status,action,"
                          "rule_ids,raw) VALUES(?,?,?,?,?,?,?,?,?)", store._row(ev, None))
            c.commit()

    def test_batches_return_every_event_once_even_with_equal_timestamps(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        same = now - timedelta(minutes=5)
        events = [event(i, same if i < 30 else now - timedelta(minutes=i), "shop") for i in range(60)]
        self.insert(events)
        start, end = core_stats.window(now)
        seen = [ev["request_id"] for ev in store.events_between(start, end, batch=7)]
        self.assertEqual(sorted(seen), sorted(ev["request_id"] for ev in events))
        self.assertEqual(len(seen), len(set(seen)))

    def test_statistics_match_the_reference_and_cover_the_window_only(self):
        now = datetime.now(timezone.utc)
        events = [event(i, now - timedelta(minutes=17 * i), "shop" if i % 3 else "api",
                        "block" if i % 2 else "detect") for i in range(200)]
        events.append(event(999, now - timedelta(days=2), "shop"))          # outside the window
        self.insert(events)
        start, end = core_stats.window(now)
        got = self.source.statistics(None, start, end)
        want = core_stats.statistics_from_events(events, start, end)
        self.assertEqual(got, want)
        self.assertEqual(sum(b["requests"] for b in got["traffic"]),
                         sum(1 for ev in events if start <= int(core_stats.parse_ts(ev["timestamp"]).timestamp()
                                                                   * 1000) <= end))

    def test_statistics_apply_the_scope(self):
        now = datetime.now(timezone.utc)
        self.insert([event(i, now - timedelta(minutes=i), "shop" if i % 2 else "api") for i in range(20)])
        start, end = core_stats.window(now)
        scoped = self.source.statistics(frozenset({"api-id"}), start, end)
        self.assertEqual({s["service_id"] for s in scoped["services"]}, {"api-id"})
        self.assertEqual(sum(b["requests"] for b in scoped["traffic"]), 10)


class SqliteEventsContract(EventSourceContract, unittest.TestCase):
    """The self-hosted store passes the contract every EventSource must pass."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = (store.DATA_DIR, store.DB_PATH)
        if store._conn is not None:
            store._conn.close()
        store._conn = None
        store.DATA_DIR, store.DB_PATH = self.tmp.name, str(Path(self.tmp.name) / "events.db")
        store.init()
        super().setUp()

    def tearDown(self):
        if store._conn is not None:
            store._conn.close()
        store._conn = None
        store.DATA_DIR, store.DB_PATH = self.old
        self.tmp.cleanup()
        super().tearDown()

    def make_source(self, events):
        with store._lock:
            c = store._connect()
            for ev in events:
                c.execute("INSERT OR IGNORE INTO events(request_id,ts,ts_iso,service,client_ip,status,action,"
                          "rule_ids,raw) VALUES(?,?,?,?,?,?,?,?,?)", store._row(ev, None))
            c.commit()
        return SqliteEvents()


if __name__ == "__main__":
    unittest.main()
