import unittest
from datetime import datetime, timedelta, timezone

from karna_console_core import stats as core_stats


def event(ts, service, ip, *matches):
    return {
        "request_id": f"{service}-{ip}-{ts.isoformat()}",
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "service": {"id": f"{service}-id", "name": service},
        "client": {"ip": ip},
        "matches": [{"rule_id": rid, "message": f"Matched {rid}", "action": act} for rid, act in matches],
    }


def sections(events, now):
    start, end = core_stats.window(now)
    return core_stats.dashboard_sections(core_stats.statistics_from_events(events, start, end), start)


class RuleActivityTests(unittest.TestCase):
    def test_last_24h_per_rule_hourly_ips_services_and_blocked_share(self):
        now = datetime.now(timezone.utc)
        old = now - timedelta(days=3)
        agg = sections([
            event(now, "shop", "10.0.0.1", ("942100", "block")),
            event(now, "shop", "10.0.0.1", ("942100", "block")),
            event(now - timedelta(hours=2), "blog", "10.0.0.2", ("942100", "detect"), ("913100", "detect")),
            event(old, "shop", "10.0.0.9", ("930120", "block")),   # outside the window
        ], now)
        acts = {a["rule_id"]: a for a in agg["rule_activity"]}
        self.assertEqual(list(acts), ["942100", "913100"])
        sqli = acts["942100"]
        self.assertEqual(sqli["hits"], 3)
        self.assertEqual(len(sqli["hourly"]), 24)
        self.assertEqual(sqli["hourly"][23], 2)
        self.assertEqual(sqli["hourly"][21], 1)
        self.assertEqual(sqli["ips"], 2)
        self.assertEqual(sqli["services"], 2)
        self.assertEqual(sqli["top_service"], "shop")
        self.assertEqual(sqli["blocked_pct"], 66.7)
        # every statistic covers the same 24 hours: the old event is in none of them
        self.assertNotIn("930120", {r["rule_id"] for r in agg["top_rules"]})
        self.assertEqual(sum(b["requests"] for b in agg["traffic"]), 3)

    def test_at_most_ten_rules(self):
        now = datetime.now(timezone.utc)
        agg = sections([event(now, "s", "1.1.1.1", *[(f"r{i}", "detect") for i in range(14)])], now)
        self.assertEqual(len(agg["rule_activity"]), 10)
        self.assertEqual(len(agg["top_rules"]), 10)

    def test_events_can_come_in_any_order(self):
        now = datetime.now(timezone.utc)
        events = [event(now - timedelta(hours=h), "shop", f"10.0.0.{h}", ("942100", "block" if h % 2 else "detect"))
                  for h in range(10)]
        self.assertEqual(sections(events, now), sections(list(reversed(events)), now))

    def test_malformed_events_are_left_out_without_failing(self):
        now = datetime.now(timezone.utc)
        stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        good = event(now, "shop", "10.0.0.1", ("942100", "block"))
        agg = sections([
            good,
            {"timestamp": stamp, "matches": [{"rule_id": "1", "tags": 5}]},
            {"timestamp": stamp, "service": {"id": ["x"]}, "client": {"ip": ["y"]}, "matches": None},
            {"timestamp": stamp, "matches": ["text", {"rule_id": ["z"]}, {"rule_id": True}]},
            {"timestamp": stamp, "service": "shop", "response": {"latencies": {"kong": float("inf")}}},
            {"timestamp": 12}, "not an object", {"timestamp": stamp, "matches": "x", "response": "x", "client": 3},
        ], now)
        self.assertEqual(sum(b["requests"] for b in agg["traffic"]), 6)
        self.assertEqual({r["rule_id"] for r in agg["top_rules"]}, {"942100", "1"})
        self.assertEqual(agg["latency"]["max"], 0)

    def test_distinct_ips_per_rule_are_bounded(self):
        now = datetime.now(timezone.utc)
        events = [event(now, "shop", f"10.{i // 65536}.{i // 256 % 256}.{i % 256}", ("942100", "block"))
                  for i in range(core_stats.MAX_DISTINCT_IPS + 50)]
        start, end = core_stats.window(now)
        stats = core_stats.statistics_from_events(events, start, end)
        self.assertEqual(stats["rule_activity"][0]["ips"], core_stats.MAX_DISTINCT_IPS)
        self.assertEqual(stats["rule_activity"][0]["hits"], core_stats.MAX_DISTINCT_IPS + 50)


if __name__ == "__main__":
    unittest.main()
