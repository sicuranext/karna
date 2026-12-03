import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import app
from karna_console_core import stats as core_stats


def event(service, *rule_ids):
    return {
        "request_id": f"{service}-request",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "service": {"id": f"{service}-id", "name": service},
        "matches": [
            {"rule_id": rule_id, "message": f"Matched {rule_id}", "action": "detect"}
            for rule_id in rule_ids
        ],
    }


def statistics(events):
    start, end = core_stats.window()
    return core_stats.statistics_from_events(events, start, end), start


class RuleHitTests(unittest.TestCase):
    def test_statistics_count_every_match_and_keep_the_service(self):
        stats, start = statistics([
            event("wordpress", "first", "ratelimit_login"),
            event("echo", "ratelimit_login"),
        ])
        by_service = {(h["service_id"], h["rule_id"]): h["hits"] for h in stats["rule_hits_by_service"]}
        self.assertEqual(by_service[("wordpress-id", "ratelimit_login")], 1)
        self.assertEqual(by_service[("echo-id", "ratelimit_login")], 1)
        self.assertEqual(
            {item["rule_id"]: item["hits"] for item in core_stats.dashboard_sections(stats, start)["top_rules"]},
            {"ratelimit_login": 2, "first": 1},
        )

    @patch("selfhosted.store.stats", return_value={"count": 1, "oldest": None, "newest": None, "db_bytes": 0})
    @patch("selfhosted.store.get_ttl_days", return_value=30)
    def test_payload_assigns_hits_to_native_and_seclang_rules(self, _ttl, _stats):
        kong = {
            "connected": True,
            "services": [{
                "id": "wordpress-id", "name": "wordpress", "host": "wordpress",
                "protocol": "http", "port": 80,
            }],
            "karna_by_service": {
                "wordpress-id": {
                    "rules_request": [json.dumps({
                        "id": "ratelimit_login", "phase": "access",
                        "action": {"rate_limit": {"limit": 5, "window_seconds": 60}},
                    })],
                    "custom_secrules": [
                        'SecRule REQUEST_URI "@contains wp-login" "id:990001,phase:1,pass"'
                    ],
                },
            },
            "routes_by_service": {},
            "karna_plugin_id_by_service": {"wordpress-id": "plugin-id"},
            "crs_inventory_by_plugin": {},
        }
        events = [event("wordpress", "ratelimit_login", "990001"), event("wordpress", "ratelimit_login")]
        stats, start = statistics(events)
        payload = app.console.payload(events, stats, kong, start)

        self.assertEqual(payload["LOCAL_RULES"][0]["hits"], 2)
        self.assertEqual(payload["CUSTOM_SECRULES"][0]["id"], "990001")
        self.assertEqual(payload["CUSTOM_SECRULES"][0]["hits"], 1)
        self.assertEqual(payload["SERVICES"][0]["observed"]["reqs_24h"], 2)


if __name__ == "__main__":
    unittest.main()
