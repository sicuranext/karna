"""Statistics over audit events, for the dashboard.

An EventSource answers one question, `statistics(scope, start_ms, end_ms)`,
over the 24 hours that end now. The answer has the shape `empty_statistics`
describes: plain counts an edition can compute however it stores events (SQL,
Elasticsearch aggregations, ...). `StatisticsBuilder` computes it from a
stream of events, as a reference and for editions that read events one by
one; `dashboard_sections` turns it into the dashboard's sections.

Every number covers the same window: all events of the last 24 hours, not a
sample of the most recent ones.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .auditlog import ENFORCED, category_for_rule, disposition

WINDOW_HOURS = 24
TOP_RULES = 10
BLOCKING_ACTIONS = ("block", "rate_limited")
# Bounds on what one rule keeps, whatever the audit records contain.
MAX_DISTINCT_IPS = 10_000        # distinct client IPs counted per rule; the count stops there
MAX_RULE_ID = 128
MAX_MESSAGE = 512
MAX_TAGS = 32


def parse_ts(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[k], 2)


def window(now: datetime | None = None) -> tuple[int, int]:
    """(start_ms, end_ms): from the start of the hour 23 hours before the
    current one, to now. Hour i of the window starts at start_ms + i hours."""
    now = now or datetime.now(timezone.utc)
    base_hour = now.replace(minute=0, second=0, microsecond=0)
    start = int(base_hour.timestamp() - (WINDOW_HOURS - 1) * 3600) * 1000
    return start, int(now.timestamp() * 1000)


def empty_statistics() -> dict:
    """The shape of EventSource.statistics:

    traffic: 24 {"requests", "blocked"}, one per hour of the window; blocked
        counts requests Karna enforced on (blocked, rate limited, sanitized).
    rules: every rule that matched, {"rule_id", "message", "tags", "hits",
        "blocking_hits", "last_seen_ms"}: hits counts matches, blocking_hits the
        ones whose action was block or rate_limited; message and tags are those
        of the newest match, at last_seen_ms.
    rule_activity: the TOP_RULES rules with most hits (ties by rule id), each
        with "hourly" (24 hit counts), "ips" and "services" (distinct counts;
        ips stops at MAX_DISTINCT_IPS, an aggregation may approximate it)
        and "top_service" (the service name with most hits, ties by name) besides the fields
        of `rules`.
    rule_hits_by_service: {"service_id", "rule_id", "hits"}, by service id then rule id.
    services: {"service_id", "requests", "blocked", "latency_p95"}, by service id.
    latency: Kong latency in ms, {"p50", "p95", "p99", "max"}.
    """
    return {"traffic": [{"requests": 0, "blocked": 0} for _ in range(WINDOW_HOURS)], "rules": [],
            "rule_activity": [], "rule_hits_by_service": [], "services": [],
            "latency": {"p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0}}


def _rank(rule: dict) -> tuple:
    """Most hits first; among equals, the most recently seen."""
    return (-rule["hits"], -rule.get("last_seen_ms", 0), rule["rule_id"])


class StatisticsBuilder:
    """EventSource.statistics computed from events fed one at a time, in any order."""

    def __init__(self, start_ms: int, end_ms: int):
        self.start_ms, self.end_ms = start_ms, end_ms
        self.traffic = [{"requests": 0, "blocked": 0} for _ in range(WINDOW_HOURS)]
        self.rules: dict[str, dict] = {}
        self.activity = defaultdict(lambda: {"hourly": [0] * WINDOW_HOURS, "ips": set(), "services": Counter()})
        self.by_service_rule = Counter()
        self.services = defaultdict(lambda: {"requests": 0, "blocked": 0, "latencies": []})
        self.latencies: list[float] = []

    def add(self, ev) -> None:
        """Count one event. Audit records carry attacker-controlled values: every
        field is checked before it is counted, and a malformed one is left out
        instead of failing the whole computation."""
        if not isinstance(ev, dict) or not isinstance(ev.get("timestamp"), str):
            return
        dt = parse_ts(ev["timestamp"])
        if dt is None:
            return
        ts_ms = int(dt.timestamp() * 1000)
        if not self.start_ms <= ts_ms <= self.end_ms:
            return
        hour = min((ts_ms - self.start_ms) // 3_600_000, WINDOW_HOURS - 1)
        matches = [m for m in ev.get("matches") or [] if isinstance(m, dict)] \
            if isinstance(ev.get("matches"), list) else []
        blocked = disposition({"matches": matches}) in ENFORCED
        service = ev.get("service") if isinstance(ev.get("service"), dict) else {}
        sid = service.get("id") if isinstance(service.get("id"), str) else None
        sname = service.get("name") if isinstance(service.get("name"), str) and service.get("name") else "—"
        response = ev.get("response") if isinstance(ev.get("response"), dict) else {}
        latencies = response.get("latencies") if isinstance(response.get("latencies"), dict) else {}
        latency = latencies.get("kong")
        if not (isinstance(latency, (int, float)) and not isinstance(latency, bool) and math.isfinite(latency)):
            latency = None
        client = ev.get("client") if isinstance(ev.get("client"), dict) else {}
        ip = client.get("ip") if isinstance(client.get("ip"), str) else None

        self.traffic[hour]["requests"] += 1
        if blocked:
            self.traffic[hour]["blocked"] += 1
        per_service = self.services[sid]
        per_service["requests"] += 1
        if blocked:
            per_service["blocked"] += 1
        if latency is not None:
            self.latencies.append(latency)
            per_service["latencies"].append(latency)
        for m in matches:
            raw_id = m.get("rule_id")
            if not isinstance(raw_id, (str, int)) or isinstance(raw_id, bool):
                continue
            rid = str(raw_id)[:MAX_RULE_ID]
            if not rid:
                continue
            rule = self.rules.get(rid)
            if rule is None:
                rule = self.rules[rid] = {"rule_id": rid, "message": "", "tags": [], "hits": 0,
                                          "blocking_hits": 0, "last_seen_ms": -1}
            rule["hits"] += 1
            if m.get("action") in BLOCKING_ACTIONS:
                rule["blocking_hits"] += 1
            if ts_ms > rule["last_seen_ms"]:
                rule["last_seen_ms"] = ts_ms
                message = m.get("message")
                rule["message"] = message[:MAX_MESSAGE] if isinstance(message, str) else ""
                tags = m.get("tags")
                rule["tags"] = [t for t in tags if isinstance(t, str)][:MAX_TAGS] if isinstance(tags, list) else []
            activity = self.activity[rid]
            activity["hourly"][hour] += 1
            activity["services"][sname] += 1
            if ip and len(activity["ips"]) < MAX_DISTINCT_IPS:
                activity["ips"].add(ip)
            self.by_service_rule[(sid, rid)] += 1

    def result(self) -> dict:
        rules = sorted(self.rules.values(), key=_rank)
        activity = []
        for rule in sorted(rules, key=lambda r: (-r["hits"], r["rule_id"]))[:TOP_RULES]:
            a = self.activity[rule["rule_id"]]
            activity.append({**rule, "hourly": a["hourly"], "ips": len(a["ips"]), "services": len(a["services"]),
                             # most hits; ties by name, as a terms aggregation orders them
                             "top_service": min(a["services"].items(), key=lambda kv: (-kv[1], kv[0]))[0]})
        latencies = self.latencies
        return {
            "traffic": self.traffic,
            "rules": rules,
            "rule_activity": activity,
            "rule_hits_by_service": [{"service_id": sid, "rule_id": rid, "hits": n}
                                     for (sid, rid), n in sorted(self.by_service_rule.items(),
                                                                 key=lambda kv: (str(kv[0][0]), kv[0][1]))],
            "services": [{"service_id": sid, "requests": s["requests"], "blocked": s["blocked"],
                          "latency_p95": percentile(s["latencies"], 95)}
                         for sid, s in sorted(self.services.items(), key=lambda kv: str(kv[0]))],
            "latency": {"p50": percentile(latencies, 50), "p95": percentile(latencies, 95),
                        "p99": percentile(latencies, 99), "max": round(max(latencies), 2) if latencies else 0},
        }


def statistics_from_events(events, start_ms: int, end_ms: int) -> dict:
    builder = StatisticsBuilder(start_ms, end_ms)
    for ev in events:
        builder.add(ev)
    return builder.result()


def _rule_action(rule: dict) -> str:
    return "block" if rule.get("blocking_hits") else "detect"


def engine_info(events: list[dict], crs_version: str) -> dict:
    """The engine that wrote the newest of `events` (newest first) that names one."""
    engine = next((ev["engine"] for ev in events if isinstance(ev.get("engine"), dict)), None)
    if engine:
        commit = engine.get("commit", "unknown")
        return {
            "name": engine.get("name", "karna"),
            "version": engine.get("version", "unknown"),
            "commit": commit,
            "commit_short": (commit[:7] if commit and commit != "unknown" else "unknown"),
            "built_at": "unknown",
            "crs_version": crs_version,
        }
    return {"name": "karna", "version": "unknown", "commit": "unknown",
            "commit_short": "unknown", "built_at": "unknown", "crs_version": crs_version}


def dashboard_sections(statistics: dict, start_ms: int) -> dict:
    """TRAFFIC, CATEGORY_COUNTS, TOP_RULES, RULE_ACTIVITY and LATENCY of the
    dashboard payload, from EventSource.statistics over the window at start_ms."""
    traffic = []
    for i, bucket in enumerate(statistics["traffic"]):
        label = datetime.fromtimestamp(start_ms / 1000 + i * 3600, timezone.utc).strftime("%H:00")
        requests, blocked = bucket["requests"], bucket["blocked"]
        traffic.append({"h": i, "label": label, "requests": requests, "blocked": blocked,
                        "allowed": requests - blocked})
    rules = sorted(statistics["rules"], key=_rank)
    categories: dict[str, dict] = {}
    for rule in rules:
        category = categories.setdefault(category_for_rule(rule["rule_id"], rule.get("tags")),
                                         {"count": 0, "last_seen_ms": -1})
        category["count"] += rule["hits"]
        category["last_seen_ms"] = max(category["last_seen_ms"], rule.get("last_seen_ms", 0))
    ordered = sorted(categories.items(), key=lambda kv: (-kv[1]["count"], -kv[1]["last_seen_ms"], kv[0]))
    return {
        "traffic": traffic,
        "category_counts": [{"id": cid, "count": c["count"]} for cid, c in ordered],
        "top_rules": [{"rule_id": r["rule_id"], "message": r.get("message", ""), "hits": r["hits"],
                       "action": _rule_action(r)} for r in rules[:TOP_RULES]],
        "rule_activity": [
            {"rule_id": a["rule_id"], "message": a.get("message", ""), "action": _rule_action(a),
             "hits": a["hits"], "hourly": a["hourly"], "ips": a["ips"], "services": a["services"],
             "top_service": a["top_service"],
             "blocked_pct": round(100.0 * a["blocking_hits"] / a["hits"], 1) if a["hits"] else 0.0}
            for a in statistics["rule_activity"]
        ],
        "latency": statistics["latency"],
    }


def count_rule_actions(events, limit: int = 40) -> tuple[int, list[dict]]:
    """(events scanned, the `limit` most frequent (rule, action) pairs) for the
    assistant's rule_stats tool."""
    counts, messages, scanned = Counter(), {}, 0
    for ev in events:
        scanned += 1
        for m in ev.get("matches") or []:
            if isinstance(m, dict) and m.get("rule_id"):
                counts[(str(m["rule_id"]), str(m.get("action") or ""))] += 1
                messages.setdefault(str(m["rule_id"]), str(m.get("message") or "")[:120])
    return scanned, [{"rule_id": rid, "action": action, "hits": n, "message": messages.get(rid, "")}
                     for (rid, action), n in counts.most_common(limit)]
