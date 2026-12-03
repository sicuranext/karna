"""Statistics over audit events: traffic per hour, categories, top rules,
per-rule activity and latency, over the last 24 hours."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone

from .auditlog import ENFORCED, category_for_rule, disposition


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


def aggregate(events: list[dict], crs_version: str = "4.x", max_events: int = 300) -> dict:
    now = datetime.now(timezone.utc)
    # 24 hourly buckets ending at the current hour
    buckets = []
    base_hour = now.replace(minute=0, second=0, microsecond=0)
    idx = {}
    for i in range(24):
        h = base_hour.timestamp() - (23 - i) * 3600
        idx[int(h // 3600)] = i
        label = datetime.fromtimestamp(h, timezone.utc).strftime("%H:00")
        buckets.append({"h": i, "label": label, "requests": 0, "blocked": 0, "allowed": 0})

    cat_counts = Counter()
    rule_hits = Counter()
    rule_hits_by_service = Counter()
    rule_24h = defaultdict(lambda: {"hits": 0, "hourly": [0] * 24, "ips": set(), "services": Counter(), "blocked": 0})
    rule_msg = {}
    rule_action = {}
    kong_lat = []
    per_service = defaultdict(lambda: {"req": 0, "blk": 0, "lat": []})
    engine = None

    for ev in events:
        if engine is None and isinstance(ev.get("engine"), dict):
            engine = ev["engine"]
        dt = parse_ts(ev.get("timestamp", ""))
        disp = disposition(ev)
        blocked = disp in ENFORCED
        b = None
        if dt:
            b = idx.get(int(dt.timestamp() // 3600))
            if b is not None:
                buckets[b]["requests"] += 1
                if blocked:
                    buckets[b]["blocked"] += 1
        svc = (ev.get("service") or {}).get("name") or "—"
        per_service[svc]["req"] += 1
        if blocked:
            per_service[svc]["blk"] += 1
        lat = ((ev.get("response") or {}).get("latencies") or {}).get("kong")
        if isinstance(lat, (int, float)):
            kong_lat.append(lat)
            per_service[svc]["lat"].append(lat)
        matches = ev.get("matches") or []
        for m in matches:
            if not isinstance(m, dict) or m.get("rule_id") is None:
                continue
            rid = str(m["rule_id"])
            if not rid:
                continue
            cat_counts[category_for_rule(rid, m.get("tags"))] += 1
            rule_hits[rid] += 1
            rule_hits_by_service[(svc, rid)] += 1
            rule_msg.setdefault(rid, m.get("message", ""))
            if b is not None:
                # last-24h activity per rule, for the Overview rule timeline
                ra = rule_24h[rid]
                ra["hits"] += 1
                ra["hourly"][b] += 1
                ra["services"][svc] += 1
                ip = (ev.get("client") or {}).get("ip")
                if ip:
                    ra["ips"].add(ip)
                if m.get("action") in ("block", "rate_limited"):
                    ra["blocked"] += 1
            act = m.get("action", "log")
            rule_action[rid] = "block" if act in ("block", "rate_limited") else ("detect" if act in ("detect", "sanitized") else rule_action.get(rid, "detect"))

    for b in buckets:
        b["allowed"] = b["requests"] - b["blocked"]

    total_req = sum(b["requests"] for b in buckets)
    total_blk = sum(b["blocked"] for b in buckets)

    category_counts = [{"id": cid, "count": c} for cid, c in cat_counts.most_common()]
    top_rules = [
        {"rule_id": rid, "message": rule_msg.get(rid, ""), "hits": h, "action": rule_action.get(rid, "detect")}
        for rid, h in rule_hits.most_common(10)
    ]
    rule_activity = [
        {
            "rule_id": rid, "message": rule_msg.get(rid, ""), "action": rule_action.get(rid, "detect"),
            "hits": ra["hits"], "hourly": ra["hourly"], "ips": len(ra["ips"]),
            "services": len(ra["services"]), "top_service": ra["services"].most_common(1)[0][0],
            "blocked_pct": round(100.0 * ra["blocked"] / ra["hits"], 1),
        }
        for rid, ra in sorted(rule_24h.items(), key=lambda kv: (-kv[1]["hits"], kv[0]))[:10]
    ]
    latency = {
        "p50": percentile(kong_lat, 50), "p95": percentile(kong_lat, 95),
        "p99": percentile(kong_lat, 99), "max": round(max(kong_lat), 2) if kong_lat else 0,
    }
    if engine:
        commit = engine.get("commit", "unknown")
        engine = {
            "name": engine.get("name", "karna"),
            "version": engine.get("version", "unknown"),
            "commit": commit,
            "commit_short": (commit[:7] if commit and commit != "unknown" else "unknown"),
            "built_at": "unknown",
            "crs_version": crs_version,
        }
    else:
        engine = {"name": "karna", "version": "unknown", "commit": "unknown",
                  "commit_short": "unknown", "built_at": "unknown", "crs_version": crs_version}

    return {
        "engine": engine,
        "traffic": buckets,
        "category_counts": category_counts,
        "top_rules": top_rules,
        "rule_activity": rule_activity,
        "latency": latency,
        "events": events[:max_events],
        "per_service": per_service,
        "rule_hits_by_service": rule_hits_by_service,
    }
