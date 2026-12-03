"""The dashboard payload: one document with statistics, services, rules,
overrides and settings, built from events and the Kong inventory."""
from __future__ import annotations

import json
import re

from .karna_config import CRS_FIX_IMPACT, DEFAULT_RULESETS, count_json_array, etag, public_service_config
from .stats import dashboard_sections, engine_info


def build_payload(events: list[dict], statistics: dict, kong: dict, *, start_ms: int, crs_version: str,
                  log_store: dict, log_sources: list[dict], connection: dict | None) -> dict:
    """`events` are the newest events, newest first, as the Events page lists
    them; `statistics` is EventSource.statistics over the window at `start_ms`
    (see stats.py). `log_store` and `log_sources` describe where events come
    from; `connection` is the public view of the Kong connection, or None."""
    agg = dashboard_sections(statistics, start_ms)
    per_service = {s["service_id"]: s for s in statistics["services"]}
    rule_hits_by_service = {(h["service_id"], h["rule_id"]): h["hits"] for h in statistics["rule_hits_by_service"]}

    services = []
    overrides_action = []
    overrides_response = []
    local_rules = []
    custom_secrules = []
    crs_plugins_by_name = {}
    rulesets = DEFAULT_RULESETS
    redis = {"host": "—", "port": 6379, "database": 0, "inspect_enabled": False,
             "on_error": "skip", "timeout_ms": 50, "keepalive_pool_size": 64}
    first_cfg_seen = False

    for s in kong.get("services", []):
        sid = s.get("id")
        cfg = kong.get("karna_by_service", {}).get(sid)
        if cfg is None:
            continue  # only services carrying a karna plugin
        routes = kong.get("routes_by_service", {}).get(sid, [])
        r0 = routes[0] if routes else {}
        route_hosts = r0.get("hosts") or []
        route_paths = r0.get("paths") or []
        host = route_hosts[0] if route_hosts else (route_paths[0] if route_paths else (s.get("host") or "—"))
        proto = s.get("protocol") or "http"
        sport = s.get("port") or (443 if proto == "https" else 80)
        upstream_url = f"{proto}://{s.get('host') or ''}:{sport}{s.get('path') or ''}"
        ps = per_service.get(sid, {"requests": 0, "blocked": 0, "latency_p95": 0.0})
        block_rate = round((ps["blocked"] / ps["requests"] * 100), 1) if ps["requests"] else 0.0
        plugin_id = kong.get("karna_plugin_id_by_service", {}).get(sid)
        inventory = kong.get("crs_inventory_by_plugin", {}).get(plugin_id, {})
        available_plugins = inventory.get("plugins") if isinstance(inventory.get("plugins"), list) else []
        enabled_plugins = cfg.get("crs_plugins_enabled") or []
        services.append({
            "id": sid, "plugin_id": plugin_id,
            "name": s.get("name") or sid, "host": host, "routes": len(routes),
            "upstream_url": upstream_url, "route_id": r0.get("id"),
            "route_hosts": route_hosts, "route_paths": route_paths,
            "config": {
                **public_service_config(cfg),
                "engine_blocking_mode": bool(cfg.get("engine_blocking_mode", False)),
                "engine_fast_path": bool(cfg.get("engine_fast_path", True)),
                "engine_re2_scan": bool(cfg.get("engine_re2_scan", True)),
                "engine_ac_pm": bool(cfg.get("engine_ac_pm", True)),
                "engine_re2_match": bool(cfg.get("engine_re2_match", True)),
                "paranoia_level": int(cfg.get("paranoia_level", 1) or 1),
                "coreruleset_enabled": bool(cfg.get("coreruleset_enabled", True)),
                "coreruleset_rulesets": cfg.get("coreruleset_rulesets") or DEFAULT_RULESETS,
                "rules_request_count": count_json_array(cfg.get("rules_request")),
                "custom_secrules_count": count_json_array(cfg.get("custom_secrules")),
                "crs_plugins_path": inventory.get("path") or cfg.get("crs_plugins_path") or "/opt/coreruleset-plugins/",
                "crs_plugins_enabled": enabled_plugins,
                "crs_plugins_available": available_plugins,
            },
            "observed": {
                "reqs_24h": ps["requests"], "block_rate": block_rate,
                "latency_p95_ms": ps["latency_p95"],
                "status": "tuning" if block_rate > 4 else "healthy",
            },
        })

        sname = s.get("name") or sid
        pid = kong.get("karna_plugin_id_by_service", {}).get(sid)
        if not first_cfg_seen:
            rulesets = cfg.get("coreruleset_rulesets") or DEFAULT_RULESETS
            redis = {
                "host": cfg.get("redis_host", "—"), "port": int(cfg.get("redis_port", 6379) or 6379),
                "database": int(cfg.get("redis_database", 0) or 0),
                "inspect_enabled": bool(cfg.get("redis_inspect_enabled", False)),
                "on_error": cfg.get("redis_on_error", "skip"),
                "timeout_ms": int(cfg.get("redis_timeout_ms", 50) or 50),
                "keepalive_pool_size": int(cfg.get("redis_keepalive_pool_size", 64) or 64),
            }
            first_cfg_seen = True

        for i, raw in enumerate(cfg.get("rule_action_overrides") or []):
            try:
                o = json.loads(raw)
                overrides_action.append({"service": sname, "plugin_id": pid, "index": i, "etag": etag(raw),
                                         "selector": o.get("selector", {}),
                                         "action": o.get("action", {}), "note": "", "by": "", "hits": 0})
            except (ValueError, TypeError):
                continue
        for i, raw in enumerate(cfg.get("rule_response_overrides") or []):
            try:
                o = json.loads(raw)
                overrides_response.append({"service": sname, "plugin_id": pid, "index": i, "etag": etag(raw),
                                           "selector": o.get("selector", {}),
                                           "response": o.get("response", {}), "by": ""})
            except (ValueError, TypeError):
                continue
        for i, raw in enumerate(cfg.get("rules_request") or []):
            try:
                rule = json.loads(raw)
                action = rule.get("action", {})
                controls = rule.get("rule_control")
                kind = next(iter(action.keys()), "—") if isinstance(action, dict) else "—"
                if kind == "—" and isinstance(controls, list) and controls:
                    kind = "exclusion"
                local_rules.append({"id": str(rule.get("id", "—")), "service": sname,
                                    "plugin_id": pid, "index": i, "etag": etag(raw), "rule": rule,
                                    "phase": rule.get("phase", "access"), "message": rule.get("message", ""),
                                    "action_kind": kind,
                                    "hits": rule_hits_by_service.get((sid, str(rule.get("id", "—"))), 0)})
            except (ValueError, TypeError):
                continue
        for i, raw in enumerate(cfg.get("custom_secrules") or []):
            text = str(raw)
            match = re.search(r"\bid\s*:\s*[\"']?(\d+)", text, re.IGNORECASE)
            rule_id = match.group(1) if match else f"{sname}:{i}"
            custom_secrules.append({"id": rule_id, "service": sname,
                                    "plugin_id": pid, "index": i, "etag": etag(raw), "text": text,
                                    "hits": rule_hits_by_service.get((sid, rule_id), 0)})
        available_by_name = {
            item.get("name"): item for item in available_plugins
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        }
        for name in sorted(set(available_by_name) | set(enabled_plugins)):
            item = available_by_name.get(name, {})
            plugin_summary = crs_plugins_by_name.setdefault(name, {
                "name": name,
                "installed": name in available_by_name,
                "config_file_count": int(item.get("config_file_count", 0) or 0),
                "services": [],
            })
            if name in enabled_plugins:
                plugin_summary["services"].append(sname)

    return {
        "ENGINE": engine_info(events, crs_version),
        "TRAFFIC": agg["traffic"],
        "CATEGORY_COUNTS": agg["category_counts"],
        "TOP_RULES": agg["top_rules"],
        "RULE_ACTIVITY": agg["rule_activity"],
        "SERVICES": services,
        "EVENTS": events,
        "RULE_ACTION_OVERRIDES": overrides_action,
        "RULE_RESPONSE_OVERRIDES": overrides_response,
        "CRS_RULESETS": rulesets,
        "LOCAL_RULES": local_rules,
        "CUSTOM_SECRULES": custom_secrules,
        "CRS_PLUGINS": sorted(crs_plugins_by_name.values(), key=lambda item: item["name"]),
        "CRS_FIX_IMPACT": CRS_FIX_IMPACT,
        "REDIS": redis,
        "LOG_SOURCES": log_sources,
        "LOG_STORE": log_store,
        "LATENCY": agg["latency"],
        "KONG_CONNECTED": kong.get("connected", False),
        "KONG_CONNECTION": connection,
    }
