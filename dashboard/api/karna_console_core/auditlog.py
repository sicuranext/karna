"""The audit log v2 event model: rule categories, what Karna did with a
request, and the short form of an event that tools and lists show."""
from __future__ import annotations

# ---- category derivation (mirror of web/src/data/categories.js) ----
_PREFIX = {
    "913": "scanner", "920": "proto", "921": "proto", "922": "proto",
    "930": "lfi", "931": "rfi", "932": "rce", "933": "php", "934": "generic",
    "941": "xss", "942": "sqli", "943": "session", "944": "java",
}


# rule ids Karna's always-on validation gates write in the audit log (ka_engine.lua)
_GATE_IDS = frozenset({
    "method_allowed", "uri_path_check_violation", "check_request_headers_allowed",
    "check_request_content_type_charset", "check_request_content_type_enforce",
    "request_body_parser_violation", "limit_arg_num", "check_arg_len",
})


def category_for_rule(rule_id: str, tags) -> str:
    rid = str(rule_id or "")
    if rid.startswith("mcp"):
        return "mcp"
    if rid in _GATE_IDS or (rid[:1].isalpha() and rid.startswith(("ka_", "gate_", "method", "content_type", "path", "arg"))):
        return "gate"
    fam = _PREFIX.get(rid[:3])
    if fam:
        return fam
    low = [str(t).lower() for t in (tags or [])]
    if any("sqli" in t or "sql_injection" in t for t in low):
        return "sqli"
    if any("xss" in t for t in low):
        return "xss"
    if any("rce" in t or "command" in t for t in low):
        return "rce"
    if any("lfi" in t for t in low):
        return "lfi"
    if any("scanner" in t for t in low):
        return "scanner"
    return "other"


def disposition(ev: dict) -> str:
    acts = [m.get("action") for m in ev.get("matches", [])]
    if "block" in acts:
        return "blocked"
    if "rate_limited" in acts:
        return "rate_limited"
    if "sanitized" in acts:
        return "sanitized"
    if "detect" in acts:
        return "detected"
    if acts and all(a == "log" for a in acts):
        return "observed"
    return "allowed"


ENFORCED = {"blocked", "rate_limited", "sanitized"}


def event_summary(ev: dict) -> dict:
    req = ev.get("request") or {}
    return {
        "request_id": ev.get("request_id"), "time": ev.get("timestamp"),
        "service": (ev.get("service") or {}).get("name"), "client_ip": (ev.get("client") or {}).get("ip"),
        "method": req.get("method"), "uri": str(req.get("uri") or "")[:200],
        "status": (ev.get("response") or {}).get("status"),
        "matches": [{"rule_id": m.get("rule_id"), "action": m.get("action"),
                     "message": str(m.get("message") or "")[:120]}
                    for m in (ev.get("matches") or [])[:8] if isinstance(m, dict)],
    }
