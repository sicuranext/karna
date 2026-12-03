"""HTTP contract scenario for the console API.

Starts the console as the container does (`app:app`, lifespan included) against
fake Kong and model servers and real audit log files, walks every endpoint
through its normal and refused paths, and prints one normalized JSON document:
each step's status and body, plus what the console sent to Kong and to the
model during that step.

The output must not change when the code is reorganised. Run it through
`test_http_contract.py`; `python contract/scenario.py --update` rewrites the
golden file after an intended change.

Everything is configured through the environment before `app` is imported,
so this runs in its own process.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
API_DIR = HERE.parent
GOLDEN = HERE / "http_contract.json"
sys.path.insert(0, str(API_DIR))

from karna_console_server.testing import fakes  # noqa: E402

SETUP_TOKEN = "contract-setup-token-0123456789abcdef"
EMAIL = "Admin@Example.test"
PASSWORD = "contract-password-1"
NEW_PASSWORD = "contract-password-2"
KONG_TOKEN = "contract-kong-admin-token"
MODEL_KEY = "contract-model-key"


def _events(base_hour: datetime) -> list[dict]:
    def at(hours_ago: int) -> str:
        moment = base_hour - timedelta(hours=hours_ago) + timedelta(seconds=hours_ago * 60)
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

    def ev(rid, hours_ago, service, ip, status, matches, latency=10, uri="/"):
        service_id = {"shop": fakes.SHOP_ID, "api": fakes.API_ID}[service]
        return {"request_id": rid, "timestamp": at(hours_ago), "service": {"name": service, "id": service_id},
                "client": {"ip": ip}, "request": {"method": "GET", "uri": uri},
                "response": {"status": status, "latencies": {"kong": latency}},
                "engine": {"name": "karna", "version": "1.9.0", "commit": "abcdef1234567"},
                "matches": matches}

    return [
        ev("req-1", 1, "shop", "198.51.100.1", 403, [
            {"rule_id": "942100", "action": "block", "message": "SQL injection", "tags": ["attack-sqli"]}],
           latency=12, uri="/?id=1%27or"),
        ev("req-2", 2, "shop", "198.51.100.2", 200, [
            {"rule_id": "941100", "action": "detect", "message": "XSS", "tags": ["attack-xss"]}], latency=7),
        ev("req-3", 3, "api", "198.51.100.1", 200, [
            {"rule_id": "920350", "action": "log", "message": "Host is an IP", "tags": ["protocol"]}], latency=30),
        ev("req-4", 1, "shop", "198.51.100.3", 403, [
            {"rule_id": "1001", "action": "block", "message": "Block admin probes", "tags": []}],
           uri="/wp-admin/"),
        ev("req-5", 5, "shop", "198.51.100.4", 429, [
            {"rule_id": "ka_rate", "action": "rate_limited", "message": "Too many requests", "tags": []}]),
        ev("req-6", 0, "shop", "198.51.100.5", 200, [], latency=4),
    ]


# ---- normalization ----
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$")
_ISO_INNER_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?")
_HOUR_RE = re.compile(r"^\d{2}:00$")
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HEX32_RE = re.compile(r"\b[0-9a-f]{32}\b")
_FIXED_IDS = {fakes.SHOP_ID, fakes.API_ID, fakes.ROUTE_ID, fakes.KARNA_ID, fakes.CORS_ID}
_VOLATILE_NUMBERS = {"db_bytes", "latency_ms"}


class Normalizer:
    def __init__(self, replacements: dict[str, str]):
        self.replacements = replacements
        self.ids: dict[str, str] = {}

    def _id(self, value: str, kind: str) -> str:
        if value in _FIXED_IDS:
            return value
        if value not in self.ids:
            self.ids[value] = f"<{kind}-{len(self.ids) + 1}>"
        return self.ids[value]

    def text(self, value: str, key: str | None) -> str:
        for old, new in self.replacements.items():
            value = re.sub(r"(?<!\d)" + re.escape(old) + r"(?!\d)", new, value)
        if key == "token":
            return "<token>"
        if _ISO_RE.match(value):
            return "<datetime>"
        # datetimes inside longer strings (tool results sent to the model are JSON text)
        value = _ISO_INNER_RE.sub("<datetime>", value)
        if key == "label" and _HOUR_RE.match(value):
            return "<hour>"
        value = _UUID_RE.sub(lambda m: self._id(m.group(0), "uuid"), value)
        return _HEX32_RE.sub(lambda m: self._id(m.group(0), "hex"), value)

    def walk(self, value, key: str | None = None):
        if isinstance(value, dict):
            return {k: self.walk(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [self.walk(v, key) for v in value]
        if isinstance(value, str):
            return self.text(value, key)
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, (int, float)):
            if key in _VOLATILE_NUMBERS:
                return "<number>"
            if isinstance(value, int) and 1_000_000_000_000 <= value <= 9_999_999_999_999:
                return "<epoch_ms>"
            if isinstance(value, int) and 1_000_000_000 <= value <= 9_999_999_999:
                return "<epoch_s>"
            for old, new in self.replacements.items():
                if str(value) == old:
                    return new
        return value


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def _model_entry(entry: dict) -> dict:
    if entry["method"] == "GET":
        return entry
    payload = entry["payload"]
    messages = payload.get("messages") or []
    out = {"method": "POST", "path": entry["path"], "authorization": entry["authorization"],
           "model": payload.get("model"), "stream": payload.get("stream"),
           "max_tokens": payload.get("max_tokens"), "temperature": payload.get("temperature"),
           "tools": sorted(t["function"]["name"] for t in payload.get("tools") or []),
           "tools_sha256": _digest(payload.get("tools")) if payload.get("tools") else None,
           "messages": []}
    for message in messages:
        if message.get("role") == "system":
            out["messages"].append({"role": "system", "content_sha256": _digest(message.get("content"))})
        else:
            out["messages"].append(message)
    return out


def run() -> dict:
    work = Path(tempfile.mkdtemp(prefix="karna-contract-"))
    data_dir, audit_dir, skill_dir = work / "data", work / "audit", work / "skill"
    for d in (data_dir, audit_dir, skill_dir / "reference"):
        d.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("---\nname: karna\n---\nKarna skill overview for the contract test.\n")
    (skill_dir / "reference" / "rules.md").write_text("Rules reference for the contract test.\n")

    kong, other_kong, model = fakes.FakeKong(), fakes.FakeKong(), fakes.FakeModel()
    os.environ.update({
        "KARNA_DASH_DATA": str(data_dir),
        "KARNA_AUDITLOG_DIR": str(audit_dir),
        "KONG_ADMIN_URL": kong.url,
        "KONG_ADMIN_TOKEN": KONG_TOKEN,
        "KONG_ADMIN_TOKEN_ORIGIN": kong.url,
        "KARNA_DASH_SETUP_TOKEN": SETUP_TOKEN,
        "KARNA_INGEST_INTERVAL": "0.2",
        "KARNA_SKILL_DIR": str(skill_dir),
        "KARNA_CRS_VERSION": "4.28.0",
        "KARNA_DASH_CREDENTIAL_KEY": "",
    })
    os.environ.pop("KARNA_DASH_SECRET", None)

    now = datetime.now(timezone.utc)
    base_hour = now.replace(minute=0, second=0, microsecond=0)
    audit_file = audit_dir / "karna_auditlog_0_200001010000.jsonl"
    audit_file.write_text("".join(json.dumps(e) + "\n" for e in _events(base_hour)))
    old = time.time() - 3600
    os.utime(audit_file, (old, old))

    from fastapi.testclient import TestClient  # noqa: E402
    import app as console  # noqa: E402

    norm = Normalizer({kong.url: "<kong>", other_kong.url: "<other-kong>", model.url: "<model>",
                       str(kong.port): "<kong-port>", str(other_kong.port): "<other-kong-port>",
                       str(model.port): "<model-port>"})
    steps: list[dict] = []


    with TestClient(console.app) as client:
        def call(name, method, path, body=None, token=None, params=None, stream=False):
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            response = client.request(method, path, json=body, headers=headers, params=params)
            if stream:
                parsed = [json.loads(line) for line in response.text.splitlines() if line.strip()]
            else:
                try:
                    parsed = response.json()
                except ValueError:
                    parsed = response.text
            steps.append({"step": name, "request": f"{method} {path}", "status": response.status_code,
                          "body": parsed,
                          "kong": sorted(kong.recorder.take(), key=lambda e: (e["method"], e["path"])),
                          "other_kong": sorted(other_kong.recorder.take(), key=lambda e: (e["method"], e["path"])),
                          "model": [_model_entry(e) for e in model.recorder.take()]})
            return response.status_code, parsed

        # -- public endpoints and sign-in --
        call("healthz", "GET", "/api/healthz")
        call("auth status before setup", "GET", "/api/auth/status")
        call("dashboard without token", "GET", "/api/dashboard")
        call("register with wrong setup token", "POST", "/api/auth/register",
             {"email": EMAIL, "password": PASSWORD, "setup_token": "wrong"})
        _, body = call("register", "POST", "/api/auth/register",
                       {"email": EMAIL, "password": PASSWORD, "setup_token": SETUP_TOKEN})
        token = body["token"]
        call("register again", "POST", "/api/auth/register",
             {"email": EMAIL, "password": PASSWORD, "setup_token": SETUP_TOKEN})
        call("auth status after setup", "GET", "/api/auth/status")
        call("login wrong password", "POST", "/api/auth/login", {"email": EMAIL, "password": "nope"})
        _, body = call("login", "POST", "/api/auth/login", {"email": EMAIL, "password": PASSWORD})
        token = body["token"]
        call("me", "GET", "/api/auth/me", token=token)

        # -- wait for the ingester --
        deadline = time.time() + 15
        while time.time() < deadline:
            stats = client.get("/api/logs/config", headers={"Authorization": f"Bearer {token}"}).json()
            if stats.get("count") == 6:
                break
            time.sleep(0.2)
        kong.recorder.take()

        # -- reads --
        call("dashboard", "GET", "/api/dashboard", token=token)
        call("changes", "GET", "/api/changes", token=token)
        call("setup state", "GET", "/api/setup", token=token)
        call("logs config", "GET", "/api/logs/config", token=token)
        call("kong connection", "GET", "/api/kong/connection", token=token)
        call("kong connections", "GET", "/api/kong/connections", token=token)
        call("inventory refresh", "POST", "/api/kong/inventory/refresh", token=token)

        # -- Karna config writes --
        call("engine: empty", "PATCH", f"/api/plugins/{fakes.KARNA_ID}/engine", {}, token=token)
        call("engine: rule field refused", "PATCH", f"/api/plugins/{fakes.KARNA_ID}/engine",
             {"rules_request": []}, token=token)
        call("engine: bad paranoia", "PATCH", f"/api/plugins/{fakes.KARNA_ID}/engine",
             {"paranoia_level": 9}, token=token)
        call("engine: uninstalled crs plugin", "PATCH", f"/api/plugins/{fakes.KARNA_ID}/engine",
             {"crs_plugins_enabled": ["missing-plugin"]}, token=token)
        call("engine: unknown plugin", "PATCH", f"/api/plugins/{fakes.CORS_ID}/engine",
             {"paranoia_level": 1}, token=token)
        call("engine: update", "PATCH", f"/api/plugins/{fakes.KARNA_ID}/engine",
             {"paranoia_level": 3, "crs_plugins_enabled": ["drupal-rule-exclusions"],
              "coreruleset_rulesets": {"php": False}, "redis_password": None,
              "default_block_response_headers": {"X-Blocked": "yes"}}, token=token)

        call("rule add: bad kind", "POST", f"/api/plugins/{fakes.KARNA_ID}/rules",
             {"kind": "lua", "rule": {}}, token=token)
        call("rule add: native without condition", "POST", f"/api/plugins/{fakes.KARNA_ID}/rules",
             {"kind": "native", "rule": {"id": "x", "conditions": [], "action": {"block": {}}}}, token=token)
        call("rule add: native", "POST", f"/api/plugins/{fakes.KARNA_ID}/rules",
             {"kind": "native", "rule": {"id": "1002", "conditions": [{"target": "request.path", "op": "eq",
                                                                        "value": "/x"}],
                                         "action": {"block": {}}}}, token=token)
        call("rule add: seclang", "POST", f"/api/plugins/{fakes.KARNA_ID}/rules",
             {"kind": "seclang", "rule": 'SecRule ARGS "@rx bad" "id:2002,phase:2,deny"'}, token=token)
        _, dash = call("dashboard after rule writes", "GET", "/api/dashboard", token=token)
        native = {r["id"]: r for r in dash["LOCAL_RULES"]}
        call("rule edit: missing etag", "PATCH", f"/api/plugins/{fakes.KARNA_ID}/rules/native/0",
             {"rule": fakes.NATIVE_RULE}, token=token)
        call("rule edit: stale etag", "PATCH", f"/api/plugins/{fakes.KARNA_ID}/rules/native/0",
             {"rule": fakes.NATIVE_RULE}, token=token, params={"expected": "0000000000000000"})
        call("rule edit: out of range", "PATCH", f"/api/plugins/{fakes.KARNA_ID}/rules/native/9",
             {"rule": fakes.NATIVE_RULE}, token=token, params={"expected": "x"})
        call("rule edit", "PATCH", f"/api/plugins/{fakes.KARNA_ID}/rules/native/0",
             {"rule": {**fakes.NATIVE_RULE, "message": "Block admin probes (edited)"}}, token=token,
             params={"expected": native["1001"]["etag"]})
        call("rule delete", "DELETE", f"/api/plugins/{fakes.KARNA_ID}/rules/native/1", token=token,
             params={"expected": native["1002"]["etag"]})
        seclang = dash["CUSTOM_SECRULES"][0]
        call("rule delete seclang", "DELETE", f"/api/plugins/{fakes.KARNA_ID}/rules/seclang/0", token=token,
             params={"expected": seclang["etag"]})

        call("override add: bad kind", "POST", f"/api/plugins/{fakes.KARNA_ID}/overrides/other",
             {"selector": {"any": True}}, token=token)
        call("override add: empty selector", "POST", f"/api/plugins/{fakes.KARNA_ID}/overrides/action",
             {"selector": {}, "action": {"type": "block"}}, token=token)
        call("override add: action", "POST", f"/api/plugins/{fakes.KARNA_ID}/overrides/action",
             {"selector": {"ids": ["941100"]}, "action": {"type": "block"}}, token=token)
        call("override add: response", "POST", f"/api/plugins/{fakes.KARNA_ID}/overrides/response",
             {"selector": {"any": True}, "response": {"status_code": "418", "body": "teapot"}}, token=token)
        _, dash = call("dashboard after override writes", "GET", "/api/dashboard", token=token)
        action_overrides = dash["RULE_ACTION_OVERRIDES"]
        call("override edit", "PATCH", f"/api/plugins/{fakes.KARNA_ID}/overrides/action/0",
             {"selector": {"ids": ["942100"]}, "action": {"type": "fix"}}, token=token,
             params={"expected": action_overrides[0]["etag"]})
        call("override delete", "DELETE", f"/api/plugins/{fakes.KARNA_ID}/overrides/action/1", token=token,
             params={"expected": action_overrides[1]["etag"]})

        # -- retention --
        call("logs ttl: missing", "PATCH", "/api/logs/config", {}, token=token)
        call("logs ttl: invalid", "PATCH", "/api/logs/config", {"ttl_days": "abc"}, token=token)
        call("logs ttl", "PATCH", "/api/logs/config", {"ttl_days": 14}, token=token)
        call("logs purge: unconfirmed", "POST", "/api/logs/purge", {}, token=token)

        # -- AI profiles --
        call("ai providers", "GET", "/api/ai/providers", token=token)
        call("ai profile: openai without key", "POST", "/api/ai/profiles",
             {"name": "OpenAI", "provider": "openai", "model": "gpt-x"}, token=token)
        call("ai profile: metadata url", "POST", "/api/ai/profiles",
             {"name": "Bad", "provider": "custom", "model": "m", "base_url": "http://169.254.169.254/v1"},
             token=token)
        _, body = call("ai profile: agent", "POST", "/api/ai/profiles",
                       {"name": "Agent", "provider": "custom", "model": "fake-model", "base_url": model.url,
                        "api_key": MODEL_KEY, "is_default": True}, token=token)
        agent_profile = body["profile"]["id"]
        _, body = call("ai profile: legacy", "POST", "/api/ai/profiles",
                       {"name": "Legacy", "provider": "custom", "model": "legacy-model", "base_url": model.url},
                       token=token)
        legacy_profile = body["profile"]["id"]
        call("ai profile: duplicate name", "POST", "/api/ai/profiles",
             {"name": "Agent", "provider": "custom", "model": "m", "base_url": model.url}, token=token)
        call("ai profile: change origin keeps key", "POST", "/api/ai/profiles",
             {"id": agent_profile, "name": "Agent", "provider": "custom", "model": "fake-model",
              "base_url": "http://localhost:1/v1"}, token=token)
        call("ai profile: test saved", "POST", "/api/ai/profiles/test",
             {"id": agent_profile, "name": "Agent", "provider": "custom", "model": "fake-model",
              "base_url": model.url}, token=token)
        _, body = call("ai profile: temp", "POST", "/api/ai/profiles",
                       {"name": "Temp", "provider": "custom", "model": "m", "base_url": model.url}, token=token)
        call("ai profile: delete", "DELETE", f"/api/ai/profiles/{body['profile']['id']}", token=token)
        call("ai profile: delete missing", "DELETE", f"/api/ai/profiles/{body['profile']['id']}", token=token)
        call("ai profiles", "GET", "/api/ai/profiles", token=token)

        # -- assistant with tools --
        call("chat: no profile", "POST", "/api/assistant/chat", {"message": "hi"}, token=token)
        call("chat: empty message", "POST", "/api/assistant/chat",
             {"message": " ", "profile_id": agent_profile}, token=token)
        call("chat: bad mention", "POST", "/api/assistant/chat",
             {"message": "hi", "profile_id": agent_profile, "mentions": [{"type": "x", "id": "y"}]}, token=token)
        model.script = [
            ("json", fakes.tool_reply(("list_services", {}), ("search_events", {"service": "shop"}),
                                      ("read_skill", {"file": "rules"}), ("not_a_tool", {}))),
            ("json", fakes.tool_reply(("karna_update_config",
                                       {"service": "shop", "changes": {"engine_blocking_mode": False}}),
                                      ("karna_add_rule", {"service": "shop", "rule": fakes.NATIVE_RULE}),
                                      text="I can switch blocking off.")),
        ]
        _, events = call("chat: agent proposes a risky change", "POST", "/api/assistant/chat",
                         {"message": "Switch shop to detection", "profile_id": agent_profile,
                          "mentions": [{"type": "service", "id": fakes.SHOP_ID}]}, token=token, stream=True)
        conversation = next(e for e in events if e["type"] == "run.started")["conversation_id"]
        action = next(e for e in events if e["type"] == "action.created")["action"]
        call("action authorize: no confirmation", "POST", f"/api/assistant/actions/{action['id']}/authorize",
             {}, token=token)
        call("action authorize: wrong confirmation", "POST", f"/api/assistant/actions/{action['id']}/authorize",
             {"confirm": "api"}, token=token)
        call("action authorize", "POST", f"/api/assistant/actions/{action['id']}/authorize",
             {"confirm": "shop"}, token=token)
        call("action authorize again", "POST", f"/api/assistant/actions/{action['id']}/authorize",
             {"confirm": "shop"}, token=token)
        model.script = [("json", fakes.text_reply("Blocking is now off for shop."))]
        call("chat: resume", "POST", "/api/assistant/chat",
             {"resume": True, "conversation_id": conversation, "profile_id": agent_profile},
             token=token, stream=True)
        model.script = [("json", fakes.tool_reply(("kong_request", {"method": "PATCH",
                                                                    "path": f"/services/{fakes.API_ID}",
                                                                    "body": {"tags": ["reviewed"]}})))]
        _, events = call("chat: agent proposes a kong write", "POST", "/api/assistant/chat",
                         {"message": "Tag the api service", "profile_id": agent_profile,
                          "conversation_id": conversation}, token=token, stream=True)
        action = next(e for e in events if e["type"] == "action.created")["action"]
        call("action reject", "POST", f"/api/assistant/actions/{action['id']}/reject", token=token)
        call("action reject again", "POST", f"/api/assistant/actions/{action['id']}/reject", token=token)
        call("action reject missing", "POST", "/api/assistant/actions/missing/reject", token=token)

        # -- assistant without tools: typed proposal --
        proposal = {"summary": "Detection only for shop",
                    "operation": {"type": "update_config", "plugin_id": fakes.KARNA_ID,
                                  "changes": {"engine_blocking_mode": False}}}
        model.script = [
            ("status", 400, '{"error":"this model does not support tools"}'),
            ("json", fakes.text_reply("Here is a proposal.\n<karna_proposal>" + json.dumps(proposal)
                                      + "</karna_proposal>")),
        ]
        _, events = call("chat: legacy model proposal", "POST", "/api/assistant/chat",
                         {"message": "Proposal please", "profile_id": legacy_profile,
                          "mentions": [{"type": "config", "id": fakes.SHOP_ID}]}, token=token, stream=True)
        legacy_conversation = next(e for e in events if e["type"] == "run.started")["conversation_id"]
        created = next(e for e in events if e["type"] == "proposal.created")["proposal"]
        call("proposal apply: no confirmation", "POST", f"/api/assistant/proposals/{created['id']}/apply",
             {}, token=token)
        call("proposal apply", "POST", f"/api/assistant/proposals/{created['id']}/apply",
             {"confirm_service": "shop"}, token=token)
        call("proposal reject after apply", "POST", f"/api/assistant/proposals/{created['id']}/reject",
             token=token)
        model.script = [
            ("status", 400, '{"error":"this model does not support tools"}'),
            ("json", fakes.text_reply("Rule proposal.\n<karna_proposal>" + json.dumps(
                {"summary": "Add a rule", "operation": {"type": "add_rule", "plugin_id": fakes.KARNA_ID,
                                                         "kind": "native", "rule": fakes.NATIVE_RULE}})
                                      + "</karna_proposal>")),
        ]
        _, events = call("chat: legacy rule proposal", "POST", "/api/assistant/chat",
                         {"message": "A rule", "profile_id": legacy_profile, "conversation_id": legacy_conversation,
                          "mentions": [{"type": "rules", "id": fakes.SHOP_ID}]}, token=token, stream=True)
        created = next(e for e in events if e["type"] == "proposal.created")["proposal"]
        call("proposal reject", "POST", f"/api/assistant/proposals/{created['id']}/reject", token=token)
        call("proposal apply missing", "POST", "/api/assistant/proposals/missing/apply", {}, token=token)

        call("conversations", "GET", "/api/assistant/conversations", token=token)
        call("conversation", "GET", f"/api/assistant/conversations/{conversation}", token=token)
        call("conversation missing", "GET", "/api/assistant/conversations/missing", token=token)
        call("conversation delete", "DELETE", f"/api/assistant/conversations/{legacy_conversation}", token=token)

        # -- Kong connections --
        other = {"name": "Other Kong", "protocol": "http", "host": "127.0.0.1", "port": other_kong.port}
        call("connection save: bad field", "POST", "/api/kong/connections", {**other, "url": "x"}, token=token)
        call("connection save: metadata host", "POST", "/api/kong/connections",
             {**other, "host": "169.254.169.254"}, token=token)
        _, body = call("connection save", "POST", "/api/kong/connections", other, token=token)
        other_id = body["connection"]["id"]
        call("connection save: duplicate name", "POST", "/api/kong/connections", other, token=token)
        call("connection test: unreachable", "POST", "/api/kong/connection/test",
             {"name": "Down", "protocol": "http", "host": "127.0.0.1", "port": 1}, token=token)
        call("connection activate", "POST", f"/api/kong/connections/{other_id}/activate", token=token)
        call("dashboard on other connection", "GET", "/api/dashboard", token=token)
        call("connection delete active", "DELETE", f"/api/kong/connections/{other_id}", token=token)
        call("connection test-activate", "POST", "/api/kong/connections/test-activate",
             {"name": "Main Kong", "protocol": "http", "host": "127.0.0.1", "port": kong.port}, token=token)
        call("connection delete", "DELETE", f"/api/kong/connections/{other_id}", token=token)
        call("connection delete missing", "DELETE", f"/api/kong/connections/{other_id}", token=token)
        call("connection patch", "PATCH", "/api/kong/connection",
             {"name": "Main Kong renamed", "protocol": "http", "host": "127.0.0.1", "port": kong.port}, token=token)
        call("kong connections after changes", "GET", "/api/kong/connections", token=token)

        # -- setup, purge, password, logout --
        call("setup complete", "POST", "/api/setup/complete", {"skipped": True}, token=token)
        call("setup state after", "GET", "/api/setup", token=token)
        call("logs purge", "POST", "/api/logs/purge", {"confirm": True}, token=token)
        call("password: wrong current", "POST", "/api/auth/password",
             {"current_password": "nope", "new_password": NEW_PASSWORD}, token=token)
        _, body = call("password", "POST", "/api/auth/password",
                       {"current_password": PASSWORD, "new_password": NEW_PASSWORD}, token=token)
        call("old token after password change", "GET", "/api/auth/me", token=token)
        token = body["token"]
        call("changes at the end", "GET", "/api/changes", token=token)
        call("capabilities", "GET", "/api/capabilities")
        call("assistant profiles", "GET", "/api/assistant/profiles", token=token)
        call("dashboard fresh", "GET", "/api/dashboard", token=token, params={"fresh": "true"})
        call("logout", "POST", "/api/auth/logout", token=token)
        call("me after logout", "GET", "/api/auth/me", token=token)

    kong.stop()
    other_kong.stop()
    model.stop()
    return norm.walk({"steps": steps})


def main() -> None:
    """`scenario.py --out PATH` writes the result to PATH (the console prints
    to stdout, so stdout cannot carry it); `--update` rewrites the golden file."""
    result = json.dumps(run(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if "--update" in sys.argv:
        GOLDEN.write_text(result, encoding="utf-8")
        print(f"wrote {GOLDEN}")
    elif "--out" in sys.argv:
        Path(sys.argv[sys.argv.index("--out") + 1]).write_text(result, encoding="utf-8")
    else:
        raise SystemExit("usage: scenario.py --out PATH | --update")


if __name__ == "__main__":
    main()
