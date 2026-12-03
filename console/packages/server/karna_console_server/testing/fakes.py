"""In-process stand-ins for the two servers the console talks to: a Kong Admin
API with one Karna-protected service, and an OpenAI-compatible model whose
answers are scripted. Both record every request they receive, so the contract
test also pins what the console sends out."""
from __future__ import annotations

import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

SHOP_ID = "11111111-1111-4111-8111-111111111111"
API_ID = "22222222-2222-4222-8222-222222222222"
ROUTE_ID = "33333333-3333-4333-8333-333333333333"
KARNA_ID = "44444444-4444-4444-8444-444444444444"
CORS_ID = "55555555-5555-4555-8555-555555555555"

NATIVE_RULE = {"id": "1001", "phase": "access", "message": "Block admin probes",
               "conditions": [{"target": "request.path", "op": "beginsWith", "value": "/wp-admin"}],
               "action": {"block": {}}}


def initial_kong_state() -> dict:
    karna_config = {
        "engine_blocking_mode": True,
        "paranoia_level": 2,
        "coreruleset_enabled": True,
        "crs_plugins_enabled": ["wordpress-rule-exclusions"],
        "rules_request": [json.dumps(NATIVE_RULE, separators=(",", ":"))],
        "custom_secrules": ['SecRule ARGS "@contains evil" "id:2001,phase:2,deny,status:403"'],
        "rule_action_overrides": ['{"selector":{"ids":["942100"]},"action":{"type":"passthrough"}}'],
        "rule_response_overrides": ['{"selector":{"tags":["attack-xss"]},"response":{"status_code":406}}'],
        "redis_password": "s3cret",
        "auditlog_enabled": True,
    }
    return {
        "services": [
            {"id": SHOP_ID, "name": "shop", "protocol": "http", "host": "shop-upstream", "port": 8080,
             "path": "/", "tags": None},
            {"id": API_ID, "name": "api", "protocol": "https", "host": "api-upstream", "port": 443,
             "path": None, "tags": None},
        ],
        "routes": [
            {"id": ROUTE_ID, "name": "shop-route", "hosts": ["shop.example"], "paths": ["/"],
             "service": {"id": SHOP_ID}},
        ],
        "plugins": [
            {"id": KARNA_ID, "name": "karna", "enabled": True, "service": {"id": SHOP_ID},
             "config": karna_config},
            {"id": CORS_ID, "name": "cors", "enabled": True, "service": {"id": API_ID}, "config": {}},
        ],
    }


class _Recorder:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.log: list[dict] = []

    def record(self, entry: dict) -> None:
        with self.lock:
            self.log.append(entry)

    def take(self) -> list[dict]:
        with self.lock:
            out, self.log = self.log, []
        return out


def _serve(handler_cls) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class FakeKong:
    """A tiny Kong Admin API. Collections page one item at a time so the
    console's cursor handling is exercised."""

    def __init__(self) -> None:
        self.state = initial_kong_state()
        self.recorder = _Recorder()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _body(self):
                length = int(self.headers.get("content-length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    return json.loads(raw) if raw else None
                except ValueError:
                    return raw.decode("utf-8", "replace")

            def _send(self, status: int, body) -> None:
                data = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _handle(self, method: str) -> None:
                body = self._body() if method in ("POST", "PUT", "PATCH") else None
                fake.recorder.record({"method": method, "path": self.path, "body": body,
                                      "token": self.headers.get("kong-admin-token")})
                status, out = fake.route(method, self.path, body)
                self._send(status, out)

            def do_GET(self):
                self._handle("GET")

            def do_PATCH(self):
                self._handle("PATCH")

            def do_PUT(self):
                self._handle("PUT")

            def do_POST(self):
                self._handle("POST")

            def do_DELETE(self):
                self._handle("DELETE")

        self.server = _serve(Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"

    def route(self, method: str, raw_path: str, body):
        parts = urlsplit(raw_path)
        segs = [s for s in parts.path.split("/") if s]
        query = parse_qs(parts.query)
        if not segs:
            return 200, {"version": "3.9.1", "hostname": "kong-fake", "tagline": "Welcome to kong"}
        if segs[:2] == ["karna", "crs-plugins"] and len(segs) == 3:
            if segs[2] != KARNA_ID:
                return 404, {"message": "Not found"}
            return 200, {"path": "/opt/coreruleset-plugins/",
                         "plugins": [{"name": "wordpress-rule-exclusions", "config_file_count": 1},
                                     {"name": "drupal-rule-exclusions", "config_file_count": 2}]}
        collection = segs[0]
        if collection not in self.state:
            return 404, {"message": "Not found"}
        rows = self.state[collection]
        if len(segs) == 1:
            if method != "GET":
                return 405, {"message": "Method not allowed"}
            offset = int((query.get("offset") or ["0"])[0])
            page = rows[offset:offset + 1]
            nxt = f"/{collection}?offset={offset + 1}" if offset + 1 < len(rows) else None
            return 200, {"data": copy.deepcopy(page), "next": nxt}
        if len(segs) == 2:
            row = next((r for r in rows if segs[1] in (r.get("id"), r.get("name"))), None)
            if row is None:
                return 404, {"message": "Not found"}
            if method == "GET":
                return 200, copy.deepcopy(row)
            if method == "PATCH" and isinstance(body, dict):
                for key, value in body.items():
                    row[key] = copy.deepcopy(value)
                return 200, copy.deepcopy(row)
            if method == "DELETE":
                rows.remove(row)
                return 204, None
        return 404, {"message": "Not found"}

    def stop(self) -> None:
        self.server.shutdown()


class FakeModel:
    """An OpenAI-compatible endpoint. Each POST pops the next scripted reply:
    ("json", body), or ("status", code, text)."""

    def __init__(self) -> None:
        self.script: list[tuple] = []
        self.recorder = _Recorder()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, status: int, data: bytes, content_type: str) -> None:
                self.send_response(status)
                self.send_header("content-type", content_type)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                fake.recorder.record({"method": "GET", "path": self.path,
                                      "authorization": self.headers.get("authorization")})
                if self.path.endswith("/models"):
                    self._reply(200, json.dumps({"data": [{"id": "fake-model"}, {"id": "legacy-model"}]}).encode(),
                                "application/json")
                else:
                    self._reply(404, b"{}", "application/json")

            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                payload = json.loads(self.rfile.read(length) or b"{}")
                fake.recorder.record({"method": "POST", "path": self.path, "payload": payload,
                                      "authorization": self.headers.get("authorization")})
                if not fake.script:
                    self._reply(500, b'{"error":"script exhausted"}', "application/json")
                    return
                step = fake.script.pop(0)
                if step[0] == "json":
                    self._reply(200, json.dumps(step[1]).encode(), "application/json")
                else:
                    self._reply(step[1], step[2].encode(), "application/json")

        self.server = _serve(Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/v1"

    def stop(self) -> None:
        self.server.shutdown()


def tool_reply(*calls: tuple[str, dict], text: str = "") -> dict:
    return {"choices": [{"message": {
        "role": "assistant", "content": text,
        "tool_calls": [{"id": f"call_{i}", "type": "function",
                        "function": {"name": name, "arguments": json.dumps(args)}}
                       for i, (name, args) in enumerate(calls)],
    }}]}


def text_reply(text: str) -> dict:
    return {"choices": [{"message": {"role": "assistant", "content": text}}]}
