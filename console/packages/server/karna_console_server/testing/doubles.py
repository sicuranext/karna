"""Test doubles for the shared server's interfaces, for an edition's tests and
for the server's own: an identity picked by a header, an Authz from a table,
in-memory change log and events, a KongAccess to a fake Kong, and stand-ins
for what a test does not use."""
from __future__ import annotations

from karna_console_core.stats import count_rule_actions, statistics_from_events

from ..deps import Principal


class HeaderIdentity:
    def principal(self, request):
        user = request.headers.get("x-test-user")
        return Principal(id=user, name=user.title()) if user else None


class TableAuthz:
    """user -> (allowed actions, visible services or None)."""

    def __init__(self, table):
        self.table = table

    def allows(self, principal, action, service_id=None):
        return action in self.table[principal.id][0]

    def visible_services(self, principal):
        return self.table[principal.id][1]


class MemoryChanges:
    def __init__(self):
        self.entries = []

    def append(self, principal, entry):
        self.entries.insert(0, entry)

    def read(self, principal, limit):
        return self.entries[:limit]


class MemoryEvents:
    """An EventSource over a list of audit records; the reference the
    EventSource contract (conformance.py) compares other sources with."""

    def __init__(self, events):
        self.events = events

    def for_principal(self, principal):
        return self

    def _scoped(self, scope):
        return [e for e in self.events if scope is None or e["service"]["id"] in scope]

    def statistics(self, scope, start_ms, end_ms):
        return statistics_from_events(self._scoped(scope), start_ms, end_ms)

    def rule_actions(self, scope, service, since_ms, limit):
        return count_rule_actions(self._scoped(scope), limit)

    def query(self, scope, service, rule_id, client_ip, action, since_ms, path_contains, limit):
        out = [e for e in self._scoped(scope) if service in (None, e["service"]["name"], e["service"]["id"])]
        out.sort(key=lambda e: e.get("timestamp", ""), reverse=True)
        return out[:limit]

    def get(self, scope, request_id):
        return next((e for e in self._scoped(scope) if e["request_id"] == request_id), None)

    def describe(self):
        return {"engine": "memory"}, []


class FakeKongAccess:
    def __init__(self, url):
        self._url = url

    def for_principal(self, principal):
        return self

    def connection(self):
        return {"id": "fake", "name": "Fake Kong"}

    def url(self, connection=None):
        return self._url

    def headers(self, connection=None):
        return {}

    def public(self, connection):
        return {"id": connection["id"], "name": connection["name"]}


class NoConversations:
    def for_principal(self, principal):
        raise AssertionError("not used in these tests")


class NoModels:
    def list(self, principal):
        return []

    def resolve(self, principal, profile_id):
        raise AssertionError("not used in these tests")


class NoSkill:
    def overview(self):
        return ""

    def read(self, name):
        raise OSError
