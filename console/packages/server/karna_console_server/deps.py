"""What the shared server needs from an edition, as interfaces.

An edition (self-hosted, or another one built on these packages) implements
them and passes a `Deps` to `create_app`. The shared routers reach storage,
identity, Kong and the model only through these objects, and always on behalf
of a `Principal`: every check goes through `Authz`, and every read is limited
to what the principal may see (its `Scope`).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Protocol

from fastapi import Request

# Service ids the principal may see, or None for every service.
Scope = frozenset[str] | None


@dataclass(frozen=True)
class Principal:
    """Who is calling. `id` is recorded as the actor in the change log; `name`
    is shown in the UI; `attributes` belong to the edition (a tenant id, a
    role) and the shared server never reads them."""
    id: str
    name: str
    attributes: Mapping[str, object] = field(default_factory=dict)


class Identity(Protocol):
    def principal(self, request: Request) -> Principal | None:
        """The caller of this request, or None (the server answers 401)."""


class Authz(Protocol):
    """What a principal may do. Actions are the names in authz.ACTIONS."""

    def allows(self, principal: Principal, action: str, service_id: str | None = None) -> bool:
        """Whether `principal` may do `action`. With `service_id`, on that service.
        Without it, whether the principal may do the action at all, on some
        service of its scope: routes check that first, then check the service
        once they know it. Services outside `visible_services` are refused by
        the server whatever this returns."""

    def visible_services(self, principal: Principal) -> Scope:
        """Service ids `principal` may see, or None for all of them."""


class ChangeLog(Protocol):
    def append(self, principal: Principal, entry: dict) -> None:
        """Record one console change made by `principal`: actor, action, service,
        before, after, detail."""

    def read(self, principal: Principal, limit: int) -> list[dict]:
        """The most recent changes `principal` may see, newest first."""


class EventSource(Protocol):
    """Audit log v2 records. The server first asks for the principal's source
    (`for_principal`: in an edition with tenants, the tenant's records only),
    then passes the principal's scope to every read, which must apply it
    itself: a record of a service outside the scope is never returned. A scope
    of None means every service of that source, never more."""

    def for_principal(self, principal: Principal) -> EventSource:
        """The records `principal` may see at all (its tenant's, for instance).
        Return the same object for every principal of one tenant: the server
        caches statistics and payloads per source object."""

    def statistics(self, scope: Scope, start_ms: int, end_ms: int) -> dict:
        """The dashboard's statistics over every record in scope from start_ms to
        end_ms (24 hours), in the shape karna_console_core.stats.empty_statistics
        describes. Computed where the records are: an aggregation query, not a
        list of records sent back to the server. Records outside the scope must
        not be counted in any number."""

    def rule_actions(self, scope: Scope, service: str | None, since_ms: int | None,
                     limit: int) -> tuple[int, list[dict]]:
        """(records counted, the `limit` most frequent (rule, action) pairs among
        recent records in scope, of `service` or of every service): {"rule_id",
        "action", "hits", "message"}, for the assistant's rule_stats tool."""

    def query(self, scope: Scope, service: str | None, rule_id: str | None, client_ip: str | None,
              action: str | None, since_ms: int | None, path_contains: str | None, limit: int) -> list[dict]:
        """Records matching every given filter, newest first."""

    def get(self, scope: Scope, request_id: str) -> dict | None:
        """One record by request id."""

    def describe(self) -> tuple[dict, list[dict]]:
        """(LOG_STORE, LOG_SOURCES) for the dashboard payload."""


class KongAccess(Protocol):
    """How the console reaches Kong: the URL of the Kong Admin API, or of an
    API compatible with it, and the headers (credentials) to send. Which Kong
    is the edition's business: a self-hosted operator picks it, an edition
    with tenants uses its own and reaches each tenant's part of it."""

    def for_principal(self, principal: Principal) -> KongAccess:
        """The access to use for requests made on behalf of `principal`: the same
        object for every principal of one tenant (the server keeps one Kong
        inventory cache per access object), a different one for another tenant
        whose requests see different services."""

    def connection(self) -> dict:
        """The active connection record; it must carry an "id"."""

    def url(self, connection: dict | None = None) -> str:
        """Base URL of `connection` (default: the active one), without a trailing slash."""

    def headers(self, connection: dict | None = None) -> dict:
        """Headers for requests to `connection` (default: the active one)."""

    def public(self, connection: dict) -> dict:
        """What the browser may see of `connection`."""


class ConversationStore(Protocol):
    """Assistant conversations, messages, transcripts, activities, proposals and
    actions of one principal. The method names and shapes are those of the
    self-hosted store. An id that belongs to someone else reads as missing."""

    def list_conversations(self, limit: int = 100) -> list[dict]: ...
    def get_conversation(self, conversation_id: str) -> dict | None: ...
    def create_conversation(self, profile_id: str, title: str) -> dict: ...
    def set_conversation_profile(self, conversation_id: str, profile_id: str) -> None: ...
    def delete_conversation(self, conversation_id: str) -> dict | None: ...
    def add_assistant_message(self, conversation_id: str, role: str, content: str, mentions=None) -> dict: ...
    def add_assistant_activity(self, conversation_id: str, run_id: str, seq: int, kind: str, status: str,
                               title: str, detail: dict | None = None) -> dict: ...
    def add_assistant_proposal(self, conversation_id: str, message_id: str, summary: str, operation: dict,
                               before_hash: str | None = None) -> dict: ...
    def get_assistant_proposal(self, proposal_id: str) -> dict | None: ...
    def transition_assistant_proposal(self, proposal_id: str, expected: str, status: str,
                                      error: str | None = None) -> dict | None: ...
    def append_transcript(self, conversation_id: str, items: list[dict]) -> None: ...
    def get_transcript(self, conversation_id: str) -> list[dict]: ...
    def add_assistant_action(self, conversation_id: str, tool_call_id: str, tool: str, args: dict, args_hash: str,
                             review: dict, ttl_seconds: int) -> dict: ...
    def get_assistant_action(self, action_id: str) -> dict | None: ...
    def transition_assistant_action(self, action_id: str, expected: str, status: str,
                                    result: str | None = None, error: str | None = None) -> dict | None: ...
    def expire_pending_actions(self, conversation_id: str) -> list[dict]: ...


class Conversations(Protocol):
    def for_principal(self, principal: Principal) -> ConversationStore:
        """The conversations `principal` owns."""


class ModelProfiles(Protocol):
    def list(self, principal: Principal) -> list[dict]:
        """The models `principal` may chat with, as the assistant's picker shows
        them: {"id", "name", "model", "is_default", "local"}; never credentials
        or endpoints."""

    def resolve(self, principal: Principal, profile_id: str) -> tuple[dict, str | None]:
        """(profile, api key) of a model profile `principal` may use; raises a 404
        when there is none. A profile has id, name, provider, base_url, model and options."""


class Skill(Protocol):
    def overview(self) -> str:
        """The skill text that goes into the assistant's system prompt ("" when absent)."""

    def read(self, name: str) -> str:
        """One reference file; OSError when it is not bundled."""


class ConsoleSettings(Protocol):
    """Console settings the assistant may read and propose to change."""

    def describe(self) -> dict:
        """What console_get_settings returns to the model."""

    def retention_days(self) -> int:
        """Current event retention, in days."""

    async def set_retention(self, days: int, actor: str) -> dict:
        """Apply a retention the user authorized; returns what the settings API returns."""


@dataclass(frozen=True)
class Settings:
    crs_version: str = "4.x"
    max_events: int = 300            # events sent with the dashboard payload
    cache_ttl: float = 4.0           # seconds the dashboard payload is reused
    statistics_ttl: float = 10.0     # seconds the 24-hour statistics are reused; an edition whose
                                     # statistics are expensive can raise it (an inventory refresh
                                     # recomputes them)
    kong_inventory_ttl: float = 300.0


@dataclass
class Deps:
    identity: Identity
    authz: Authz
    changes: ChangeLog
    events: EventSource
    kong: KongAccess
    conversations: Conversations
    models: ModelProfiles
    skill: Skill
    settings: Settings
    console_settings: ConsoleSettings | None = None
    # What this edition offers, for the UI (GET /api/capabilities): see
    # karna_console_server.capabilities.DEFAULTS for the keys.
    capabilities: Mapping[str, object] = field(default_factory=dict)
