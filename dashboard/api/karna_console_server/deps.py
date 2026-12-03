"""What the shared server needs from an edition, as interfaces.

An edition (self-hosted, or another one built on these packages) implements
them and passes a `Deps` to `create_app`. The shared routers reach storage,
identity, Kong and the model only through these objects.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fastapi import Request


class Identity(Protocol):
    def principal(self, request: Request) -> str | None:
        """The caller's identity for this request, or None (the server answers 401)."""


class ChangeLog(Protocol):
    def append(self, entry: dict) -> None:
        """Record one console change: actor, action, service, before, after, detail."""

    def read(self, limit: int) -> list[dict]:
        """The most recent changes, newest first."""


class EventSource(Protocol):
    def recent(self) -> list[dict]:
        """Newest audit log v2 records first, as many as the edition keeps at hand."""

    def query(self, service: str | None, rule_id: str | None, client_ip: str | None, action: str | None,
              since_ms: int | None, path_contains: str | None, limit: int) -> list[dict]:
        """Records matching every given filter, newest first."""

    def get(self, request_id: str) -> dict | None:
        """One record by request id."""

    def describe(self) -> tuple[dict, list[dict]]:
        """(LOG_STORE, LOG_SOURCES) for the dashboard payload."""


class KongTarget(Protocol):
    """Where the Kong Admin API (or an API compatible with it) is."""

    def connection(self) -> dict:
        """The active connection record; it must carry an "id"."""

    def url(self, connection: dict | None = None) -> str:
        """Base URL of `connection` (default: the active one), without a trailing slash."""

    def headers(self, connection: dict | None = None) -> dict:
        """Headers for requests to `connection` (default: the active one)."""

    def public(self, connection: dict) -> dict:
        """What the browser may see of `connection`."""


class Conversations(Protocol):
    """Assistant conversations, messages, transcripts, activities, proposals and
    actions. The method names and shapes are those of the self-hosted store."""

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


class ModelProfiles(Protocol):
    def resolve(self, profile_id: str) -> tuple[dict, str | None]:
        """(profile, api key) for a model profile; raises a 404 when it does not exist.
        A profile has id, name, provider, base_url, model and options."""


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
    kong_inventory_ttl: float = 300.0


@dataclass
class Deps:
    identity: Identity
    changes: ChangeLog
    events: EventSource
    kong: KongTarget
    conversations: Conversations
    models: ModelProfiles
    skill: Skill
    settings: Settings
    console_settings: ConsoleSettings | None = None
