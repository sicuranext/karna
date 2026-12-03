"""What an edition offers, as the UI reads it from GET /api/capabilities.

The UI decides what to show from these values (and from the caller's
permissions in GET /api/me), never from an edition name. An edition passes
its own values in Deps.capabilities; missing keys take these defaults, which
describe a console that offers nothing beyond the shared views. The reply is
public, so only the keys below ever leave the server: anything else an
edition puts there is dropped.
"""
from __future__ import annotations

from typing import Mapping

DEFAULTS: dict = {
    # How people sign in: "single-admin" (email and password, one account) or
    # "sso" (an identity provider; the UI shows its sign-in buttons).
    "identity": "single-admin",
    # A first-run setup wizard exists (GET /api/setup and friends).
    "setup": False,
    # Kong connections can be listed and changed (the /api/kong/connection* routes).
    "kong_connections": False,
    # AI provider profiles can be listed and changed (the /api/ai/* routes); when
    # false the assistant runs on a model the edition chooses.
    "ai_profiles": False,
    # Event retention can be changed (/api/logs/config), between min_days and max_days.
    "retention": {"editable": False, "min_days": None, "max_days": None},
}


def resolve(edition: Mapping[str, object]) -> dict:
    out = {key: (dict(value) if isinstance(value, dict) else value) for key, value in DEFAULTS.items()}
    for key, value in edition.items():
        if key not in DEFAULTS:
            continue
        if isinstance(DEFAULTS[key], dict):
            if isinstance(value, Mapping):
                out[key].update({k: v for k, v in value.items() if k in DEFAULTS[key]})
        else:
            out[key] = value
    return out
