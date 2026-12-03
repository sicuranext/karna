"""First-run setup flag. The setup wizard shows after sign-in until it is
finished or skipped once; kept server-side so another browser does not show
it again."""
from __future__ import annotations

from datetime import datetime, timezone

from . import auth, store

_SETUP_DONE_KEY = "setup_completed_at"


async def setup_state(sub: str) -> dict:
    done = store.get_settings((_SETUP_DONE_KEY,)).get(_SETUP_DONE_KEY)
    return {"completed": bool(done), "completed_at": done or None}


async def setup_complete(payload: dict, sub: str) -> dict:
    skipped = payload.get("skipped") is True
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    store.set_settings({_SETUP_DONE_KEY: now})
    auth.append_change({"actor": sub, "action": "setup_skipped" if skipped else "setup_completed",
                        "service": "—", "before": None, "after": None})
    return {"ok": True, "completed_at": now}
