"""Karna Console server: the FastAPI app shared by every edition.

`create_app(deps)` builds it; `deps` (see deps.py) is how an edition supplies
identity, events, Kong, assistant storage and models."""
from .app import Console, create_app
from .deps import Deps, Settings

__all__ = ["Console", "Deps", "Settings", "create_app"]
