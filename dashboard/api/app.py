"""Karna Console API, self-hosted edition.

The entry point uvicorn runs (`app:app`). The shared server is in
karna_console_server, the pure logic in karna_console_core, and what only the
self-hosted edition has (the admin account, the SQLite event store, saved Kong
connections, AI profiles) in selfhosted.
"""
from selfhosted.app import build_app

app = build_app()
console = app.state.console
