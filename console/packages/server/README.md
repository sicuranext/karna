# karna-console-server

The Karna Console API shared by every edition. `create_app(deps)` returns the
FastAPI app with the dashboard, Karna configuration and assistant routes; an
edition supplies identity, authorization, events, Kong access, assistant
storage and models through the interfaces in `karna_console_server/deps.py`,
and adds its own routes.

`karna_console_server.testing` has what an edition needs to test itself: a
fake Kong Admin API and a scripted model on loopback, in-memory doubles of the
interfaces, and conformance test cases (for instance `EventSourceContract`).

Part of the Karna Console, see `console/README.md` in the Karna repository.
