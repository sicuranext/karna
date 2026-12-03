"""Karna Console core: the console's pure logic, shared by every edition.

No storage, no HTTP server, no web framework and no environment variables:
callers pass in what the logic needs. Modules: auditlog (event model), stats
(statistics over events), karna_config (validation and serialisation of
Karna's configuration, rules and overrides), payload (the dashboard payload),
review (the server's own review of proposed changes), assistant (assistant
input and transcript handling), assistant_tools (tool catalogue, argument
checks, redaction), prompts (assistant prompts and proposal parsing), egress
(the guarded outbound HTTP transport)."""
