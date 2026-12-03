# karna-console-core

The pure logic of the Karna Console, shared by every edition: the audit log v2
model, the dashboard statistics, validation and serialisation of Karna's
configuration, rules and overrides, the server's own review of proposed
changes, the assistant's tools and redaction, and the guarded outbound HTTP
transport. No web framework, no storage, no environment variables: callers
pass in what the logic needs.

Part of the Karna Console, see `console/README.md` in the Karna repository.
