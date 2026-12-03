# Karna Console changelog

The console packages (`karna-console-core`, `karna-console-server`,
`@sicuranext/karna-console-ui`) share this version line, independent from
Karna's. Below 1.0 a minor version may change the interfaces an edition
implements; each entry says what an edition has to change.

## 0.1.0

First release of the console as packages. The self-hosted console behaves as
before apart from the items marked as changes.

- Packages: `karna-console-core` (pure logic), `karna-console-server`
  (`create_app(deps)` and the interfaces in `deps.py`), and
  `@sicuranext/karna-console-ui` (`createConsole(edition)` and the shared
  views), with the self-hosted edition in `console/selfhosted/`.
- Authorization: every shared route acts for a `Principal` and asks the
  edition's `Authz`; reads are limited to the services the principal may see.
  `GET /api/me` returns the caller and what they may do.
- Events: `EventSource` answers questions (`statistics`, `rule_actions`,
  `query`, `get`) instead of returning the latest records.
- Capabilities: `GET /api/capabilities` says what the edition offers; the UI
  builds its navigation and Settings from registries.
- `GET /api/assistant/profiles` lists the models the caller may chat with.
- `karna_console_server.testing`: fakes, doubles and `EventSourceContract`.
- Change: the dashboard's statistics cover every event of the last 24 hours;
  they used to be computed over the latest 3,000 events. `KARNA_MAX_AUDIT_FILES`
  is gone and `KARNA_STATS_TTL` sets how long they are reused.
- Change: per-service numbers and rule hits are keyed by service id instead of
  name, and change-log entries about a service carry its `service_id`.
- Change: Refresh data on the Overview recomputes the statistics.
