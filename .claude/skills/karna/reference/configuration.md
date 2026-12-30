# Karna configuration reference

Source of truth: `kong/plugins/karna/schema.lua`. All options are per-service, set
under the plugin `config` block. Defaults shown in `(parens)`.

## Engine & blocking
- `engine_blocking_mode` (bool, `false`) — block on match (default 403) vs detection-only. Start `false`.
- `coreruleset_enabled` (bool, `true`) — load/evaluate the OWASP CRS pack. The in-repo CRS-fix controls always apply regardless.
- `local_rules_enabled` (bool, `true`) — evaluate the custom rules in `rules_request`.
- `set_karna_headers` (bool, `false`) — add diagnostic response headers.

## CRS category toggles (under `coreruleset_rulesets`, gated by `coreruleset_enabled`)
Each bool, default `true` except where noted. Disabling skips that category in the eval loop.
`method_enforcement` (911), `scanner_detection` (913), `protocol_enforcement` (920, **default false** — nginx already enforces protocol well-formedness), `protocol_attack` (921), `multipart_attack` (922), `lfi` (930), `rfi` (931), `rce` (932), `php` (933), `generic` (934), `xss` (941), `sqli` (942), `session_fixation` (943), `java` (944).
Not toggleable: anomaly scoring (949/959/980), response rules (95x), init (901), common exceptions (905/999).

## Engine optimizations (all bool, default `true`, detection-neutral, graceful fallback)
- `engine_re2_match` — run `@rx` via RE2 (linear-time, ReDoS-safe). Needs `libka_re2.so`.
- `engine_re2_scan` — RE2::Set prefilter gate for `@rx` (~2x benign throughput). Needs `libka_re2.so`.
- `engine_ac_pm` — C Aho-Corasick for `@pm`/`@pmFromFile`. Needs `libka_ac.so`.
- `engine_fast_path` — skip per-rule ARGS deep-copy when no rule_control mutation pending.
(Three further opts are unconditional/no-toggle, all CRS-empty-diff proven.)

## Always-on validation gates & limits (gates fire before the rule loop, regardless of blocking mode)
- `request_methods_allowed` (array; default GET/HEAD/PUT/POST/DELETE/OPTIONS/PATCH/PROPFIND) — **gate**.
- `check_special_chars_in_path` (bool, `true`) + `limit_special_chars_in_path` (num, `3`) — **gate**.
- `check_invalid_chars_in_path` (bool, `false`) + `limit_invalid_chars_in_path` (num, `1`) — **gate**.
- `request_headers_denied` (array; default content-encoding/proxy/lock-token/content-range/if) — **gate**.
- `request_headers_duplicate_allowed` (array of header names, any case, default `[]`) — repeated headers the header gate lets through (default: every repeated header is blocked, `Request header name duplicated`). Admitted ones are logged with `action:"allowed"`, message `Request header name duplicated, allowed by request_headers_duplicate_allowed`; other repeated headers in the same request still block. `content-length` / `transfer-encoding` / `host` are refused by the Admin API (smuggling); `content-type` / `authorization` pass only when every copy is byte-identical (Karna reads the first value, a backend may read another: two Content-Types = two body parsers). nginx already 400s a repeated Host / Content-Length / Transfer-Encoding / Authorization / Expect / If-*. Needs Karna >= 1.9.0.
- `request_headers_duplicate_allowed_overrides` (array of `{path_rx, methods?, headers}`, default `[]`, max 32) — the same per path / method, matched like `limit_arg_num_overrides`; `headers` required, non-empty, same limits; the audit message names the `path_rx`. Resolved only when a header is repeated. Rule alternative: `allow_duplicate_header` control (rules.md). Needs Karna >= 1.9.0.
- `request_content_type_allowed` (array) / `request_content_type_charset_allowed` (array; utf-8/iso-8859-1/iso-8859-15/windows-1252) — **gate**.
- `request_content_type_enforce` (bool, `true`) — **gate**. A body-bearing request must declare a `Content-Type` present in `request_content_type_allowed`; bodies with no/unknown CT (text/plain, octet-stream, image/*, …) can't be parsed into args, so they're blocked by default ("deny what you can't inspect"). Set `false` to accept arbitrary body content types.
- `request_body_limit` (integer bytes, `1048576`) — **gate**, runs after the content-type gate and before the body parser. A body over the limit is refused with 413 before it is parsed or inspected; in detection mode it is logged as `request_body_limit` and the rules are skipped. Size = bytes nginx buffered (chunked included, a temp-file body measured without reading it). Multipart: only parts without a filename count (files are never inspected). `application/octet-stream` over the limit passes uninspected, like a file, unless it starts like JSON (then 413). Skipped under `body_access_off`. Inspection CPU grows with every byte inspected, so this bounds one request's cost. Needs Karna >= 1.8.0.
- `request_body_limit_overrides` (array of `{path_rx, methods?, limit}`, default `[]`, max 32) — per-path `request_body_limit`, same rules as `limit_arg_num_overrides`; the message names the override. Use a `body_access_off` rule instead when the endpoint's body need not be inspected.
- `limit_arg_num` (num, `255`) — **gate** (DoS protection against rules×args blow-up). Counts query + body arguments. A path-keyed control-only rule with `body_access_off` runs before this gate and takes the body out of the count (the body is then never parsed), so a single endpoint with huge legitimate forms is excluded with a rule, not by raising the limit for the whole service. The count stops once it passes the limit; the query is counted first, so a query already over the limit never gets its body parsed.
- `limit_arg_num_overrides` (array of `{path_rx, methods?, limit}`, default `[]`, max 32) — per-path `limit_arg_num`. Entries are checked in order; the first whose `path_rx` matches the normalized request path (and whose `methods`, if given, include the request method) sets the limit for that request. No match = `limit_arg_num`. `path_rx` is compiled when the config is saved (RE2 if `libka_re2.so` is present, else PCRE): an invalid pattern is a schema error. Unanchored search, so write `^...$`. `limit` is an integer > 0. The block message names the override: `Request argument count limit reached (N > L, override <path_rx>)`; no new audit fields. Use it when the endpoint's body must stay inspected; use the `body_access_off` rule when it need not be. Example: `[{"path_rx":"^/[a-z]{2}/forms/submit$","methods":["POST"],"limit":8192}]`. Needs Karna >= 1.7.1.
- `limit_arg_name_length` (num, `100`), `limit_arg_value_length` (num, `400`), `total_arg_value_length` (num, `64000`).
- `restricted_extensions` (array) — blocked path extensions, aligned with CRS `tx.restricted_extensions`.
- `ignore_from_local_ips` (bool, `false`) — when `true`, skip WAF for loopback/RFC1918 source IPs. Default `false` = inspect everything. **If set `true`, local-sourced attacks (incl. from an LB's private egress IP) no-op.**

To loosen a gate, raise its value / extend its allow-list. They cannot be turned off short of removing the plugin.

## CRS-setup knobs
- `paranoia_level` (num, `1`) — CRS paranoia 1–4.
- `validate_utf8_encoding` (bool, `true`) — maps to `TX:CRS_VALIDATE_UTF8_ENCODING`.

## Body parsing
- `try_bas64decode_if_possible` (bool, `false`) — base64-decode values during parsing.
- `inspection_table_convert` (array) — advanced; extra namespaces to flatten. Leave unset unless needed.

## MCP (off by default; identical to normal traffic until enabled)
`mcp_enabled` (`false`), `mcp_routes` (`[]`), `mcp_detection_heuristic` (`false`), `mcp_protocol_versions_allowed` (`[2025-11-25,2025-06-18,2025-03-26]`), `mcp_block_legacy_sse_transport` (`false`), `mcp_origin_check_enabled` (`true`), `mcp_origins_allowed` (`[]`), `mcp_max_event_size_bytes` (`1048576`), `mcp_max_stream_buffer_bytes` (`8388608`), `mcp_redact_session_id_in_audit` (`true`), `mcp_redact_authorization_in_audit` (`true`).

## CRS exclusion plugins
- `crs_plugins_path` (str, `/opt/coreruleset-plugins/`) — cloned CRS plugin repos.
- `crs_plugins_enabled` (array, `[]`) — plugin dir names to load (e.g. `wordpress-rule-exclusions-plugin`).

## Custom rules
- `rules_request` (array) — per-service custom rules (JSON strings), all phases. Each rule runs in the phase named by its `phase` field (`access` or `header_filter`); response-phase rules use `"phase": "header_filter"`. See `rules.md`.
- `time_zone` (str, `UTC`) — IANA zone (`Europe/Rome`, case-sensitive) for the `time.*` rule variables and macros, DST included. Unknown name = schema error on save. Zone rules ship with Karna (tzdata 2026f), independent of the host. Does not touch audit-log timestamps. Needs Karna >= 1.10.0.
- `custom_secrules` (array, `[]`) — inline SecLang `SecRule` strings.

## Action / response overrides (change existing rules without editing the pack)
- `rule_action_overrides` (array, `[]`) — `{selector, action}` where action.type is `fix` (sanitize, with `remove_chars_pattern`), `passthrough` (drop terminal), or `block`.
- `rule_response_overrides` (array, `[]`) — `{selector, response}` with `status_code`/`body` (static string served verbatim — NO `%{var}` macros, by design: request data must never be reflected into the block response)/`headers` (merged).
- Selector grammar: `ids`, `id_ranges` (`"941000-941999"`), `tags`, `except_ids`, `except_tags`, `any:true`. First match wins; cached pack never mutated.

## Default response pages (block / rate-limit / 50x)
- `default_block_response_body` (string, unset) — the page Karna serves whenever it blocks (CRS/local/custom rules AND the always-on validation gates) and nothing more specific was authored. Static string, no `%{var}` macros. Rule-authored `fixed_response` body, a matching `rule_response_overrides` entry, or a rate-limit rule's `response` still win.
- `default_block_response_headers` (map, `{}`) — merged over the built-in block headers (`content-type: text/plain` + no-cache), operator keys win; set `content-type: text/html` when the body is HTML. Status codes are NOT configurable — they stay semantic per block point (403 rules/most gates, 405 method gate, 400 arg-length gate, 429 rate-limit).
- `default_ratelimit_response_body` / `_headers` (string / map `{}`, unset) — dedicated page for the 429 from the `rate_limit` action, so throttled-but-legit clients don't see the attack-block page. Body precedence: rule's own `response` → this → `default_block_response_body` (back-compat: block-page-only deployments keep today's 429) → built-in "Too Many Requests". Headers slot between the block-header chain and an explicit rule `response.headers`. Auto `Retry-After` still added. Verbatim, no macros.
- `default_50x_response_body` / `_headers` (string / map `{}`, unset) — when the UPSTREAM answers 500-599, replace body+headers with this page, PRESERVING the status (502 stays 502). Info-leak hygiene (hides stack traces / banners). Setting body enables it; unset = pass-through. Only masks responses whose source is the upstream or Kong's error handler — NEVER Karna's own blocks or sibling-plugin responses (`kong.response.get_source() == "exit"`). Independent of `engine_blocking_mode`. Headers do NOT inherit the block-page headers (only the built-in text/plain + no-cache defaults). Verbatim, no macros. Runs in header_filter, after response-phase rules.

## Audit logging
- `auditlog_enabled` (bool, `true`), `auditlog_path` (str, `/usr/local/openresty/nginx/logs`, must be kong:kong-writable), `auditlog_format` (`v2`|`v1`, default `v2`), `auditlog_only_on_match` (bool, `false`), `auditlog_modsec` (bool, `false`), `auditlog_error_log_on_match` (bool, `false`), `auditlog_request_body_max_bytes` (num, `16384` — cap for the raw body attached by the `audit_request_body` rule control; clipped above it with `body_truncated: true`).
- **Secret redaction** (on by default, both formats): `auditlog_redact_enabled` (bool, `true`), `auditlog_redact_headers` (array, default `authorization, proxy-authorization, cookie, set-cookie, x-api-key, api-key, apikey, x-auth-token, x-access-token, x-session-token, x-csrf-token, x-xsrf-token, x-amz-security-token` — the list REPLACES the default, `[]` disables), `auditlog_redact_mask` (str, `[REDACTED]`). Masks header VALUES in `request.headers` / `response.headers` (v1: under `transaction`). Shapes: `authorization` keeps the scheme (`Bearer [REDACTED]`; no space in the value → masked whole), `cookie` keeps the cookie names and masks values, `set-cookie` also keeps the attributes (Path/HttpOnly/SameSite/Expires) and always masks the cookie itself. NOT redacted by design: matched values (`matches[].matched_parts[]`, v1 `details.data` — the rule-tuning signal), the URI/query string, `body_raw`, custom log fields, enrichment. Log phase only, spec compiled+cached per plugin config, one lookup per configured name per written record. MCP toggles `mcp_redact_authorization_in_audit` / `mcp_redact_session_id_in_audit` feed the same spec (session id → first 4 chars + `***`), only when `mcp_enabled`.
- Every audit entry (v1 and v2) also carries `request.header_names` (v1: `transaction.request.header_names`), the request header NAMES in wire order and original casing, plus `header_names_capture`: `raw` (HTTP/1.x, from the raw bytes, duplicates kept) or `normalized` (HTTP/2: lowercase, sorted, one entry per value, = headers as seen by Karna incl. ones injected by earlier plugins). Names only, never values; additive; capped 128 names / 256 B; both absent when not captured.
- Every audit entry also carries `network.connection_id` (v1: `transaction.network.connection_id`, pseudonymous `kc1_<32 hex>`, stable per TCP connection, HMAC keyed by env `KARNA_CONNECTION_ID_HMAC_KEY` >= 16 B, random per-worker key + warning when unset) and a `tls` block (v1: `transaction.tls`): `enabled`, `capture_status`, `protocol`, `cipher`, `curve`, `alpn`, `sni`, `session_reused`, `early_data`, `client_ciphers`, `client_curves` (client-offered colon lists, capped 4096 B). Plain HTTP → `{enabled:false, capture_status:"not_tls"}`. `client_curves` empty on resumed TLS 1.2; `early_data` ~always false (Kong has no `ssl_early_data on`). On `complete` captures also `tls.fingerprint = {version:"karna-tls-v1", algorithm:"sha256", value:<64 hex>}` (spec in rules.md / docs). No secrets/session ids ever.

## Redis (optional; backs rate_limit, redis_incr_key, redis.<key> inspection, redis_sismember/redis_hexists ops, redis_set/sadd/del write actions)
- `redis_host` (str, `localhost`), `redis_port` (num, `6379`), `redis_password` (str, optional).
- `redis_database` (num, `0`) — DB index; `SELECT` issued only when > 0. Every key Karna touches lives here: inspection reads, write actions, the `redis_incr_key` / `rate_limit` counters, temporary bans.
- `redis_inspect_enabled` (bool, `false`) — master switch for `redis.<key>` reads + `redis_sismember`/`redis_hexists`. Off by default (no rule opens a Redis connection unless you ask). Does NOT gate the write actions or rate_limit/redis_incr_key.
- `redis_timeout_ms` (num, `50`) — connect/send/read timeout for EVERY Redis operation a rule performs (inspection reads, write actions, `redis_incr_key` / `rate_limit` counters, bans); kept short so a slow Redis can't stall the request path.
- `redis_keepalive_pool_size` (num, `64`), `redis_keepalive_idle_ms` (num, `60000`) — keepalive pool, per host:port:database (a pooled connection is never reused across databases).
- `redis_on_error` (str, `skip`; one_of skip/fail_open/fail_closed) — inspection read when Redis is down: `skip`/`fail_open` = no match (traffic flows), `fail_closed` = match (deny on unreadable shared state). Default `skip` keeps a Redis outage from blocking traffic.
- Read-only boundary: the inspection client enforces a deny-by-default command whitelist (GET/EXISTS/SISMEMBER/HEXISTS/TTL/… only). A `redis.<key>` variable can never run a write/admin/scripting/scan command; mutations go only through the write actions.
- The global rules pack loader is a SEPARATE, worker-global Redis connection configured by env vars (`KARNA_REDIS_URL`, `KARNA_GLOBAL_RULES_HMAC_KEY`, `KARNA_GLOBAL_RULES_POLL` — see `deploy.md`), not by these per-service options. Redis is not required for global rules at all: `KARNA_GLOBAL_RULES_PATH` loads the same pack from a JSON file (or a directory of them) on disk. See `rules.md` → Global rules.

## Debug
- `private_debug` (bool, `false`) — verbose internal output, off in prod.

## Identification (always on, no config flag)
- `GET /.well-known/karna` → JSON `{engine, version, commit, commit_short, built_at}`. Confirms Karna is in the request path and reports the build. Same `version`/`commit` in the audit-log v2 `engine` block. Commit is stamped at build (Docker build arg `KARNA_COMMIT` / `scripts/install.sh`); an unstamped `luarocks make` reports `commit:"unknown"`. Reserved path — never reaches the upstream. Transparent watermark, passive (no phone-home).
