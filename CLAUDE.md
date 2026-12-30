# Karna — CLAUDE.md

## Project Overview

**Karna** (`karna`) is a Lua plugin for Kong Gateway that acts as a
**WAF (Web Application Firewall) engine** compatible with the
**OWASP CoreRuleSet (CRS)**. It runs as a fully self-contained Kong
plugin with no required dependency on other plugins.

## Architecture

### Entry Point
- `kong/plugins/karna/handler.lua` — Kong plugin handler (priority 8300).
  Implements `init_worker`, `access`, `header_filter`, `body_filter`, and `log` phases.
  - On `init_worker`: loads the CRS rules (parsed from SecLang `.conf` files) into module locals (`crs_rules`, `crs_rcontrol_rules`, `crs_dfiles`), never into an LRU, so no eviction can switch CRS off.
  - Per-instance compiled config (`plugin_dyn_rules`, `local_request_rules`, `overrides`, `arg_limits`, `redact`) lives in the `conf_cache` LRU under `conf_cache_key` = `prefix:<__plugin_id>:<hash>`. The hash (`conf_hash`, sha256 over an injective sorted encoding) covers the WHOLE config except `__seq__`, plus the enabled CRS exclusion plugin files on disk; never switch it to a hand-kept field list (a field the list misses = a service silently keeping old rules). Computed once per config table per worker (`conf_identity`, weak-keyed), so a hit costs one weak lookup. Kong rebuilds the plugins iterator after any plugin write and hands every instance a new table + `__seq__`: same content → same key, nothing recompiled. ONE generation per `__plugin_id` (`conf_identity_new`): a newer table with different content marks the old generation record `dead` and deletes its keys for every prefix (`CONF_CACHE_PREFIXES`, add a new prefix there); a dead or older-and-different table gets a nil key (built fresh, never written back). Without this the LRU held one compiled generation per rebuild (memory growth in steps with reconfigurations). Unit-tested in `ka-unittest/conf_cache_key.lua` (walks every `schema.lua` field).
  - On `access`: evaluates rules against the incoming request (rule controls first, then local rules, then global CRS rules).
  - On `log`: writes JSON audit logs to disk asynchronously.
  - **Self-identification** (always on, no toggle): a request to the reserved path `GET /.well-known/karna` short-circuits in `access` and returns `{engine, version, commit, commit_short, built_at}` (build identity from `version.lua`). The same `version`/`commit` are also embedded in the `engine` block of audit log v2 (`ka_utils.lua:get_auditlog_v2`). This is a transparent license-compliance watermark — passive (no phone-home), reserved path does not reach the upstream.

### Schema
- `kong/plugins/karna/schema.lua` — Plugin configuration schema. Key settings:
  - `engine_blocking_mode` (bool): when true, matched rules return 403; otherwise detection-only.
  - `paranoia_level` (number, 1-4): OWASP CRS paranoia level.
  - `coreruleset_enabled` (default true): toggle for the OWASP CRS rule pack loaded from disk at `init_worker`. The in-repo CRS-fix rule controls (`coreruleset_fix.lua`) are always applied independently.
  - `local_rules_enabled`: per-service custom rules.
  - `rules_request`: per-service JSON rule array (all phases; each rule runs in the phase named by its `phase` field — `access` or `header_filter`).
  - `auditlog_enabled`, `auditlog_path`, `auditlog_modsec`: audit logging config.
  - `redis_host`, `redis_port`, `redis_password`: Redis connection for counters.
  - Various request validation limits (arg length, arg count, methods, content types, extensions, charsets).

### Core Modules (in `kong/plugins/karna/modules/`)
- **`ka_engine.lua`** — The rule evaluation engine. Loads CRS rules via `seclang`, resolves variables from the request context, applies transformation functions, runs operators (regex, libinjection, string match, etc.), and evaluates rule chains. This is the largest and most critical module.
- **`seclang.lua`** — SecLang (ModSecurity rule language) parser. Reads OWASP CRS `.conf` files from the path in `seclang.crs_path` (default `/opt/coreruleset/rules/`, override via `KARNA_CRS_PATH` env var). Matches canonical `SecRule <vars> "<op>" "<actions>"` only — `SecRule*` derivatives like `SecRuleUpdateTargetById` (CRS 4.x exception files) are intentionally skipped, not parsed. A defensive guard skips any malformed `SecRule` with a `WARN` print so a single bad rule cannot crash `init_worker`.
- **`ka_body_parser.lua`** — Request body parser. Handles URL-encoded, JSON, multipart, and XML body formats. Flattens nested structures into key-value pairs for rule evaluation. Supports optional base64 decoding. Gzip-encoded bodies require `lua-zlib` (declared in rockspec). A multipart part with `filename=` emits `.file_content:<name>` (whole bytes) and `.file_head:<name>` (first `FILE_HEAD_BYTES` = 64, for magic-byte rules; collection `request.body.multipart.file_head`). Both stay out of ARGS (`ka_engine.lua` ARGS merge) and of the RE2 pre-pass (`ka_re2_gate.body_values_no_file`); those two filters MUST stay anchored on `request.body.multipart.` (an unanchored find dropped any urlencoded / JSON key containing the marker from ARGS). A `fix_matched_parts` match on file content becomes a block (`handler.lua`, `engine.__matches_upload_content`): the only body-level fix is the raw strip, which would rewrite every file. Unit-tested in `ka-unittest/multipart_file_head.lua`.
- **`ka_mcp.lua`** — MCP (Model Context Protocol) request-side detection and JSON-RPC envelope parsing. Populates the `mcp.*` variable namespace used by rules and exposes operators `mcp_method_in` and `mcp_jsonrpc_valid`. Brand-neutral (`mcp.*` names are protocol-level, not Karna-branded).
- **`ka_mcp_sse.lua`** — Response-side SSE reassembler for the MCP Streamable HTTP transport. Reconstructs `event:` / `data:` frames, evaluates rules per event in the `mcp_event` phase, and supports streaming actions (drop / replace / terminate / inject).
- **`ka_global_rules.lua`** — Redis-distributed **global rules pack**: one rule set evaluated on EVERY service Karna is attached to (Kong runs a single plugin instance per request, so a "global plugin instance" cannot coexist with per-service ones — this module is the answer). One Redis hash `karna:global_rules` (fields `json` / `seclang` / `version` / `sig`) published atomically by `scripts/karna-rules.py --type global-rules`; workers poll the version field and hot-swap the parsed+compiled pack (no `kong reload`). HMAC-SHA256 signature verification — message `version\n sha256hex(json)\n sha256hex(seclang)`, MUST stay in lockstep with `_sign_message()` in the Python script — plus a version-monotonicity replay guard; any failure (Redis down, bad sig, unparseable payload) keeps the last known good pack, while an explicit `DEL` of the hash clears it. `init()` only schedules timers (`ngx.timer.at(0)` + `ngx.timer.every`) because cosockets are unavailable in `init_worker`; engine/compile refs are dependency-injected by handler.lua so the module stays requirable from plain-Lua unit tests (`ka-unittest/global_rules.lua`). Feature switch: `KARNA_REDIS_URL` env (unset = off, zero overhead); key: `KARNA_GLOBAL_RULES_HMAC_KEY` (unset = unsigned mode + loud warning); poll: `KARNA_GLOBAL_RULES_POLL` (default 30s, min 5). Evaluation order: after rule controls and CRS-plugin `ctl:*` pass (so per-service exclusions/overrides can tame a global rule), BEFORE local rules and CRS. Phases: access, header_filter, mcp_event (body_filter not evaluated, same as local rules). No per-service opt-out by design — tag pack rules so `rule_action_overrides` can select them.
- **`ka_dup_headers.lua`** — which repeated request headers the header gate admits (`allowed_by`, `NEVER`, `SAME_VALUE`, schema `validate_header_name`). Pure Lua.
- **`ka_time.lua`** / **`ka_tzdata.lua`** — `time.*` condition variables and `%{time.*}` macros, schema `time_zone` (`validate_zone`). `handler.lua` pins one epoch + zone per request (`ka_time.pin`, access or header_filter, first call wins); `ka_time.value(ctx, name)` computes the calendar on first use. Read by the engine dispatcher, `__resolve_reqctx_only`, `__key_macro_value`, `resolve_variable` (`set_log_fields`) and `handler.lua:resolve_request_macros`: a new macro path must call it too. Values are strings; `ka_compile.normalize_time_value` turns a JSON number in a time condition into a string so `eq` works. `ka_tzdata.lua` is GENERATED by `scripts/gen-tzdata.py` (POSIX TZ rule per zone + `pending` for announced exceptions, no history): rerun it for a new tzdata release and update the version in the docs. Pure Lua. SecLang `TIME_*` is not mapped.
- **`ka_arg_limits.lua`** — `limit_arg_num_overrides` (per-path `limit_arg_num`): `validate_path_rx` (schema custom_validator), `compile` (matchers, RE2 via lazy `ka_re2` else `ngx.re` with `joD`; optional compiler injection for plain-Lua tests), `resolve` (first match on method + normalized path). Pure Lua, no kong globals.
- **`ka_redact.lua`** — Audit-log secret redaction. Compiles a spec from the config (`auditlog_redact_enabled` default true, `auditlog_redact_headers`, `auditlog_redact_mask`) and masks header VALUES in the built audit document: v2 `request.headers` / `response.headers`, v1 the same under `transaction`. Per-name shapes: `authorization` / `proxy-authorization` keep the scheme (`Bearer [REDACTED]`, masked whole when the value has no space), `cookie` keeps the cookie names and masks values, `set-cookie` also keeps the attributes (Path / HttpOnly / SameSite / Expires) and always masks the first pair. Scope is the two header maps and NOTHING else — matched values, the URI, `body_raw`, custom log fields and enrichment are untouched by design (a rule that catches a secret by accident is the CRS-tuning signal). Called from `handler.lua:log` as the last step before the async writer; the spec is cached via `get_redact_spec_cached` (conf_cache_key + `false` sentinel for "nothing to mask", since an LRU cannot hold nil). Absorbed the old `ka_mcp.redact_audit` recursive walk: the two `mcp_redact_*` toggles are now inputs to the spec, session id keeps its `first4 + ***` shape. Pure Lua, no kong/ngx globals, so `ka-unittest/auditlog_redact.lua` requires it directly.
- **`ka_utils.lua`** — Utility functions: URL decode/encode, base64 decode, UTF-8/hex conversion, audit log generation, Redis operations, URL parsing.
- **`ka_multipart.lua`** — Custom multipart form-data parser.
- **`libinjection.lua`** — SQL injection and XSS detection via libinjection (FFI-loaded). Path defaults to `/usr/local/lib/libinjection.so`, overridable via `KARNA_LIBINJECTION_SO` env var.
- **`slaxml.lua`** — Pure Lua SAX XML parser used for XML body parsing.

### Rules (in `kong/plugins/karna/rules/`)
- **`coreruleset_fix.lua`** — Rule controls that fix/adjust problematic CRS rules in production: removes known false-positive-prone rules, narrows over-broad condition variables. Loaded unconditionally at `init_worker` (no toggle). This is the operational-wisdom layer that makes OWASP CRS deployable without drowning in FPs.

## Key Concepts

- **Rule format**: Rules are Lua tables with `id`, `phase`, `conditions` (array of `{variables, op, value, transform}`), `action`, `message`, `tags`, `paranoia_level`, and optional `rule_control`.
- **Rule controls**: Mechanism to remove rules, remove specific targets from rules, or modify rule conditions at runtime (similar to ModSecurity `ctl:ruleRemoveById`). The per-request family (`ctl:*` surface, applied by `ka_engine.lua:__apply_rule_controls_inline` into `kong.ctx.plugin.rule_controls`, nothing persists): `remove_rule`, `remove_rules_by_tag`, `remove_target_from_rule_by_id`, `remove_target_rule_by_tag`, `engine_off`, `detection_only`, `engine_on` (`ctl:ruleEngine=On` — forces terminal actions for the rest of the request even on a detection-only service or after `detection_only`; `engine_off` wins, DetectionOnly/On last-applied wins; records `engine_forced_by`), `body_access_off`, `allow_duplicate_header` (`{name}`, JSON only, read only by the header gate, effective only from the pre-body pass; misplaced = load WARN in `ka_compile.compile_rules`), `audit_request_body` (`ctl:auditLogParts=+C` — attach the raw body to the audit record, pure enrichment, never forces a write). Controls on a terminal rule are applied BEFORE its own action is dispatched (`handler.lua:evaluate_rules`, ModSecurity order), on every path (global pack detection list, `rules_request`, `custom_secrules`). SecLang reads `ctl:*` from every chain link (the bundled CRS has none on children). Same two channels always: JSON `rule_control` and `seclang.lua:__get_rule_controls`.
  - **Target removal shapes** (`ka_engine.lua:remove_ctl_target`, one applier for by-id / all-rules / by-tag / load-time names): per-name `request.cookie.value:<n>` strips the plain key AND every derived key (`request.cookie.json.<n>.*`, `request.query.json:<n>.*`, `request.body.urlencode.json:<n>.*`, `…:<n>_ka_b64_decoded`, `…:<n>:2` duplicates; names compared lowercase); collection form = bare namespace (`request.cookie.value` = `REQUEST_COOKIES`, `request.cookie.name`, `request.header.value`, `request.arg.value`, `request.query.value`, …) empties the map when the rule resolves that collection, or only the folded part when it resolves a superset (`FOLDED_COLLECTIONS`: ARGS ⊇ query/body namespaces + ARGS_NAMES; cookie value map ⊇ cookie names). Namespace gate always holds. The matcher copies the cached values map lazily before the first deletion (`values_private`) so no removal reaches another rule through `ka_variable_cache` or the getters' own caches.
- **Rule actions**:
  - `fixed_response` — terminate with the given status / body / headers. Standard "block" path.
  - `fix_matched_parts` — Karna's **sanitize-not-block** primitive. Strips `remove_chars_pattern` from every matched target (path / query arg / header / body) in place via `kong.service.request.set_*`, then lets the request flow upstream. The audit log marks the entry `action: "sanitized"`. Takes precedence over `fixed_response` when both declared on the same rule. Wired in `handler.lua:evaluate_rules` → `engine:__fix_matching_parts`. Killer feature for FP mitigation.
  - `setvar` — populate `kong.ctx.plugin.tx_variables` (ModSec `setvar:tx.*` semantics).
  - `set_variable` — write into `kong.ctx.plugin` (private) or `kong.ctx.shared` (sibling-plugin visible). See `apply_set_variable`.
  - **Redis connections** — every per-service Redis helper takes a conf table built by `ka_utils.redis_conf(plugin_conf)` and pinned per request by `ka_engine.get_redis_conf` (`kong.ctx.plugin.karna_redis_conf`): `redis_timeout_ms`, `redis_database`, keepalive pool/idle, `redis_on_error`. `ka_utils.redis_open` / `redis_release` are the single connect path (timeouts, AUTH, SELECT when db > 0, pool named `host:port:db`); `redis_inspect_read`, `redis_write`, `redis_incr_key(+_async)`, `redis_incr_key_with_ban`, `redis_first_active_ban` all honour it. No module-level `utils.redis_host` state anymore. Unit-tested in `ka-unittest/redis_counter_ttl.lua` (section 9) and `rate_limit_ban.lua`.
  - **Redis key macros** — one resolver, `ka_engine.lua:__resolve_redis_key_macros`, used by `redis_set` / `redis_sadd` / `redis_del` (key, value, member), the `redis.<key>` read and pass 1 of `replace_variable_in_string` (`redis_incr_key`, `set_variable`), so write and read agree on one key in every phase. It returns `(string, absent)`. Request context (`__resolve_reqctx_only`: `%{remote_addr}`, `%{request.method|host|scheme|path}`, `%{connection.id}`) → `%{request_headers.X}` (missing header = "", unchanged for compat, no absent flag) → LAST, in one gsub so a resolved value is never re-scanned, `__resolve_client_key_macros`: `%{request_cookies.<n>}` (off the `Cookie` header, so it works in access; name lowercase, first duplicate wins, raw value trimmed, cut at `KEY_MACRO_VALUE_CAP` = 256 B), `%{response_set_cookie.<n>}` (`kong.response.get_headers`, only in header_filter/body_filter/log; value up to the first `;`, last header wins), `%{request.query.value:<n>}` / `%{request.body.urlencode.value:<n>}` (`_M.__request_arg_value`: exact key lookup in the getters' per-request maps, `try_b64 = false`, ONE source each by design, no ARGS-style "query or body" macro since the client would pick the key; name lowercase, first occurrence wins because duplicates are stored as `<n>:2`, decoded value cut at 256 B; non-urlencoded body / no body / `body_access_off` = absent), `%{sha256:<macro>}` (`_M._sha256_hex`, lazy `resty.sha256` + `resty.string.to_hex`, lowercase hex, whole value hashed, any key macro accepted). A per-client macro with no value (missing / empty cookie or argument, deletion Set-Cookie, unknown name under `sha256:`, sha256 unavailable) stays literal and sets `absent`: the write actions and `redis_incr_key` skip with a debug log, the `redis.<key>` read sets `values = {}` + `_ka_redis_unknown = true` (neither `isSet` nor negated `isSet` matches, Redis not queried, `redis_on_error` irrelevant). `handler.lua:resolve_request_macros` (the `rate_limit` key and `ban.key`) runs the same `__resolve_client_key_macros` pass after its own; absent key → nothing counted / no ban key. `redis_set.nx: true` → `SET … [EX ttl] NX` (`ka_utils.redis_write` 6th arg). `redis_incr_key` is a fixed window (TTL armed by the creating INCR only). Unit-tested in `ka-unittest/cookie_key_macros.lua`, `arg_key_macros.lua` and `rate_limit_ban.lua`.
  - `rate_limit` — Redis-backed fixed-window rate limiter. Fields: `key` (macro string, default `%{remote_addr}`), `limit`, `window_seconds`, optional `response`, and `log_all_matches` (default false). Increments the counter `karna:rl:<rule_id>:<resolved_key>` and returns 429 (with auto `Retry-After`) when the counter exceeds `limit`. Counter is bumped regardless of `engine_blocking_mode`; the terminal 429 only fires in blocking mode. With rule-level `log=true`, enforcement events are audit-eligible by default; `log_all_matches=true` also records admitted matches. Macro resolution in access phase uses a lightweight inline resolver (`resolve_request_macros` in handler.lua) — supports `%{remote_addr}`, `%{request.method|host|scheme|path}`, `%{connection.id}`, plus `%{request_cookies.<n>}` / `%{request.query.value:<n>}` / `%{request.body.urlencode.value:<n>}` / `%{sha256:<macro>}` through the engine's per-client pass (a cookie or argument macro with no value: the request is not counted). Unsupported macros stay literal (fail-soft).
- **Action / response overrides** (`rule_action_overrides`, `rule_response_overrides`): schema-level arrays of JSON entries `{selector, action}` / `{selector, response}` that mutate the effective behaviour of *existing* rules at match time. Selector grammar: `ids`, `id_ranges`, `tags`, `except_ids`, `except_tags`, `any: true`. Action override types: `fix` (switch to sanitize), `passthrough` (drop terminal action), `block` (force fixed_response). Response override fields: `status_code`, `body` (static string served verbatim — no `%{var}` macro resolution, so request data is never reflected into the block response, which would be a reflected-XSS sink), `headers` (merged). First matching entry wins. Never mutates the cached rule pack — `handler.lua` shallow-copies the matched rule and swaps `.action` per request.
- **Default response pages** (schema config, all served verbatim — no `%{var}` macros, reflected-input safe). Single builder `ka_utils.build_block_response(plugin_conf, explicit_body, explicit_headers, fallback_body, extra_headers, variant)` is the one point of truth; `build_50x_response` is separate.
  - `default_block_response_body` / `_headers` — the block page for every deny point (rules + always-on gates). Body precedence explicit → conf → per-point fallback; headers merge `DEFAULT_BLOCK_HEADERS` ← conf ← explicit ← extra.
  - `default_ratelimit_response_body` / `_headers` — dedicated 429 page for the `rate_limit` action (so throttled-but-legit clients don't get the attack-block page). Selected via `build_block_response(..., variant="ratelimit")`: the ratelimit layer sits between the rule's own `response` and the block-page defaults, so a block-page-only deployment keeps the historical 429-falls-to-block-page behaviour. Auto `Retry-After` still added.
  - `default_50x_response_body` / `_headers` — masks an UPSTREAM 500-599 (status preserved, only body+headers swapped) for info-leak hygiene. Applied in `handler.lua:header_filter` AFTER the response-phase rules, guarded by `if plugin_conf.default_50x_response_body` (unset = feature off, zero cost) and by `kong.response.get_source() == "service"|"error"` (NEVER masks Karna's own blocks / sibling-plugin responses = `"exit"`). Independent of `engine_blocking_mode`. Does NOT inherit block-page headers. `kong.response.exit` with a body IS supported in header_filter (Kong buffers via `ngx.ctx.response_body`, recomputes content-length). Unit-tested in `ka-unittest/default_block_response.lua`.
- **Operators (base set, all support negation via the `negated` boolean — see below)**: `rx`, `eq`, `ge`, `gt`, `lt`, `le`, `beginsWith`, `endsWith`, `contains`, `isSet`, `pm`, `pmFromFile`, `within`, `ipMatch`, `libinjection_sqli`, `libinjection_xss`, `validateUrlEncoding`, `validateByteRange`, `validateUtf8Encoding`, `unconditionalMatch`, `mcp_method_in`, `mcp_jsonrpc_valid`. (CRS-targeted gaps to watch: `@ipMatchF[romFile]`, `@verifyCC`, `@geoLookup` — not implemented. `validateUtf8Encoding` exists only as a transformation function, not an operator.)
- **Operator negation** (`negated` boolean on the condition): Karna's canonical condition shape is `{op = "<base>", negated = true|false, ...}`. `negated` defaults to `false` when absent (the field is strictly checked with `== true`, so stray truthy strings/numbers don't accidentally negate). The ModSecurity-style `op = "!<base>"` shorthand is still accepted on input — the engine normalizes it to `{op = "<base>", negated = true}` at the top of `__match_rule_conditions`. SecLang parsing now emits the canonical shape; `coreruleset_fix.lua` overrides have been migrated; hand-written JSON local rules can use either form, but new rules should prefer the canonical one. The legacy `!op` is a back-compat surface, not the documented public API.
- **Transformation functions**: `urlDecodeUni`, `lowercase`, `htmlEntityDecode`, etc. — applied to values before operator matching.
- **Variables**: Internal naming convention like `request.arg.value`, `request.header.value:host`, `request.cookie.name`, `request.body`, etc. Note: `request.query.value:<name>` IS resolvable in `__match_rule_conditions` (own branch, query string only); `request.arg.value:<name>` stays the canonical choice when you mean any arg (query + body urlencoded). **Two variable surfaces, and they are not the same set**: conditions resolve only the names with a branch in `__match_rule_conditions_impl`; `geoip.*`, `asn.*`, `var:*`, `request.header.name:*`, `request.header_no_fp.value:*`, `request.header.referer.*` and `request.forwarded_scheme|host|port|path|prefix` exist ONLY in the inspection table (built in `header_filter`), so they work as `%{...}` macros and resolve to nothing in a condition — the rule then never fires, silently. `var:paranoia_level` resolves nowhere: the PL gate is `rule.paranoia_level` in `loop_rules`, and the seclang line that injected that condition is commented out. Documented in `docs/rules.html#macro-only-vars` and enforced by `docs/schema/karna-rule.schema.json`. A condition name with no resolver at all logs a WARN at rule load (`ka_compile.is_known_condition_variable`, keep it in step with the resolver branches and the schema `variable` pattern). Named cookie selectors `request.cookie.value:<n>`, `request.cookie.name[:<n>]` resolve through `__get_values_request_cookie_selector` (since 1.7.1; before, they read as absent).
  - **Request getters are self-less** (`__get_values_request_cookie(try_b64)`, `__get_values_request_query_value`, `__get_values_request_body`, `__get_values_request_headers_all`): call them with a DOT, never a colon (a colon passes the engine table as the first argument; for the cookie resolver that turned `try_b64` truthy and switched the base64 pass on for every JSON cookie, regardless of `try_bas64decode_if_possible`). `__get_values_request_args(self, try_b64, rule_control)` is the exception (colon). The rule-matching path passes a literal `false` for `try_b64` on every collection (ARGS / query / body / cookies): the schema flag reaches only the gates (`check_request_body_parser`, `check_request_arg_count`), `get_inspection_table` and `uri_path_check_violation`, not the request-phase resolvers. The cookie resolver also normalises `try_b64` to a strict boolean. Unit-tested in `ka-unittest/cookie_b64_resolver.lua`; engine-loading unit tests share `ka-unittest/_engine_harness.lua`.
- **Path-confusion / phantom-query args**: `__get_values_request_query_value` also surfaces material hidden in the request path into the query/ARGS namespace as `request.query.value:__ka_path_confusion_<n>` — the text after an encoded `?` (`%3f`) and each `;key=value` path parameter. A backend that decodes `%3f` or parses matrix params would treat that as args, so the WAF must too (CVE-2024-1019 class). Additive and value-scanned (libinjection), so benign matrix params / `jsessionid` / encoded filenames don't false-positive.
- **Cookie parsing is total**: `__get_values_request_cookie` splits on `;` with a helper that iterates `(input .. ";")`, so an empty segment (trailing `;`, leading `;`, doubled `;;`) is normal input, not an edge case. A segment with no name is SKIPPED — it used to crash the resolver on nil (`string_gsub`) and 500 the request, or insert a junk `request.cookie.name:` / `request.cookie.value:` key under an empty selector. The one empty-name shape that still carries attacker bytes, `<whitespace>=<value>`, is kept inspectable as `request.cookie.value:__ka_unnamed_cookie_<n>` (value only, no synthetic NAME, added whole and not re-parsed) — same idea as `__ka_path_confusion_<n>` above, so skipping empty names is not an inspection gap. The per-segment pattern `([^=]+)=?(.*)` is unchanged, so a key-only cookie (`Cookie: foo`) stays a name-only cookie.
- **Repeated names** (query, urlencoded body, multipart parts, cookies): the first occurrence keeps `<name>`, each further one takes the first FREE `<name>:<n>` (`ka_body_parser.urlencoded:insert_new_value`, `used_suffixes` in `ka_body_parser.multipart` and in `__get_values_request_cookie`). Never write `<name>:<n>` blindly: the client can send a literal `a:2`, and an overwritten key is a value the rules never see while the backend still gets it (multipart rows are flattened last-wins; cookies used to keep only the first). Named selectors (`request.arg.value:<n>`, `request.query.value:<n>`, `request.cookie.value|name:<n>`, `request.body.multipart.<x>:<n>`, dispatcher AND `ka_compile` resolvers) include `<n>:<digits>` keys, same set the target-removal applier strips. Unit-tested in `ka-unittest/duplicate_key_collisions.lua`.
- **Phases**: Rules run in Kong phases — `access` (request), `header_filter` (response headers), `body_filter` (response body).

## Language & Runtime
- **Language**: Lua (LuaJIT via OpenResty)
- **Runtime**: Kong Gateway (OpenResty/nginx)
- **Lua dependencies (bundled with OpenResty / Kong)**: `resty.lrucache`, `resty.ipmatcher`, `resty.redis`, `cjson`, `ngx.base64`, `ngx.re`
- **Lua dependencies (declared in rockspec)**: `lua-zlib` (gzip request bodies). The image installs it from a direct rockspec URL because the luarocks.org manifest exceeds LuaJIT's 65k-constants limit (`luarocks install lua-zlib` plain fails on Kong's image — see `docker/Dockerfile`).
- **Native dependencies**: `libinjection.so` (system library, FFI-loaded). Default path `/usr/local/lib/libinjection.so`, overridable via `KARNA_LIBINJECTION_SO` env var.
- **Data dependencies**: OWASP CRS rules at `/opt/coreruleset/rules/` (download separately). Override the path with the `KARNA_CRS_PATH` env var (read once at `init_worker` via `modules/seclang.lua`; trailing slash auto-normalized).
- **Env var propagation**: env vars are read with `os.getenv()` from worker processes. nginx wipes the env by default, so any var you want available must be declared in the main context via `env <NAME>;`. With Kong, point `KONG_NGINX_MAIN_INCLUDE` at a snippet such as `docker/main-env.conf` (the prod Docker image now bakes this include + `KONG_NGINX_MAIN_INCLUDE` so `docker run -e KARNA_REDIS_URL=…` just works). Global-rules vars: `KARNA_REDIS_URL`, `KARNA_GLOBAL_RULES_HMAC_KEY`, `KARNA_GLOBAL_RULES_POLL`.

## Module Require Paths
Modules use Kong's plugin require convention:
```lua
require "kong.plugins.karna.ka_engine"
require "kong.plugins.karna.ka_seclang"
-- etc.
```
The actual files live under `kong/plugins/karna/modules/` and `kong/plugins/karna/rules/`, but the rockspec maps short names (without `ka_` prefix in some cases — check the rockspec for the authoritative mapping).

## Audit Logging
- Logs are written to `auditlog_path` (default `/usr/local/openresty/nginx/logs`) as JSON Lines, one file per worker per minute: `karna_auditlog_<worker_id>_<YYYYMMDDHHMM>.jsonl` (UTC minute). Each record is one appended line; the file rolls over implicitly when the minute changes (the computed filename changes — no rotation timer, no persistent handle, no lock). Per-worker isolation means no cross-process append. `request_id` stays in the record body, so logs are still searchable. Filename built in `ka_utils.lua:write_auditlog`; worker id + minute epoch passed from `handler.lua` log phase.
- Format `v2` (default): one entry per request, all matched rules in `matches` array.
- Format `v1` (legacy): last-match wins, ModSecurity-compatible when `auditlog_modsec` is enabled.
- The upstream latency in v2 is read from header `x-karna-upstream-latency`
  if present, otherwise computed from `ngx.var.upstream_response_time`.
- Writing is done asynchronously via `ngx.timer.at`.
- Raw request body: only when the `audit_request_body` rule control fired on the request (and `body_access_off` did not). v2 `request.body_raw` + `body_encoding` (`utf-8`|`base64`) / `body_truncated` / `body_length`; v1 `transaction.request.body` (ModSecurity part C slot) + same siblings. Clipped at `auditlog_request_body_max_bytes` (default 16384, schema). The bytes come from `kong.ctx.plugin.ka_raw_body`, pinned by the engine's single cached reader `get_raw_request_body()` in the request phase (`kong.request.get_raw_body` is not callable in `log`); built by `ka_utils.lua:build_audit_request_body` / `attach_audit_request_body` (unit-tested in `ka-unittest/audit_request_body_control.lua`). It logs whatever the client sent (credentials on a login form) — documented as such.
- `engine.mode` (v2) is the EFFECTIVE mode for the request: `blocking` when `engine_blocking_mode` and no `detection_only`, or when a rule forced `engine_on` (then `engine.forced_by_rule` names it). Per-match `action` is decided per entry from `match_entry.blocked` (set by the handler at dispatch), so an earlier detect stays `detect` when a later rule forces On and blocks. v1: tag `karna/engine-forced-on/<id>` on the message. Unit-tested in `ka-unittest/engine_on_control.lua`.
- Secret redaction runs in the log phase, after the document is built and after `attach_audit_request_body` / `additional_log_fields`, so it also covers what those add to the header maps. See `ka_redact.lua` above for the scope decision.
- **The audit-log directory must be writable by the Kong worker user.** The dev image chowns `/usr/local/openresty/nginx/logs` to `kong:kong` for this reason. On a custom deployment, ensure the configured `auditlog_path` matches.

## Always-on validation gates (not toggle-gated)
The access phase runs the request-validation methods below *before* the rule
loops, and they fire regardless of `coreruleset_enabled` /
`local_rules_enabled`. Order inside `handler.lua:access`: method, path and
charset gates → the rule-control store → the **pre-body controls pass** → the
header gate → the four body gates → everything else:

- `engine:method_allowed(plugin_conf)` — vs `request_methods_allowed`
- `engine:uri_path_check_violation(plugin_conf)` — special-char / invalid-char limits in path
- `engine:check_request_headers_allowed(plugin_conf, resolve_dup_header_override)` — vs `request_headers_denied`, then repeated header names. Runs AFTER the pre-body controls pass (since 1.9.0). A repeated name passes when `ka_dup_headers.allowed_by` finds a source: `request_headers_duplicate_allowed`, `request_headers_duplicate_allowed_overrides` (compiled by `ka_arg_limits.compile(..., "headers")`, cache prefix `dup_headers`, resolved lazily only when a header repeats) or the `allow_duplicate_header` control (`rule_controls.duplicate_headers_allowed`, name → rule id). `content-length` / `transfer-encoding` / `host` never (`ka_dup_headers.NEVER`, also refused by the schema validator), `content-type` / `authorization` only byte-identical (`SAME_VALUE`). An admitted header is a non-blocking `ka_matched_rules` entry with `allowed = true` → v2 `action: "allowed"`. nginx itself 400s a repeated Host / Content-Length / Transfer-Encoding / Authorization / Expect / If-*. Unit-tested in `ka-unittest/duplicate_header_allow.lua`.
- `engine:check_request_content_type_charset(plugin_conf)` — vs `request_content_type_*`
- `engine:check_request_body_parser(plugin_conf)` — blocks a body whose declared structured type (multipart / JSON / XML) fails to parse. Malformed structure (multipart hardening rejections, JSON with lone NUL / trailing junk / duplicate keys, XML with a raw `<` in an attribute) means the body was never flattened into ARGS, so an attack hidden in it would skip inspection. "Deny what you can't inspect."

`engine:check_request_body_limit(plugin_conf, override)` (`request_body_limit`,
default 1 MiB, per path via `request_body_limit_overrides`, resolved like the
arg-count overrides with `conf_cache_key("body_limits")`) runs right after
`check_request_content_type_enforce` and before the parser gate: over the limit
= 413 (detection mode: logged, rules skipped). Size = bytes nginx buffered
(`ngx.req.get_body_data` or the temp file's size, never Content-Length, never a
full read). Multipart counts only `request.body.multipart.value:*` (non-file
parts, parsed only when the raw size is over). `application/octet-stream` over
the limit sets `kong.ctx.plugin.ka_body_uninspected` (honoured by
`body_access_off()`, so every body getter resolves empty) unless its first
4 KB look like JSON or are only whitespace: then 413. Why a cap at all: after the
RE2 gate fix (see `ka_re2_gate.lua`, sharded scan) inspection still costs
~3 µs per ARGS byte (~200 patterns × ~11 transform outputs), so 1 MiB ≈ 3.4 s
worst case. Unit-tested in `ka-unittest/request_body_limit.lua`.

`engine:check_request_arg_count(plugin_conf, override)` (the `limit_arg_num`
gate) takes the `limit_arg_num_overrides` entry resolved by
`handler.lua:resolve_arg_limit_override` (`ka_arg_limits.compile` / `resolve`,
cached per config via `conf_cache_key("arg_limits")`): first entry whose
`path_rx` (RE2, else PCRE, validated by the schema `custom_validator`) matches
`kong.request.get_path()` and whose `methods` include the method replaces the
limit; the block message gains `, override <path_rx>`. The count stops at
limit + 1, query before body. Unit-tested in `ka-unittest/arg_limit_overrides.lua`.

A fifth gate, `engine:check_request_content_type_enforce(plugin_conf)`,
runs in the same pre-rule block but IS toggle-gated by
`request_content_type_enforce` (default `true`): a body-bearing request
must declare a `Content-Type` whose base type is in
`request_content_type_allowed`, else it's blocked. This is the
"uninspectable body" gate — it closes the text/plain & missing-CT body
bypass class (the body would otherwise fall to the raw "text" path and
never reach ARGS). Set the flag `false` for deployments that legitimately
accept arbitrary body content types.

Treat these as hard limits — they cannot be turned off short of removing
the plugin (except `check_request_content_type_enforce`, which honours its
flag). To loosen them, raise the relevant numeric limits or
allow-lists (`limit_special_chars_in_path`, `request_methods_allowed`,
…). When debugging "why was this blocked with all toggles off?", these
are usually the answer.

**The two exceptions: `allow_duplicate_header` (header gate, see above) and `body_access_off`, both from the pre-body controls pass.**
Control-only access rules whose conditions never read the body
(`ka_compile.is_prebody_control`: `_prebody` is computed by `compile_rules`
from an explicit allow-list of body-free variables — `request.arg.*` counts
as body, `request.body.processor` does not) are evaluated BEFORE the four
body gates (`check_request_content_type_enforce`, `check_request_body_limit`,
`check_request_body_parser`, `check_request_arg_count`), from every channel: `custom_secrules` / CRS plugins
(`get_plugin_dynamic_rules(...).controls_prebody.access`), the global pack
(`pack.controls_prebody.access`, partitioned after compile in
`ka_global_rules.build_sources`), `rules_request`
(`get_local_request_rules(...).access_prebody`, removed from `.access` so each
rule runs once). A `ctl:requestBodyAccess=Off` they apply makes the four body
gates see no body through the getters' `body_cache_key` (`raw:nobody`): the
body is never read, parsed or counted for that request. This is ModSecurity
phase 1, and the fix for "legit 20 000-field form on one endpoint": one
path-keyed rule instead of a service-wide `limit_arg_num`. `engine_off`,
`detection_only` and `engine_on` set in that pass change nothing for any gate.
Unit-tested in `ka-unittest/prebody_controls.lua`; load test in
`ka-stress-test/argmem_load.py` (needs the env-gated `X-Karna-Profile: mem|gc`
probe, `KARNA_PROFILE` set on the worker).

Why it was needed (2026-09-25): before the pass, a 20 000-argument urlencoded
POST on a path with such a rule cost ~30 MB of garbage per request (3 MB
urlencoded parse in `check_request_arg_count`, 26.5 MB RE2 pre-pass transform
cache over 40 000 values at the top of the first `loop_rules`) BEFORE the rule
could switch the body off, because `seclang.__get_action` emitted
`{setvar = {}}` for every rule, so every SecLang `pass,ctl:*` rule failed
`is_control_only` and was filed as detection. The Lua heap oscillated at 4× its
baseline and the worker RSS ratcheted up to the heap high-water mark and never
came back (LuaJIT allocator retention). After: ~0.1 MB per request.

## Optional integration points (for chained-plugin deployments)

Karna can opportunistically read state set by sibling plugins. These are
all guarded — when no sibling plugin sets them, Karna works fine in isolation.

- `kong.ctx.shared.response_from_cache` — set by a sibling cache plugin that served the response in its own `access` (Kong then skips Karna's `access` entirely: the request is never inspected, `kong.ctx.plugin` is empty). Karna's `header_filter` / `body_filter` return early on it, with ONE exception: local `rules_request` rules with `phase: "header_filter"` are still evaluated in `header_filter` (`handler.lua`: creates the scratch tables via `init_request_scratch` + `new_rule_controls` only when access did not, `pcall(ka_tls.populate)`, `get_inspection_table`, then `evaluate_rules`). Rationale: a request-side counter kept by such a rule (per client, keyed on `Sec-Fetch-Dest`) must see cached assets too. Everything else (Karna headers, MCP, custom_secrules / CRS plugins, global pack snapshot, 50x mask) stays skipped. `get_raw_request_body()` has a phase guard (PDK `get_raw_body` is callable in rewrite/access only) so body namespaces resolve empty there. Unit-tested in `ka-unittest/header_filter_cache_hit.lua`.
- Header `x-karna-upstream-latency` (ms) — overrides the nginx upstream timer in audit logs.
- **Request enrichment** — well-known string keys `kong.ctx.shared.geoip_country_code|country_name|continent_code|continent_name|asn_id|asn_org` and table `kong.ctx.shared.useragent` are picked up by Karna and surfaced two ways: (a) as rule variables `geoip.*` / `asn.*` (useragent not exposed as rule var), (b) as the `enrichment.geoip` / `enrichment.asn` / `enrichment.useragent` block in audit log v2. The free-form bucket `kong.ctx.shared.karna.enrichment` (table) is pass-through-merged as `enrichment.custom`. `false` values are treated as absent so sibling plugins that initialise these keys with `false` (a common Lua pattern when a lookup hasn't run or didn't match) don't yield an empty enrichment block. Logic lives in `ka_utils.lua:build_enrichment_block` (unit-tested in `ka-unittest/enrichment_block.lua`); ASN rule vars added in `ka_engine.lua` next to the geoip ones.
- `kong.ctx.shared.karna.log_entries` (array) — sibling plugins can append `{source, rule_id, message, tags?, metadata?}` records here and Karna will emit them as `external_matches[]` in the audit log v2. Malformed entries are silently dropped; oversize strings are clipped (`source`/`rule_id` at 100B, `message` at 1000B). The presence of valid entries forces an audit log write even when no Karna rule matched (overrides `auditlog_only_on_match`). Under `auditlog_format = "v1"` the same entries become extra `transaction.messages[]` elements (`message` + `details.ruleId` / `details.data` = `"Source: <source>"` / `details.tags`) — no new keys in the v1 document, and `metadata` is deliberately dropped there (no structured slot; free-text flattening is a secret-leak path). Normalisation lives in `ka_utils.lua:build_external_matches`, the v1 mapping in `ka_utils.lua:build_v1_external_messages` (unit-tested in `ka-unittest/external_log_entries.lua` and `ka-unittest/external_log_entries_v1.lua`).
- **Karna rules writing into `kong.ctx.shared`** — the rule action `set_variable` with `type: "shared"` writes a value (literal or `%{...}`-resolved template string) into `kong.ctx.shared[<name>]`, where sibling Kong plugins downstream can read it. This is how a Karna detection (e.g. "this looks like a trusted internal request") can switch off another plugin's behaviour without that plugin knowing about Karna. The mirror action `type: "plugin"` writes into `kong.ctx.plugin[<name>]` (Karna-private). Implementation: `ka_engine.lua:apply_set_variable` (unit-tested in `ka-unittest/set_variable_action.lua`).

## Karna Console and quickstart
- `console/` — the Karna Console, as packages plus the self-hosted edition:
  `packages/core` (`karna_console_core`, pure logic, no framework or I/O),
  `packages/server` (`karna_console_server`: `create_app(deps)`, the shared
  routes, the interfaces in `deps.py`, a testing kit in `testing/`),
  `packages/ui` (`@sicuranext/karna-console-ui`: `createConsole(edition)`, the
  registries and the shared views), and `selfhosted/api` + `selfhosted/web`
  (the admin account, SQLite event store fed from the audit-log JSONL files,
  saved Kong connections, AI profiles). The assistant's writes wait for the
  admin's authorization (`karna_console_server/assistant.py`, `review_write`;
  raw `kong_request` writes are risky by default,
  `karna_console_core/review.py:kong_write_review`). What reaches the AI provider
  goes through `karna_console_core/assistant_tools.redact`; `/config` is never
  read. Details, security model and test commands in `console/README.md`; the
  packages' version line and changes in `console/CHANGELOG.md` (a `console-v*`
  tag publishes them). Python tests need `selfhosted/api/requirements.txt` and
  `PYTHONPATH` on the packages (the HTTP contract test skips on other framework
  versions); after an intended API change, `python3 contract/scenario.py --update`
  and review the golden file's diff. Web: `npm ci && npm run lint && npm test &&
  npm run build` in `console/`. The compose services keep their names
  (`dashboard-api`, `dashboard-web`) so existing installs update in place.
- `compose.yaml` + `quickstart.sh` + `docker/quickstart/` — local trial stack
  (Kong + Karna + console + demo upstream). Separate networks per pair of
  services; the Admin API is bound by `kong-start.sh` to Kong's address on the
  `control` network (alias `kong-admin`) plus loopback. Redis has no password
  and uses db 0 by design: it is isolated by network placement, not auth.

## Public site
- `site/` — the public landing (`index.html`) and benchmark page served at
  karna.sicuranext.com (S3 bucket root; `/docs/` comes from `docs/`). Plain
  HTML/CSS in the Karna Console look (white, ink, 1px rules, Manrope + IBM Plex
  Mono, self-hosted). The hero runs the console's 3D traffic scene
  (`site/assets/scene/`, vendored three.js). Logo = `site/assets/karna-mark*.svg`.
  Preview commands in `site/README.md`; the deploy steps are kept outside the repo.

## Tests
- `tests/` — ad-hoc Lua scripts (run from repo root: `lua tests/<name>.lua`)
- `ka-unittest/` — unit test snippets
- `ka-regression-tests/` — regression suite (requires `busted` + a kong/ngx mock — see `kong_ngx_global.lua`)
- `ka-integration-tests/` — `hurl`-based end-to-end against a running Kong
- `ka-stress-test/` — Python load tests (`stress.py` generic; `argmem_load.py` many-argument POSTs with per-worker Lua heap / RSS sampling through the `X-Karna-Profile: mem|gc` probe, `KARNA_PROFILE` + one worker)
- `crs-regression-test/` — official OWASP CRS regression suite runner

CI runs on GitHub Actions (`.github/workflows/ci.yml`): a Lua syntax check,
the unit tests, an anti-leak audit, and the OWASP CRS PL1 regression with a
pass-rate floor.

## Versioning
SemVer + LuaRocks revision (`MAJOR.MINOR.PATCH-REV`). **Don't forget**: on every
release the version string is duplicated across six spots that must all move
together (a bare `grep -rn "<old-version>"` before pushing catches strays — the
rockspec rename in particular breaks a hardcoded `COPY` in the Dockerfile and CI
fails at image build, not at the test):
1. `version` in `kong/plugins/karna/version.lua` — the source of truth;
   `handler.lua` sets `plugin.VERSION = ka_version.version` at load. (`handler.lua`
   also carries a static `VERSION = "<ver>"` placeholder that is overwritten at
   load — cosmetic, but bump it too so the grep stays clean.)
2. the rockspec `version` field (carries the `-REV` suffix).
3. the rockspec `source.tag` (`v<MAJOR.MINOR.PATCH>`).
4. the rockspec **filename** (`kong-plugin-karna-<ver>-<rev>.rockspec`).
5. `docker/Dockerfile` — the `COPY kong-plugin-karna-<ver>-<rev>.rockspec` line
   AND the `version = "<ver>"` string in the build-time `version.lua` stamp.
6. `docker/docker-compose.dev.yml` — the rockspec bind-mount path (both sides),
   and `scripts/install.sh` — the `version = "<ver>"` string in its stamp.

`version.lua` is committed with placeholder `commit`/`built_at`; the build stamps
the real commit (Docker build arg `KARNA_COMMIT`, or `scripts/install.sh` via
`git rev-parse`). `scripts/build.sh` wraps the stamped Docker build.
