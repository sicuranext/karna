# Changelog

All notable changes to Karna are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.9.1] - 2026-12-15

### Security

- **`@ipMatch` no longer matches a value that contains a NUL byte.** The
  address was handed to the C parser, which stops at the first NUL, so
  `10.0.0.1%00x` in an argument was read as `10.0.0.1`. A rule that allows a
  list of addresses with `!@ipMatch` on an argument or a body field could be
  passed with an address from that list followed by `%00`. A value with a NUL
  now matches nothing, so the negated form fires. Client addresses and
  headers were not affected (nginx rejects a NUL in a header). Test:
  `ka-unittest/ipmatch_nul.lua`.
- **The MCP SSE reassembler is linear in the stream size.** Each response
  chunk was appended to the pending bytes and the whole buffer was searched
  again for the event separator, so an upstream MCP server that sent one
  event without ever ending it, in small chunks, cost quadratic CPU up to
  `mcp_max_stream_buffer_bytes` (1 MB in 64-byte chunks took about 40 s of
  worker time). Pending chunks are now kept in a list and joined once per
  event, and each chunk is searched together with only the last 3 pending
  bytes. Test: `ka-unittest/mcp_sse_reassembly.lua`.

## [1.9.0] - 2026-11-23

### Added

- **Repeated request headers can be allowed.** The header gate blocks a
  request that carries the same header name twice, and until now nothing
  could change that, which broke clients that legitimately repeat a header
  (a webhook sender repeating a vendor header, an HTTP client that sets
  Content-Type twice). Three ways to let one through:
  `request_headers_duplicate_allowed` (header names, whole service),
  `request_headers_duplicate_allowed_overrides` (`{path_rx, methods, headers}`,
  matched like `limit_arg_num_overrides`), and the rule control
  `allow_duplicate_header` (`{"name": "..."}`) on a pre-body control rule
  keyed on method, path, headers or client address. An admitted header is
  recorded in the audit log as a match with `action: "allowed"` and a message
  naming the source (`allowed by request_headers_duplicate_allowed`, `... overrides
  <path_rx>`, `... rule <id>`); v1 carries the same message and the tag
  `karna/duplicate-header-allowed`. Any other repeated header in the same
  request still blocks, and the default is unchanged. `content-length`,
  `transfer-encoding` and `host` can never be allowed (the Admin API refuses
  them, a rule control naming them is ignored). `content-type` and
  `authorization` are allowed only when every copy is byte-identical: Karna
  reads the first value and a backend may read another, so two different
  Content-Types would let Karna and the backend parse the body differently.
  Test: `ka-unittest/duplicate_header_allow.lua`.

### Changed

- **The header gate runs after the pre-body controls pass.** The denied-header
  and repeated-header checks used to run before any rule; they now run right
  after the pre-body controls pass, so an `allow_duplicate_header` control can
  reach them. It is the only control they read: `engine_off`,
  `detection_only` and `engine_on` still change nothing for any gate. The
  method, path and charset gates keep their place.
- A rule that carries `allow_duplicate_header` but is not a pre-body control
  rule (it reads the body, has an action, or is not an access rule) is warned
  about at load: the gate runs before it, so the control would do nothing.

### Fixed

- **A denied header sent twice skipped the deny list.** The header gate only
  recorded single-valued names before checking `request_headers_denied`, so a
  denied header repeated was caught only as a duplicate. It is now checked
  against the deny list first, which also keeps it blocked when its name is
  in the new duplicate allow-list.

## [1.8.2] - 2026-11-23

### Added

- **`request.body.multipart.file_head`: the first bytes of every uploaded
  file.** For each multipart part with `filename=`, the first 64 bytes of its
  content, whatever the field name and including repeated names. A rule can
  now check magic bytes on every upload (PostScript/EPS handed to an image
  converter, `<?php` in a "photo", ELF or PE executables) without knowing the
  field names and without scanning whole files. `request.body.multipart.file_head:<name>`
  selects one file. The match runs on raw bytes (`\xNN` is one byte, also
  with RE2), and the value is not part of `request.arg.value`, so the CRS
  behaves as before. A `fix_matched_parts` action cannot clean a file: on a
  match against file content the rule now blocks instead of rewriting the
  body. Test: `ka-unittest/multipart_file_head.lua`.

### Security

- **Request values hidden by a key that contains `.file_content:`.** File
  bytes stay out of `request.arg.value`, but the filter that drops them
  matched the marker anywhere in a key. An urlencoded argument named
  `a.file_content:b`, or a JSON key `file_content:b` inside an object, was
  therefore left out of ARGS and never inspected by the CRS. The filter now
  matches only the multipart file keys. Test:
  `ka-unittest/duplicate_key_collisions.lua`.

- **Values hidden from inspection by repeated names.** When a name repeats,
  Karna keys its second occurrence `<name>:2`, the third `<name>:3`, and so
  on. A client could send an argument, multipart part or cookie whose name
  already had that shape, and one value then replaced another before the
  rules ran. In a multipart body this hid a value, or an uploaded file's
  name, inside a field that the backend still received, and backends that
  keep the last occurrence (PHP among them) used exactly that value. In the
  query string and in urlencoded bodies the hidden value reached the backend
  under the `<name>:<n>` name. Separately, only the first cookie with a given
  name was inspected, so a second cookie with the same name never was. Every
  occurrence now gets a key of its own and stays inspectable, and all
  cookies are kept. JSON bodies were not affected: a key collision there was
  already refused by the body parser gate. Upgrade is recommended for every
  deployment. Test: `ka-unittest/duplicate_key_collisions.lua`.

### Fixed

- **Named selectors now see every occurrence of a name.** A rule on
  `request.arg.value:<n>`, `request.query.value:<n>`,
  `request.cookie.value:<n>` / `request.cookie.name:<n>` or
  `request.body.multipart.<x>:<n>` matched only the first occurrence, so
  `a=1&a=<payload>` hid the second value from a rule written for `a`. The
  target exclusions already covered every occurrence; the selectors now
  match the same keys. Upgrade note: a named rule can now match on the
  second or later occurrence of its argument, and `count:` over cookies
  counts duplicate cookies.

## [1.8.1] - 2026-11-10

### Security

- **Multipart filename hidden in RFC 2231 continuations.** A file part could
  carry its real filename in `filename*0=` / `filename*1=` (or `filename*0*=`)
  next to a harmless `filename=`. Karna rejected only parameter names that end
  in `*`, and dropped the continuation segments without an error, so the rules
  inspected the harmless name while Go (`mime/multipart`), Werkzeug and
  python-multipart reassembled the continuations into the name the
  application used. Any parameter whose name contains `*` is now rejected,
  and so is any Content-Disposition segment that does not read as
  `key=value`, instead of being skipped. Both go through the always-on
  body-parser gate. This is the same class as ModSecurity
  GHSA-5pww-8rfg-9crf; the plain `filename*=` form in that advisory was
  already rejected. Upgrade note: a client that puts a bare token in a part's
  Content-Disposition (`form-data; name="f"; foo`) is now refused; browsers,
  curl and the common HTTP libraries do not. Test:
  `ka-unittest/multipart_security_gaps.lua`.

## [1.8.0] - 2026-11-03

### Added

- **Request body size limit.** New setting `request_body_limit` (bytes,
  default 1 MiB). A bigger body is refused with 413 before Karna parses or
  inspects it; in detection mode the request is logged as
  `request_body_limit` and the rules are skipped for it. The size is what
  nginx buffered, so chunked bodies without `Content-Length` are measured
  too, and a body nginx kept in a temp file is measured without being read.
  Uploaded files do not count: for multipart only the parts without a
  filename are counted, and an `application/octet-stream` body over the
  limit is treated like a file (let through, not inspected) unless it starts
  like JSON. `request_body_limit_overrides` sets the limit per path, with the
  same entries as `limit_arg_num_overrides`. Inspecting a request costs CPU
  in proportion to the bytes inspected (about 3 µs per byte of arguments with
  the CRS), so the limit also bounds what a single request can cost. Before,
  Karna inspected bodies of any size. Upgrade note: check that your
  endpoints don't take larger non-file bodies (big JSON or form posts)
  before upgrading, and add an override for those that do.
  Test: `ka-unittest/request_body_limit.lua`.

### Security

- **CPU exhaustion with crafted request bodies.** Some request bodies made the
  pre-pass that decides which CRS rules to run cost far more CPU per byte than
  ordinary traffic, enough for a few requests to keep every worker busy. Any
  service running Karna was exposed with the default allowed content types,
  without authentication. The pre-pass now bounds that cost; which rules run,
  and what they detect, does not change. Upgrade is recommended for every
  deployment. Test: `ka-unittest/re2_gate_entropy.lua` (runs in the Kong
  image).

## [1.7.4] - 2026-10-28

### Added

- **Karna Console live demo.** A demo mode for the console (`npm run
  build:demo`), published at karna.sicuranext.com/demo/: the sample services,
  rules and overrides can be changed, the changes stay in the browser tab and
  show up on the Audit page, and a scripted assistant proposes changes through
  the same authorization cards as the real one. No backend, nothing is sent
  anywhere.
- **Karna Console.** A web console for Karna, now in the repo under
  `dashboard/`: traffic and blocks over the last 24 hours, the events Karna
  recorded (one per request, with every matched rule), the Kong services that
  run Karna and their mode, custom rules and overrides, a change log, and an
  optional AI assistant that proposes changes you authorize one by one. It
  reads Karna's audit log and talks to the Kong Admin API. One administrator,
  created with a one-time setup token. See `dashboard/README.md`.
- **Quickstart.** `./quickstart.sh` (or `docker compose up -d --build` with the
  new root `compose.yaml`) starts Kong with Karna, the console and a demo
  service on your machine and prints the setup token. Ports are published on
  127.0.0.1 only, each container sits on a network with just the services it
  talks to (the Kong Admin API is reachable from the console only), the
  Postgres password is generated on the first run, and every container drops
  its Linux capabilities.

### Changed

- **README.** Rewritten as a short entry point: what Karna is, why it differs
  from other WAFs, how to try it locally, and links to every section of the
  documentation on karna.sicuranext.com, where the reference material now
  lives.

### Fixed

- **Worker memory no longer grows with every plugin change.** Kong hands every
  plugin instance a new configuration after any plugin write, on any service,
  and Karna recompiles each instance's rules on its next request. The compiled
  rules of the previous configuration stayed in the per-worker cache until it
  filled up, so with many Karna instances each worker could hold many copies of
  every instance's rules, and memory grew in steps with each reconfiguration
  rather than with traffic. Each worker now keeps one compiled copy per plugin
  instance and drops the previous one when the new one is built. An instance
  whose own configuration did not change keeps its compiled rules, so a write
  to another plugin no longer makes every worker recompile every instance. The CRS rule
  pack also moved out of that cache: under enough pressure it could be evicted,
  and the worker would then stop evaluating CRS until it restarted.
- **Console: what Karna answers is part of the review.** A change proposed by
  the assistant that sets a block page, a rate-limit or 5xx page, a rule's
  `fixed_response` or `rate_limit.response` with its own body, headers or a
  non-error status, or a response override, came with no risks and ran with
  one click, so a steered model could put its own HTML or a redirect on the
  protected site. These changes now list their risks, show the body and
  headers in the card and need the confirmation text typed back. So do rules
  that match every request and act on it, rules that rewrite requests
  (`fix_matched_parts`), write `kong.ctx.shared`, delete Redis keys, set
  `setvar`, or write into the MCP stream, and SecLang rules that deny every
  request or deny with a non-error status.
- **Console: only neutral settings go through with one click.** The review of
  Karna settings proposed by the assistant used to list what is risky, and
  missed switches such as `mcp_origins_allowed`, `mcp_routes`,
  `try_bas64decode_if_possible`, `redis_inspect_enabled`, `redis_database` or
  `redis_timeout_ms`. It now lists the few settings known to leave protection
  as it is (the engine's speed-ups, Redis connection pooling) and asks for the
  confirmation text for every other change.
- **Console: fewer secrets reach the AI provider.** Values under a key named
  like a credential are masked even when nested (`ai-proxy`'s
  `auth.header_value`, `param_value`, `gcp_service_account_json`), URLs lose the
  password in their userinfo and their sensitive query parameters
  (`http-log`'s `http_endpoint`, OpenTelemetry endpoints, a `Location` header),
  and credential fields in multipart and XML request bodies are masked too.
- **Console: an assistant change to a Karna service runs only on the
  configuration it was reviewed against.** If the plugin changed after the card
  or the proposal was shown, applying it fails and nothing is written, as it
  already did for raw Admin API writes.
- **Console: smaller fixes.** A write the console refuses to propose now shows
  in the activity timeline (with secrets masked), cloud metadata hostnames are
  refused by name when a Kong connection is saved (and a hostname that only
  contains the word "metadata" is no longer refused by accident), and the API
  no longer redirects on a trailing slash, which behind nginx pointed at port 80.
- **Quickstart: Redis comes back after a restart.** With every capability
  dropped, the Redis image's entrypoint could not walk its own
  `appendonlydir` on an existing volume and Redis restarted in a loop, which
  silently switched rate limits and bans off. The container now keeps
  `DAC_READ_SEARCH` as well.

## [1.7.3] - 2026-10-13

### Added

- **Request-argument key macros.** `%{request.query.value:<name>}` (one
  query-string argument) and `%{request.body.urlencode.value:<name>}` (one
  urlencoded body argument), also under the hash modifier
  (`%{sha256:request.body.urlencode.value:<name>}`). They work wherever the
  cookie key macros do: `redis_set` / `redis_sadd` / `redis_del`, the
  `redis.<key>` read, `redis_incr_key`, `set_variable`, `rate_limit.key` and
  `ban.key`, in `access` too. Each macro reads one source only, the same key
  the rule variable of that name reads; there is deliberately no macro that
  takes the argument from "the query or the body", since the client would then
  choose the key. Names are case-insensitive, the first occurrence of a
  repeated argument wins, the decoded value is cut to 256 bytes (hashed values
  are hashed whole). The body is not read again: the value comes from the map
  Karna already parsed for the rules. A missing or empty argument, a body that
  is not urlencoded, no body, or a body switched off by
  `ctl:requestBodyAccess=Off` is absent, with the same rules as a missing
  cookie: the write is skipped, `rate_limit` counts nothing, and the
  `redis.<key>` read matches neither `isSet` nor its negation.
- **`redis_set.nx`.** With `nx: true` the action issues `SET key value [EX
  expire] NX`: only the write that creates the key lands, later ones leave the
  value and the TTL untouched. Default `false`, so existing rules are
  unchanged. Accepted by the JSON Schema and `scripts/validate-rules.py`.

### Changed

- The two macro names above already resolved, from `header_filter` on, as
  inspection-table macros in `set_variable` and `redis_incr_key`. They now
  resolve in every phase, and when the argument is missing `redis_incr_key`
  skips the increment instead of counting on a key holding the literal
  `%{...}` text.

### Documentation

- `redis_incr_key` uses a fixed window: the TTL is set by the increment that
  creates the key and is not refreshed by later ones. Read back with `gt` /
  `ge` on `redis.<same key>`, the comparison is numeric.

## [1.7.2] - 2026-10-07

### Fixed

- **Malformed pattern on arguments with special characters in the name or
  value (500 in production).** An argument whose value is JSON and whose name
  carries a Lua pattern character, such as `facets[]={"field":"x"}` in a query
  string, made the request fail with
  `ka_body_parser.lua:247: malformed pattern (missing ']')`: Kong answered 500
  and the request never reached the upstream. It happened while parsing,
  before any rule or exclusion ran, so no `rule_control` could work around it.
  The nested-JSON flattener built a `gsub` pattern from its key prefix, and
  that prefix carries the client's argument name
  (`request.query.json:facets[]`) with only the dots escaped. The same path
  served JSON cookies, JSON values in a urlencoded body, the Referer query and
  `Set-Cookie`. Names with `-`, `+`, `*` or `?` did not crash but silently
  missed, so their nested keys came out as `<prefix>.value:.<field>` with no
  `.name:` entry. The flattener now cuts the prefix by length, with no pattern.
  A Lua error inside the flattener can no longer escape to the request either:
  the parse fails, a nested JSON argument stays inspectable as its raw string,
  and a warning is logged once per worker. No new audit-log fields. CRS
  regression 2875/2875 before and after.

## [1.7.1] - 2026-10-06

### Fixed

- **`request.cookie.value:<name>` now resolves in a condition.** The selector
  (ModSec `REQUEST_COOKIES:<name>`) was documented, but neither the compiled
  resolver nor the engine dispatcher had a branch for it: only the bare
  `request.cookie.value` collection resolved. A named-cookie condition read as
  "absent" on every request, so `isSet` with `negated: true` on a cookie
  matched even when the request carried it (a "block unless the consent cookie
  is set" rule blocked real browsers), and `isSet` / `eq` / `rx` on a cookie
  never matched. Same gap for `request.cookie.name` and
  `request.cookie.name:<name>` (ModSec `REQUEST_COOKIES_NAMES`). All three now
  resolve in every phase, through one getter
  (`__get_values_request_cookie_selector`) shared by the compiled resolver,
  the dispatcher and the `count:` probe. Names compare case-insensitively; a
  JSON cookie resolves to its `request.cookie.json.<name>.*` keys, so it counts
  as present; a `ctl:ruleRemoveTargetById` on the cookie is still an exclusion,
  not absence. The bundled CRS is unaffected: its only positive
  `REQUEST_COOKIES:` selector is a regex, which still does not resolve. CRS
  regression 2875/2875 before and after.

### Added

- **`limit_arg_num_overrides`: a per-path `limit_arg_num`.** `limit_arg_num`
  is an always-on gate that runs before the rule loop, so no rule control can
  raise it, and it applies to the whole service. When one endpoint
  legitimately sends thousands of arguments, the only option was to raise the
  limit for every endpoint, which lets a huge request reach the parse and the
  rule scan anywhere on the service. The new option is an array of
  `{ path_rx, methods?, limit }`: entries are checked in order, and the first
  whose `path_rx` matches the normalized request path (and whose `methods`, if
  given, include the request method) sets the limit for that request. No match
  means `limit_arg_num`. `path_rx` is compiled when the configuration is saved
  (RE2 when `libka_re2.so` is present, else PCRE), so a bad pattern is a schema
  error; `limit` must be an integer > 0; at most 32 entries. A block on an
  overridden path names it in the audit message,
  `Request argument count limit reached (N > L, override <path_rx>)`, with no
  new audit-log field. With no overrides configured the gate behaves as before.
  Compiled once per configuration (cached like the rule overrides).
- The argument count now stops as soon as it passes the effective limit, and
  the query string is counted before the body: a request whose query alone is
  over the limit no longer has its urlencoded body parsed. The count in the
  block message is therefore `limit + 1`, not the request's full total.

- **Warning at rule load for a condition variable the engine cannot
  resolve.** `ka_compile.is_known_condition_variable` lists every name with a
  resolver; `compile_rules` logs a WARN once per unknown name per worker. A typo
  or an unsupported selector otherwise turns a negated `isSet` into "always
  true" with no signal. The published rule schema
  (`docs/schema/karna-rule.schema.json`) now checks the full name against the
  same list instead of the namespace only, so `scripts/validate-rules.py`
  rejects these rules before they are deployed. On the shipped packs the
  warning reports `count:request.arg.value:<n>` (WordPress exclusion plugin,
  always counts 0), `request.file:<n>` and `request.header.name` (CRS 921140),
  none of which resolves today.

## [1.7.0] - 2026-10-02

### Added

- **Cookie values, Set-Cookie values and hashing in Redis key macros.** A rule
  pair that marks a client in one request and checks it in a later one needs a
  key built from one cookie, and there was no way to write it:
  `%{request_headers.cookie}` is the whole `Cookie` line, and
  `%{request.cookie.value:<n>}` resolved only from `header_filter` on and never
  on the `redis.<key>` read side, so writer and reader ended up on different
  keys without a word. Three new macros, resolved by the same function for
  `redis_set` / `redis_sadd` / `redis_del`, `redis_incr_key`, the
  `redis.<key>` read and the `rate_limit` key / `ban.key`, in every phase:
  - `%{request_cookies.<name>}`: one request cookie, read off the `Cookie`
    header (so it works in `access`). Name case-insensitive, first duplicate
    wins, value raw (no `%HH` decoding) and trimmed.
  - `%{response_set_cookie.<name>}`: the value of the response `Set-Cookie`
    for that name, attributes dropped; with several headers for one name the
    last one wins, as in the browser. Has a value from `header_filter` on.
  - `%{sha256:<macro>}`: lowercase hex SHA-256 of any key macro, the older
    ones included (`%{sha256:request_headers.authorization}`), so a session id
    is not stored in Redis in clear. `resty.sha256`, bundled with OpenResty.
  - Raw cookie values are cut to 256 bytes before they go into a key; a hashed
    value is hashed whole.
  - **A missing or empty cookie never builds a key.** The write is skipped
    (debug log), a `rate_limit` keyed on it counts and bans nothing, and the
    `redis.<key>` read is *unknown*: neither `isSet` nor its negated form
    matches and Redis is not queried, whatever `redis_on_error` says.
    Otherwise every cookieless client would share one key. The same applies to
    a deletion `Set-Cookie` (`sid=; Max-Age=0`), to `response_set_cookie` in
    `access`, and to `sha256:` of a missing value.
  - `%{request_headers.<name>}` is unchanged: a missing header still resolves
    to an empty string, since existing rules may rely on it. The hashed form
    follows the new absent rule.

### Changed

- **Local `header_filter` rules now run on a sibling-cache hit.** When a
  plugin earlier in the chain serves the response from its cache — it exits in
  `access` and sets `kong.ctx.shared.response_from_cache` — Kong skips Karna's
  `access` but still runs its `header_filter`, which returned at once on the
  flag. A local rule with `phase: "header_filter"` therefore never saw a cached
  response, and a request-side counter kept by such a rule (per client, keyed
  on a request header such as `Sec-Fetch-Dest`) missed every cached asset and
  never reached its threshold, while the audit log listed those requests as
  served. The phase now evaluates the local response-phase rules on a cache
  hit, on a per-request context it creates itself since `access` never ran
  (scratch tables, the rule-control store, the TLS block, the inspection
  table), and returns as before for everything else: the Karna headers, MCP,
  `custom_secrules` and CRS exclusion plugins, the global pack and the 5xx mask
  still skip a cached response, which was inspected when it was stored. Zero
  cost for a service without local response rules. Non-terminal actions
  already defer their Redis writes to a timer outside `access`, so a cached
  response gains no synchronous round trip. Only a deployment that already had
  local `header_filter` rules on a service behind such a cache sees a change:
  those rules now fire on cache hits too, terminal ones included.
  - The request body is never read outside `rewrite` / `access`
    (`kong.request.get_raw_body` is not callable elsewhere): a response-phase
    rule on a request whose `access` was skipped resolves the body namespaces
    empty instead of failing inside `header_filter`.

- **`ctl:requestBodyAccess=Off` keyed on the path now reaches the body gates,
  and the body is never parsed.** Control-only access rules whose conditions
  never read the request body (path, headers, cookies, query string —
  ModSecurity phase 1) are now evaluated in a *pre-body controls pass*, before
  the three body gates (`request_content_type_enforce`, the body parser,
  `limit_arg_num`). A `body_access_off` applied there takes the body out of all
  three: nothing is read, parsed or counted, nothing is blocked, and the rule
  loops that follow see no body as before. This is what an endpoint that
  legitimately receives a 20 000-field form needs: one rule keyed on its path,
  no `limit_arg_num` change for the rest of the service. The four header-level
  gates (method, path, denied headers, content-type charset) are untouched, and
  `engine_off` / `detection_only` / `engine_on` set in the pass still change
  nothing for any gate. Same split on every channel: `custom_secrules` and CRS
  exclusion plugins, the global pack, `rules_request`. A control that reads
  ARGS or the body, or that carries an action next to its control, keeps its
  slot after the gates.
  - Why: on such an endpoint, raising `limit_arg_num` to let the forms through
    made every request parse the body (~3 MB) and run the RE2 pre-pass over
    40 000 values (~26 MB) *before* the operator's switch-off rule could run.
    Under load the worker's Lua heap oscillated at four times its baseline and
    its RSS ratcheted up to the high-water mark without coming back, until the
    pods were killed for memory. With the pass in front of the gates the same
    request allocates ~0.1 MB and answers in 10-20 ms instead of 0.5-2 s.
  - `ka-stress-test/argmem_load.py` reproduces it: many-argument POSTs at a
    fixed rate, with the worker's Lua heap and RSS sampled through the new
    env-gated `X-Karna-Profile: mem` / `gc` probe (`KARNA_PROFILE` set,
    one worker).
  - Ordering note for `rules_request`: a control-only rule that qualifies now
    runs before the other local rules regardless of its position in the array.
    Only a configuration where a local blocking rule was expected to fire
    *before* a path-keyed control on the same path observes a difference.

### Fixed

- **`redis_incr_key` and the rate-limit counters ignored the plugin's Redis
  settings.** The counter helper opened a fresh connection per increment with
  fixed 1 s connect / send / read timeouts, never returned it to the keepalive
  pool, never issued `SELECT redis_database`, and stashed host / port /
  password in module state shared by every plugin instance on the worker. A
  rule that wrote a counter with `redis_incr_key` on `redis_database: 3` and
  read it back with `redis.<key>` was looking in two different databases, and
  a counter action on a busy path (an asset counter, ~100 matches a second)
  cost a TCP handshake plus `AUTH` per increment. Every counter and ban helper
  — `redis_incr_key`, the `rate_limit` counter, the temporary-ban increment
  and lookup — now uses the same connection settings as the inspection reads
  and the write actions: `redis_timeout_ms`, `redis_database`,
  `redis_keepalive_pool_size` / `redis_keepalive_idle_ms`. The keepalive pool
  is named per host, port and database, so a pooled connection is never
  reused across databases by two plugin instances on one worker.
  - Upgrade note for a deployment with `redis_database` other than 0:
    rate-limit counters and temporary bans now live in that database, like
    every other key Karna touches. Counters and bans present in database 0 at
    upgrade time are not carried over; they expire on their own.
- **SecLang `pass,ctl:*` rules were never filed as controls.** The parser gave
  every rule an action of `{setvar = {}}`, so a rule with no disruptive action
  and no `setvar:` still had a non-empty action and went to the detection list
  instead of the controls pass, on `custom_secrules`, CRS exclusion plugins and
  the global pack alike. Its `ctl:*` still applied on match, but only after the
  RE2 pre-pass had already run over the whole request. `setvar` is now emitted
  only when declared.

## [1.6.0] - 2026-09-24

### Added

- **Audit-log secret redaction, on by default.** The audit record carried every
  request and response header verbatim, so a `Cookie`, an `Authorization` or an
  API key reached disk in clear text and then travelled wherever the log
  collector sends it. Karna now masks the values of a configurable set of
  header names, in both `v1` and `v2`. Three settings:
  `auditlog_redact_enabled` (default `true`), `auditlog_redact_headers`
  (default: `authorization`, `proxy-authorization`, `cookie`, `set-cookie`,
  `x-api-key`, `api-key`, `apikey`, `x-auth-token`, `x-access-token`,
  `x-session-token`, `x-csrf-token`, `x-xsrf-token`, `x-amz-security-token`)
  and `auditlog_redact_mask` (default `[REDACTED]`). An empty header list
  disables it just as well as the flag.
  - Three headers are masked in a shape that keeps what is useful and drops
    what is secret. `Authorization` keeps its scheme — `Bearer [REDACTED]`,
    `Basic [REDACTED]` — because the scheme is the first thing you look at when
    an endpoint starts answering 401, and a value with no space in it is masked
    whole (the "scheme" would be the credential). `Cookie` keeps the cookie
    names and masks the values, so you can still tell whether the request was
    authenticated and which cookies were in play; separators are preserved and
    an empty value stays empty rather than claiming a secret was there.
    `Set-Cookie` additionally keeps the attributes — `Path`, `HttpOnly`,
    `SameSite`, `Expires` — which is what you need when investigating a session
    problem, while the cookie itself is always masked even when it is named
    like an attribute.
  - **Scope is the two header maps and nothing else.** Matched values
    (`matches[].matched_parts[]` in v2, `transaction.messages[].details.data`
    in v1) are deliberately untouched: a rule that catches a secret by accident
    is exactly the signal you need to fix that rule, and CRS tuning would be
    poorer without it. The URI, the raw body attached by the
    `audit_request_body` control, custom log fields and the enrichment block
    are also left alone. A token in a query string is still logged.
  - Cost: the masking runs in the log phase, after the response has left the
    client, and only on records that are actually written. The spec is compiled
    once per (plugin instance, configuration) and cached like the rule packs;
    per record it is one hash lookup per configured name against each of the two
    maps. The loop is over the operator's list, never over the header map, so a
    client cannot make it more expensive by sending more headers.
- **The rule format is now published as a JSON Schema** (draft 2020-12), so an
  editor can complete and check rules as you type them and CI can reject a
  broken pack before it reaches a gateway. `docs/schema/karna-rule.schema.json`
  describes one rule object (a single `rules_request` entry);
  `docs/schema/karna-rules.schema.json` describes an array of them (a global
  rules pack file, or the `json` payload published to the Redis hash
  `karna:global_rules`). Both are served from the docs site and resolve
  offline from the repository. The schema is strict where Karna is silent:
  unknown fields are rejected everywhere, because the engine ignores them and a
  misspelled `tags` or `transform` costs you the behaviour you thought you had
  written with nothing in the logs to say so. It also enforces the operator and
  transformation vocabularies, requires an argument for the operators that take
  one, requires `type` on `set_variable`, and requires a string `id` — rule
  controls address rules by string id, so a numeric one cannot be targeted by
  `remove_rule` later. Variables are checked on their namespace, which rejects a
  ModSecurity name such as `ARGS` or a typo in the prefix but does not prove a
  full name resolves. Every rule example in `docs/rules.html` validates against
  it.
- A `rate_limit` action can now escalate repeated refusals into a temporary
  ban with `ban.after_exceedances` and `ban.duration_seconds`. Karna creates,
  checks and expires the ban as part of the same rule. The ban covers every
  path of the routed service and its Redis key includes the service ID, so it
  cannot affect another service. Creation and counter reset are atomic; the
  deadline is not extended by later requests, and expiry opens a fresh window.
- `scripts/validate-rules.py` — validate a rule, a pack, or a JSON Lines file of
  rules against the bundled schemas. Resolves them locally, so it runs offline;
  exits non-zero on the first bad file. Needs `pip install jsonschema`. Any
  standard draft 2020-12 validator works just as well, which is the point of
  publishing a schema rather than a linter.

### Changed

- **Rate-limit rules now audit enforcement events by default instead of every
  admitted match.** Limit exceedances, ban creation and requests refused by an
  active ban remain visible. Set `rate_limit.log_all_matches: true` to restore
  the previous per-match stream for capacity analysis. The rule-level `log`
  flag remains the master switch. Active-ban records carry their remaining TTL
  and use `action: "banned"` in audit format v2.

- `mcp_redact_authorization_in_audit` and `mcp_redact_session_id_in_audit` now
  drive the shared redaction spec instead of their own recursive walk over the
  audit document (`ka_mcp.redact_audit` is gone). The session id keeps its
  documented shape, first four characters plus `***`, and is still added only
  when `mcp_enabled` is on. Two differences worth knowing: with the generic
  list at its default, `Authorization` is now masked as `Bearer [REDACTED]`
  rather than `[REDACTED]`, and redaction now reaches the header maps only —
  the old walk would also have masked a key literally named `authorization`
  somewhere else in the document, such as inside a sibling plugin's
  `enrichment.custom` block.

- CRS 922130 (`Multipart header contains characters outside of valid range`) is
  now removed by `coreruleset_fix.lua`. The rule looks for an out-of-range byte
  followed by a header name and a `:`, which is a header smuggled into a part's
  header block. That shape is only observable in ModSecurity, where
  `MULTIPART_PART_HEADERS` holds the whole header line; Karna maps the variable
  to the header value alone, so the sequence the regex hunts for is not in the
  data it is given and the intended detection can never fire. What does fire is
  the space in front of a parameter whose value contains a `:`: on `form-data;
  name="a:b"` the regex takes ` name="a` plus the `:`, which turns 922130 into a
  blanket ban on any form field with a `:` in its name. Moodle quizzes
  (`q20047:5_:flagged`), Next.js server actions (`$action_b95787:0`) and Oracle
  BNE (`bne:uueupload`) all use one. Thirty days of production traffic: 54 hits
  across 7 services, every one of them a false positive. The attack surface the
  rule covers is already refused by `ka_multipart.lua` before the rule loop
  runs — part headers are split on CRLF so a newline cannot land inside a value,
  only `content-disposition` and `content-type` are accepted as part header
  names, bare LF and CR in the framing are rejected, and duplicate headers are
  rejected — so the four positive CRS tests for 922130 still get a 403, from the
  body parser gate instead of from the rule. Same reasoning that already removed
  920410 and 920450.

### Fixed

- **`response.status` reported the upstream's status, so a rule could never see
  a response Karna produced itself.** The variable was resolved from
  `kong.service.response.get_status()`. A request Karna terminates in `access` —
  the `rate_limit` 429, any `fixed_response` block — never reaches an upstream,
  so there is no upstream status: `response.status` resolved to the literal
  string `"nil"` and a `header_filter` rule keyed on it could not match. Nothing
  was logged, and the phase itself was fine: the rule ran, the variable lied.
  The shape this breaks is "count the 429s my own rate limit produced, and ban
  the source once it has collected enough", which silently wrote nothing to
  Redis. It now reads `kong.response.get_status()`, the status the client
  receives. For a proxied request the two are identical, so an existing rule on
  an upstream status keeps matching exactly as before; what changes is that
  plugin-generated responses become visible, which is the point. The audit log
  has always reported the client-facing status, so the record used to say 429
  while no rule could see 429; the two now agree.
- **The variable reference was audited against the engine's dispatch chain and
  corrected.** Seven names were documented as rule variables that no condition
  can resolve: `geoip.*`, `asn.*`, `var:<name>`, `request.header.name:<name>`,
  `request.header_no_fp.value:<name>`, `request.header.referer.*` and
  `request.forwarded_scheme|host|port|path|prefix`. They live in the request's
  inspection table, which is built in `header_filter`, so they work as `%{...}`
  macros in an action or a log field and resolve to nothing in a condition —
  and Karna validates no variable name anywhere, so such a rule simply never
  fires, with nothing in the logs. A geo-blocking rule written from the old
  table did nothing at all. `var:paranoia_level`, the example the docs used,
  resolves nowhere: the paranoia gate is the rule's own `paranoia_level` field,
  compared against the plugin config before the rule runs, and the SecLang line
  that injected that condition is commented out. The variables section now
  carries two tables, one per surface, and the JSON Schema rejects a macro-only
  name used in a condition.
- Eleven condition variables the engine resolves were missing from the
  reference entirely: `request.http_version`, `request.line`,
  `request.raw_query`, `request.body.length`, `request.body.processor`,
  `request.body.xml.<path>` (the whole XML body namespace),
  `request.body.multipart.name`, `request.body.multipart.part.<name>`,
  `request.query.value:<name>`, `group_rx:<regex>` and `count:<variable>` — the
  ModSecurity `&VAR` count form, which is how you write "header missing".
  `response.status` and `response.header.value:<name>` were used in examples and
  in the macro paragraph but had no row of their own.
- **`log` does not default to true on a local rule, and nothing said so.** A rule
  in `rules_request` or `custom_secrules` is written to the audit log only when
  it carries `log: true`: the default is applied to a global rules pack, and CRS
  rules are forced to true at load, but a local rule is not touched. A copied
  rate-limit rule therefore throttles the client and leaves no trace, and a
  consumer reading `matches` sees the request as allowed. Stated in the rule
  format table, in the skill reference, and in the schema, which no longer
  advertises a default it does not have.
- The documentation described a `rules_response` configuration array that does
  not exist in the plugin schema. Every custom rule goes in `rules_request`
  whatever its phase, and the engine runs it in the phase named by the rule's
  own `phase` field. Corrected in `docs/rules.html` and
  `docs/configuration.html`.
- **Two services could share one `rate_limit` counter.** The Redis key was
  `karna:rl:<rule_id>:<resolved_key>`, with nothing naming the plugin instance.
  Two services carrying a rule with the same id — a copied rule, or one shipped
  by the global rules pack — and the same `key` macro therefore incremented the
  same counter, so traffic to one service throttled clients of the other, and
  the limit each service actually enforced was whatever was left of the shared
  budget. The key now carries the plugin entity id:
  `karna:rl:<plugin_id>:<rule_id>:<resolved_key>`. It is deliberately NOT keyed
  on `__seq__`, the way the rule caches are: a counter must survive an Admin API
  write rather than reset on every unrelated configuration edit. **Existing
  counters reset once on deploy**, since the key changes; bans and thresholds
  built on `redis_set` / `redis_incr_key` are untouched, they use their own keys.
- **The `rate_limit` counter state never reached the audit log.** The handler
  set `rate_limit_count`, `rate_limit_limit`, `rate_limit_window` and
  `rate_limit_key` on the match entry and nothing read them back: the v2
  `matches[]` entry was a fixed literal of five keys, so none of the four ever
  reached the document, although the README had documented the names for several
  releases. A throttled request was unanswerable from the log — you could see
  that a rule matched, not what the counter stood at or which key it used, which
  is exactly what you need to size a threshold. The four are now emitted on the
  `matches[]` entry of a match that carried the action, and only on those: an
  ordinary match keeps the five keys it always had. Under `auditlog_format: v1`
  the same state is appended to `details.data` as one `Rate limit: count=… …`
  line, so the ModSecurity-shaped document gains no key of its own — the same
  treatment `build_v1_external_messages` gives a sibling plugin's `source`.
- A latent crash in the new scope helper, found by its own test: the service-id
  fallback was written `pcall(kong.router.get_service)`, which evaluates
  `kong.router.get_service` before `pcall` runs and so throws on its own in the
  one case the fallback exists for. The indexing now happens inside the pcall.

## [1.5.8] - 2026-09-15

### Fixed

- **`%{...}` macros in rule actions did not resolve in the `access` phase, so a
  Redis counter was written under a key containing the literal text
  `%{remote_addr}`.** `redis_incr_key` and `set_variable` resolve their key /
  value through `replace_variable_in_string`, which looked every macro up in
  the request's inspection table. That table is built in `header_filter`, so in
  `access` it was nil and every macro stayed literal. The read half of the same
  feature never had the problem: the `redis.<key>` inspection variable resolves
  its key straight off the request, in any phase. The documented "roll your own
  rate limit" idiom therefore incremented `counter:%{remote_addr}` — one bucket
  shared by every client — and read back `counter:203.0.113.7`, a key nothing
  ever created, so the threshold could never be crossed. There was no error and
  no warning; the shared counter simply sat above the limit while nothing was
  throttled. `replace_variable_in_string` now resolves the request-context
  macros first, through the same resolver the reader uses, and only then
  consults the inspection table for the richer variables. Write and read agree
  on a key for the same template in every phase.
- Two latent faults in the same substitution, both reachable from ordinary
  request data: a resolved value containing a `%` (an encoded byte, a
  percentage) was fed to `gsub` as a replacement string and raised
  `invalid capture index`, a 500 in whatever phase the rule ran in; and a magic
  pattern character in a variable name (`-` in `%{request.header.value:x-consumer-id}`
  is a lazy quantifier) made the substitution pattern stop matching the text it
  was built from, so the macro stayed literal even with the value in hand.
- **A Redis counter could end up with no TTL and never reset — including the
  native `rate_limit` action, which uses the same helper.** The old sequence was
  `GET` (is the key there?), `INCR`, then `EXPIRE` only when the `GET` had seen
  nothing. If the key expired *between* the `GET` and the `INCR`, the `INCR`
  recreated it while the `GET` result still said "present", the `EXPIRE` was
  skipped, and the counter lived on with `TTL -1`: it climbed past the limit and
  stayed there. The shorter the window the likelier the race. For `rate_limit`
  this is an availability bug, not a metrics one — every later request matching
  the rule gets the terminal 429 forever, until the key is deleted by hand.
  **Operators running 1.5.7 or earlier with `rate_limit` or `redis_incr_key`
  should check for stuck counters** (`TTL <key>` returning `-1` on a
  `karna:rl:*` key, or on a counter key of their own). The increment and the
  conditional expiry now run in one server-side script, so nothing can
  interleave and it costs one round trip instead of three. A counter found
  without an expiry is re-armed on its next hit, so a deployment already
  carrying a stuck key recovers on its own rather than needing manual cleanup.
- A `rate_limit` rule with `window_seconds` of `0` or less now falls back to the
  documented default of `60`. Previously that config sent `EXPIRE key 0`, which
  Redis treats as a delete, so the counter reset on every request and the limit
  never fired; under the new counter it would instead have produced exactly the
  unbounded counter described above.
- `%{connection.id}` is documented as a `rate_limit` key macro ("one counter per
  connection"), but it was resolved only from the inspection table, so in the
  `access` phase — the only phase `rate_limit` runs in — it stayed literal and
  every connection shared one counter. It is now a request-context macro,
  resolved from the value `ka_tls` pins at the top of `access`, and it resolves
  in every phase. When connection ids are unavailable the macro is left literal
  rather than substituted empty, which would fold every client into one bucket.

### Changed

- `replace_variable_in_string` no longer calls `kong.router.get_service()`; the
  result was never used.

### Documentation

- New "Macros in rule actions" section in the README (and "Macros in actions" in
  the rules documentation) stating which macros resolve in which phase, and
  which action field accepts which family. Request-context macros resolve
  everywhere; every other rule variable comes from the inspection table and is
  only available from `header_filter` on. A Redis key written by one rule and
  read back by another should use only request-context macros.
- The `rate_limit` and `redis_incr_key` sections now describe the fixed-window
  semantics explicitly: the TTL is armed by the increment that created the key,
  re-armed if the key is ever found without one, and not pushed forward by later
  increments inside the window.

## [1.5.7] - 2026-09-14

### Fixed

- **Availability: an empty cookie segment crashed the cookie resolver and the
  request answered HTTP 500.** The Cookie header is split on `;` by a helper
  that iterates `(input .. ";")`, so a header already ending in `;` yields a
  trailing EMPTY element — as do a leading `;` and a doubled `;;`. The
  per-segment parse is `([^=]+)=?(.*)`, whose `[^=]+` requires at least one
  character, so it returned nil for those elements and the next line called
  `string_gsub` on nil:
  `bad argument #1 to 'string_gsub' (string expected, got nil)`. Nothing
  between there and `handler.lua:access` pcalls `loop_rules`, so the error left
  the access phase and the proxy returned 500. `Cookie: a=1;`, `Cookie: ;a=1`
  and `Cookie: a=1;;b=2` were enough, from any unauthenticated client, on every
  service carrying a rule that resolves cookies — a single CRS rule targeting
  `REQUEST_COOKIES` reaches the resolver. The parser is now total: a segment
  with no name is skipped, and no string function is called on the result of a
  match that can fail. Well-formed segments parse exactly as before — a
  key-only cookie (`Cookie: foo`) stays a name-only cookie and surrounding
  whitespace is still trimmed off the name — because the pattern itself is
  unchanged; this is a totality fix, not a re-parse.
- A whitespace-only cookie segment (`Cookie: a=1; ;b=2`, `Cookie: a=1; `) did
  not crash but trimmed down to an empty cookie name and inserted a junk
  `request.cookie.name:` / `request.cookie.value:` pair under an empty
  selector — a key no rule can address, carried through every collection scan.
  Those entries are gone. The one empty-name shape that still carries
  attacker-controlled bytes, `<whitespace>=<value>`, stays inspectable under
  the synthetic selector `request.cookie.value:__ka_unnamed_cookie_<n>`
  (value only, added whole and not re-parsed, so libinjection and the regex
  operators still scan it) — the same idea as the path-confusion defence's
  `request.query.value:__ka_path_confusion_<n>`. Without it, skipping empty
  names would have turned an availability fix into an inspection gap, since
  the old code did surface that value under the junk selector.
- `get_inspection_table` called `body_parser:cookie(...)` in its `phase ==
  "access"` branch, a function `ka_body_parser` has never exported —
  `attempt to call method 'cookie' (a nil value)`, another 500. Unreachable
  today (the only caller is `handler.lua:header_filter`, so that branch never
  runs) but a landmine for whoever wires an access-phase caller. It now routes
  through `__get_values_request_cookie`, the same resolver the rule path uses,
  so the inspection table's cookie rows cannot drift from the cookie variables
  rules match on.

### Added

- `ka-unittest/cookie_empty_segment.lua`, wired into CI: drives every crashing
  and previously-junk-producing Cookie shape through the real resolver and
  pins the exact resolved map, the absence of any empty-selector entry, the
  preserved inspection of an empty-named cookie's value, and a `REQUEST_COOKIES`
  rule still matching through a header that ends with `;` plus whitespace
  (dispatcher and compiled-resolver paths). Fixtures are synthetic.

## [1.5.6] - 2026-09-14

### Added

- Per-request target removal (`remove_target_from_rule_by_id`,
  `remove_target_rule_by_tag`, and their SecLang forms
  `ctl:ruleRemoveTargetById` / `ctl:ruleRemoveTargetByTag`) now accepts a
  **whole collection** as the target: a bare namespace such as
  `request.cookie.value` (ModSecurity `REQUEST_COOKIES`),
  `request.cookie.name` (`REQUEST_COOKIES_NAMES`), `request.header.value`
  (`REQUEST_HEADERS`), `request.arg.value` (`ARGS`) or `request.query.value`
  (`ARGS_GET`). The rule stops inspecting that collection for the request,
  derived keys included (the JSON expansion of a cookie, base64 variants,
  urlencoded/JSON expansions of arguments). When the rule resolves a merged
  variable that folds the collection in, only that part is removed:
  `request.query.value` on an `ARGS` rule drops the query half and keeps the
  body arguments; `request.cookie.name` on a `REQUEST_COOKIES` rule drops the
  cookie names the cookie value map also carries. Motivation is CRS parity:
  CRS 4.x itself ships four such directives (`942100;REQUEST_COOKIES`,
  `942450;REQUEST_COOKIES`, `942450;REQUEST_COOKIES_NAMES`,
  `932220;REQUEST_COOKIES`) and the WordPress rule-exclusions plugin uses the
  same idiom; all of them parsed correctly and then removed nothing, because
  the resolved keys are always `request.cookie.value:<name>` or
  `request.cookie.json.<name>.value:<path>` and a bare target matched neither.
  All three per-request paths (by id, by tag, the `OWASP_CRS` all-rules case)
  and the SecLang parser support it. The namespace gate is unchanged: a
  cookie target never strips a header or argument of the same name, and
  vice-versa.
- Shared unit-test harness `ka-unittest/_engine_harness.lua`, which loads
  the real `ka_engine.lua`, `ka_compile.lua`, `ka_body_parser.lua` and
  `ka_utils.lua` under plain Lua behind kong/ngx stubs, with a request the
  test can shape and a `KARNA_UNIT_ENGINE` override to A/B a test against a
  previous engine. `rule_control_runtime.lua` and
  `wordpress_target_exclusion.lua` now exercise the real
  `remove_ctl_target` / applier / matcher through it instead of inline copies
  that had drifted; new `cookie_b64_resolver.lua` is wired into CI.

### Changed

- Per-name target removal (`request.cookie.value:<name>`,
  `request.arg.value:<name>`, …) now also strips every key the resolver
  **derived** from that field: the JSON expansion of the field's value
  (`request.cookie.json.<name>.value:*`, `request.query.json:<name>.*`,
  `request.body.urlencode.json:<name>.*`), the base64-decoded variant
  (`…:<name>_ka_b64_decoded`) and indexed duplicates (`…:<name>:2`). Before,
  only keys ending in `:<name>` / `.<name>` were removed, so `REQUEST_COOKIES:<name>`
  on a JSON cookie left the flattened fields in place and the rule kept matching
  on a field the operator had excluded. Names are now compared lowercase,
  which is how every resolver stores them (`ARGS:User_Login` now excludes
  `…:user_login`).
- The matcher's copy-on-read of the cached variable map no longer relies on a
  pre-check of which controls might mutate it (`will_mutate`): the cached table
  is handed out by reference on the fast path as before, and a shallow copy is
  taken lazily right before the first deletion, whatever the source of the
  removal (by id, all rules, by tag, load-time name/pattern controls) and
  whether the table came from `ka_variable_cache` or from a getter's own
  per-request cache. Same cost on a request with no exclusion (no copy), one
  copy per rule that actually strips a target.

### Fixed

- The compiled `request.cookie.value` resolver and the `&REQUEST_COOKIES`
  count probe called the self-less cookie getter with a colon, so the engine
  table arrived in its `try_b64` argument. A table is truthy: every JSON
  cookie was flattened with the base64 pass on, regardless of
  `try_bas64decode_if_possible` (schema default `false`). A JSON consent /
  preference cookie whose short opaque string values happen to be valid base64
  grew `request.cookie.json.<name>.value:<key>_ka_b64_decoded` entries holding
  binary garbage, and CRS rules targeting `REQUEST_COOKIES` matched the garbage
  (observed as 932340 blocking ordinary browsers on a service with the flag
  off). With `engine_fast_path` on, the compiled resolver is the one actually
  used, so the flag was effectively ignored for cookies. Both call sites use
  the dot form now and the resolver normalises `try_b64` to a strict boolean,
  so no caller can switch the pass on by accident. Decision, documented in
  CLAUDE.md: the rule-matching path keeps passing a literal `false` for
  cookies, exactly as it does for ARGS / query / body — the schema flag does
  not reach the request-phase resolvers for any collection. Pinned by
  `ka-unittest/cookie_b64_resolver.lua`, which drives the compiled resolver
  through `ka_compile.compile_variable_resolver` and the count probe through
  the real matcher.
- A per-request `ctl:ruleRemoveTargetByTag` on a specific tag (not
  `OWASP_CRS`) could, with `engine_fast_path` on, delete the excluded keys from
  the cached variable map shared by every later rule of the request, because
  the fast-path pre-check only knew about the by-id and all-rules lists. A
  target removal on the first rule to resolve `ARGS` likewise mutated the ARGS
  getter's own cache, which the compiled `ARGS:<name>` resolvers read directly.
  Both are closed by the lazy copy described above and pinned in
  `ka-unittest/rule_control_runtime.lua` (warm cache, excluded rule, then a
  rule with no exclusion that must still see the value).

## [1.5.5] - 2026-09-12

### Added

- New per-request rule control **`engine_on`** (ModSecurity `ctl:ruleEngine=On`),
  in both channels: JSON `rule_control: [{ "engine_on": true }]` (`rules_request`,
  global pack from disk and from Redis) and the SecLang parser (`custom_secrules`,
  CRS / plugin `.conf` files). When the carrying rule fully matches, every
  terminal action (`fixed_response`, the `rate_limit` 429, `fix_matched_parts`)
  is enforced for the rest of the request, even on a service running
  `engine_blocking_mode = false` or after an earlier `detection_only`. This is
  the virtual-patch primitive: block one known exploit path on a service that is
  otherwise only observing. `engine_off` still wins (a rule declaring both Off
  and On is treated as Off); between `detection_only` and `engine_on` the last
  one applied wins, as in ModSecurity. Works in `access` and `header_filter`.
  - Audit log v2: the match reads `action: "block"`, `engine.mode` reads
    `blocking` and a new field `engine.forced_by_rule` names the rule that
    forced it (absent otherwise). A rule that matched earlier on the same
    request and only detected keeps `action: "detect"`: the label is now
    decided per match at dispatch time, not from the request's final state.
  - Audit log v1: the message carries an extra tag
    `karna/engine-forced-on/<rule id>`; with `auditlog_modsec`,
    `producer.secrules_engine` reads `Enabled`.
- New per-request rule control **`audit_request_body`** (ModSecurity
  `ctl:auditLogParts=+C`), same two channels. When the carrying rule matches
  and an audit record is written for the request, the raw request body is
  attached to it: v2 `request.body_raw` with `request.body_encoding`
  (`utf-8`, or `base64` when the body is not valid UTF-8),
  `request.body_truncated` and `request.body_length` (bytes as received);
  v1 `transaction.request.body`, the slot ModSecurity's JSON audit log uses for
  part C, plus the same three siblings. Pure enrichment: the carrying rule has
  no action, is not recorded as a match and does not force a write
  (`auditlog_only_on_match` still applies). Nothing is attached while
  `body_access_off` is active, as in ModSecurity. The body is the one the
  client sent, before any `fix_matched_parts` rewrite, and is never reflected
  into a response. Other `auditLogParts` letters and `ctl:auditEngine=*` stay
  ignored. It logs whatever the client sent — pointed at a login form, that is
  credentials — and the documentation says so.
- New schema field **`auditlog_request_body_max_bytes`** (number, default
  `16384`): cap for the attached body. Above it the body is clipped,
  `body_truncated` is `true` and `body_length` keeps the full size; a clip that
  would split a multi-byte character backs off to the character boundary.
- Unit tests `ka-unittest/engine_on_control.lua` and
  `ka-unittest/audit_request_body_control.lua` (both wired into CI), covering
  the SecLang parsing, the applier, the dispatch order and both audit formats.
- Audit logs (v1 and v2) now record the **size of the response sent to the
  client**: `response.bytes` (v2) / `transaction.response.bytes` (v1). It is
  the nginx `$bytes_sent` counter read in the log phase, so it counts status
  line, headers and body as they went on the wire: the compressed size when a
  compressor ran, and only what was actually flushed when the client went away
  early. A Karna block page, a masked 50x and a cached response are counted
  like any other response. Always present, published as a number (`0` when
  the counter is unavailable). No new work in the request or response phases:
  one variable read per audit record.

### Changed

- A rule that carries `rule_control` **and** its own terminal action now applies
  the controls **before** the action is dispatched, on every evaluation path
  (global pack detection list, `rules_request`, `custom_secrules`). This is the
  ModSecurity order (`ctl:*` is non-disruptive and runs first; the disruptive
  action is then checked against the engine state it set) and what makes
  `engine_on` + `fixed_response` on one rule work. Consequences for existing
  packs: controls on a rule with `fix_matched_parts` or `rate_limit` are now
  applied at all (those branches returned before reaching them), and a rule
  declaring both `detection_only` and `fixed_response` now observes instead of
  blocking on a blocking service, as it does in ModSecurity. Packs that keep
  controls and terminal actions on separate rules see no change.
- The SecLang parser reads `ctl:*` directives from **every link of a chain**,
  not only the head. ModSecurity rule packs put `ctl:ruleEngine=On` on the last
  link so it fires only when the whole chain matched; Karna evaluates a chain as
  one rule and applies `rule_control` on a full match, so the control lands on
  the head with exactly that meaning. The bundled CRS declares no `ctl:*` on
  chain children, so the shipped pack is unaffected (PL1 regression unchanged,
  2875/2875).
- The engine reads the raw request body **once per request** and caches it on
  the per-request context; the body parser, the `request.body` variable and the
  inspection table all share that read (previously each copied the bytes out of
  the nginx buffer again). The `fix_matched_parts` sanitiser keeps reading the
  live body, since it rewrites it.

### Fixed

- The compiled per-service caches for `rules_request`, `custom_secrules` /
  CRS exclusion plugins and `rule_action_overrides` / `rule_response_overrides`
  could be served to another plugin instance. The three caches were keyed on
  the memory address of the plugin configuration table, on the assumption that
  an Admin API write, which hands the plugin a new table, invalidated the
  entry. It did not: the old entry stayed in the worker-local LRU cache (no
  TTL), and once the old table was garbage-collected the same address could be
  reused for the configuration table of a different plugin instance, which
  then hit the stale entry and evaluated another service's local rules, inline
  SecLang rules or overrides. Visible as sporadic 403s carrying a rule id that
  belongs to a different service, right after Admin API writes, on services
  whose own `rules_request` is non-empty (the empty-input early returns never
  touched the cache). The caches are now keyed on the identity Kong stamps on
  every new configuration table (`__plugin_id` plus `__seq__`, a shared-dict
  counter that is unique across workers and fresh on every reconfiguration),
  so a recycled address can never carry a compiled pack across instances. When
  that identity is unavailable (`__seq__` missing or 0) the getters build the
  value fresh and skip the cache. Cache size, the flush on rule reload, the
  cached table shapes and the evaluation order are unchanged. Pinned by
  `ka-unittest/conf_cache_key.lua`, which loads the real handler behind
  stubbed Kong modules and includes an address-reuse simulation.

## [1.5.4] - 2026-09-02

### Added

- Audit logs (v1 and v2) now record the **request header names in the order the
  client sent them, with the original casing**: `request.header_names` (v2) /
  `transaction.request.header_names` (v1), an array of names, plus
  `header_names_capture` next to it saying how the list was obtained.
  - `"raw"`: HTTP/1.x. Read from the raw request bytes before Kong or any
    plugin normalised or rewrote a header; duplicate occurrences are kept as
    separate entries (`["Host", "Accept", "Accept", "X-Custom-Header",
    "x-custom-header"]`).
  - `"normalized"`: HTTP/2, where no raw view exists (or any failure of the raw
    path). Names lowercase, sorted alphabetically, repeated once per value.
    This is the header set **as seen by Karna**, so it also contains headers
    injected by plugins that ran earlier in the chain; the raw view never does.
  - Names only, never values. Purely additive: `request.headers` is unchanged.
    Capped at 128 names and 256 bytes per name. Fail-open: when nothing could be
    captured both fields are absent (absent means "not captured", not "no
    headers").
  - New module `ka_header_names.lua` (pure Lua, unit-tested in
    `ka-unittest/header_names.lua`), wired at the very top of `access` so the
    capture precedes every early exit and every header rewrite.
- **Pseudonymous connection id** in both audit formats: `network.connection_id`
  (v2) / `transaction.network.connection_id` (v1), `kc1_<32 hex>`. Identical for
  every request on the same TCP connection (HTTP/1.1 keep-alive and every
  HTTP/2 stream, verified on Kong 3.9), different across connections, not
  reversible: HMAC-SHA256 over the nginx connection serial and a per-worker
  nonce, keyed by the new env var `KARNA_CONNECTION_ID_HMAC_KEY` (>= 16 bytes;
  unset or too short → random per-worker key with one startup warning, ids
  still stable per connection). No IP, port, TLS session id or other client
  material enters the digest and the input is never logged. Rotating the key
  changes every id; no continuity across rotations or restarts. Also exposed
  as the read-only rule variable / macro `connection.id`, e.g. a
  `rate_limit` key that follows the connection instead of the IP.
  `docker/main-env.conf` whitelists the variable (deployments overriding
  `KONG_NGINX_MAIN_INCLUDE` must add the `env` line themselves).
- **Negotiated TLS telemetry** in both audit formats: a `tls` block (v2) /
  `transaction.tls` (v1) read from the nginx `$ssl_*` variables in the HTTP
  phases: `enabled`, `capture_status` (`not_tls` / `complete` / `partial` /
  `error`), `protocol`, `cipher`, `curve`, `alpn`, `sni`, `session_reused`,
  `early_data`, plus the two lists the client **offered** in the client's
  order as the colon-separated strings nginx renders (unknowns and GREASE as
  `0xNNNN`): `client_ciphers` and `client_curves`. Plain HTTP →
  `{"enabled": false, "capture_status": "not_tls"}`. Lists capped at 4096
  bytes. No hook, no ClientHello parsing, no secrets. Documented limits:
  `client_curves` is empty on a resumed TLS 1.2 session (nginx exposes it for
  new sessions only; TLS 1.3 resumption keeps it), `early_data` is effectively
  always `false` because Kong does not enable `ssl_early_data`, and the offered
  signature algorithms / extensions / ALPN list are out of reach without a
  ClientHello hook.
  - Same data as **read-only rule variables**: `tls.enabled`,
    `tls.capture_status` (always resolve once populated) and, on TLS requests,
    `tls.protocol`, `tls.cipher`, `tls.curve`, `tls.alpn`, `tls.sni`,
    `tls.session_reused`, `tls.early_data` (booleans as `true`/`false`),
    `tls.client_ciphers`, `tls.client_curves`. Absent on plain HTTP so `isSet`
    is false; an empty list resolves to `""`, distinct from absent. All usable
    as `%{tls.…}` macros.
  - New module `ka_tls.lua` (one point of normalisation for audit v1, audit v2
    and the engine; pure Lua, primitives injectable), populated once per
    request at the top of `access`, fail-open end to end. Unit-tested in
    `ka-unittest/tls_telemetry.lua` (52 assertions, wired into CI).
- **TLS client fingerprint `karna-tls-v1`**, in both audit formats as
  `tls.fingerprint = {version, algorithm, value}` and as the read-only rule
  variables `tls.fingerprint` (the hex value) / `tls.fingerprint_version`. A
  JA3-like fingerprint reduced to the cipher suites the client offered, the
  one ClientHello list nginx exposes for new and resumed sessions alike
  (`$ssl_ciphers`); curves stay out on purpose because `$ssl_curves` is empty
  on a resumed TLS 1.2 session and the same client would carry two identities.
  Spec, fully named by the version string: client order preserved, GREASE
  tokens (`0x0a0a` … `0xfafa`) removed, every other `0xNNNN` unknown kept,
  `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` kept, canonical string
  `karna-tls-v1|<c1>,<c2>,…` (`-` when empty), SHA-256, lowercase hex.
  Nothing negotiated enters it, so it is a property of the client, not of the
  server configuration. Computed only on a `complete` capture, once per
  distinct list per worker (LRU). Not JA3 and not JA4; a future
  `karna-tls-v2` will add the client signature algorithms when Kong ships an
  nginx with `$ssl_sigalgs` (1.31.2+). Documented with five example rules
  (fingerprint allow/deny, SNI vs Host, browser UA with a non-browser
  fingerprint, legacy TLS version, safe use on partial captures), none
  enabled by default.

## [1.5.3] - 2026-08-31

### Added

- Sibling-plugin log entries (`kong.ctx.shared.karna.log_entries`) now reach the
  audit log in the **v1** format too, as extra `transaction.messages[]` elements.
  Until now they were published only under `external_matches[]` in v2, so a
  deployment still on `auditlog_format = "v1"` silently lost every event a
  sibling plugin recorded — including the ones from plugins that terminate the
  response themselves (an HTML-to-Markdown transformer calling
  `kong.response.exit()` in the response phase has no other way into the audit
  trail).
  - The v1 mapping reuses the message shape Karna already emits for a rule
    match, so no new key appears anywhere in the document and an existing v1
    consumer needs no change: `rule_id` → `details.ruleId`, `tags` →
    `details.tags` (empty array when absent), `source` → `details.data` as
    `"Source: <source>"` (v1's free-text detail slot, and the marker that the
    message came from a sibling plugin rather than a rule).
  - `metadata` is **not** emitted in v1: there is no structured slot for it, and
    flattening arbitrary sibling-plugin data into a free-text field is how
    secrets end up in logs. v2 still passes it through unchanged.
  - Validation, clipping (100 / 100 / 1000 bytes) and the drop-the-malformed
    rule are the same `build_external_matches` code v2 uses, so the two formats
    cannot drift on what a valid entry is. v2 output is unchanged, and a v1
    document without external entries is identical to what it was before.
  - A rule match and external entries coexist: the Karna message stays first and
    untouched, the external ones follow in queue order. `auditlog_only_on_match`
    keeps writing the record when the only thing that happened was an external
    event.

### Changed

- Bundled OWASP CoreRuleSet moves from 4.26.0 to 4.28.0 (`CRS_VERSION` build arg
  in `docker/Dockerfile`, the default in `scripts/install.sh`, and the version the
  regression suite fetches). 629 rules, up from 626: `932290` (uninitialized-variable
  spacer in the RCE evasion prefix, PL3), `934210` and `934220` (ORM lookup operator
  injection, PL3 / PL2). Nothing was removed.
  - Two CRS 4.28 security fixes land with it: XML attribute values are now inspected
    across the attack-detection rules (`XML://@*` goes from 14 rules to 176), and a
    handful of patterns lose catastrophic backtracking (`933160`, `933161`, `933180`,
    `941140`, `942522`, the unix-shell evasion prefix). The XML one changes nothing
    for Karna, which already scanned attribute values under both `XML:/*` and
    `XML://@*` — the CRS gap it closes was never a Karna gap.
  - No SecLang parse warning at `init_worker`, so the new rule syntax needs no
    parser work. Regression re-measured on the baked image: PL1 2875/2875, PL2
    4286/4286, PL3 4869/4872, PL4 4936/4939.

### Fixed

- A response-phase rule no longer crashes `header_filter` on a request whose access
  phase exited early. `ka_engine`'s `ctl:*` target-removal block guarded
  `kong.ctx.plugin` but then indexed `kong.ctx.plugin.rule_controls.…`, and that
  store is created by `access` — which returns before it exists on four paths (the
  sibling-cache short-circuit, the reserved `/.well-known/karna` path, the profiling
  trigger, the `ignore_from_local_ips` skip). `header_filter` runs for those requests
  anyway, so indexing a field of a nil store threw inside `header_filter`, where
  nginx cannot turn the error into a response because the headers were never
  flushed: the client got no status line at all, the connection hung for the proxy's
  read timeout and then died (`INTERNAL_ERROR` on HTTP/2, a reset or a plain hang on
  HTTP/1.1). Only on the one path that exits early, which reads like a protocol
  fault rather than a nil field.
  - Reproducing it needs a `header_filter`-phase rule, which a default configuration
    does not have — that is why it showed up on a deployment carrying a converted
    rule pack and not on a plain stack. Now pinned by `B12` in
    `ka-integration-tests/001_negated_isset_bypass.sh`, which configures a
    response-phase rule and then checks the reserved path and the local-IP skip.
  - The store is still created after the always-on validation gates, not hoisted:
    that ordering is what stops any `ctl:*` directive from switching those gates off.
    The block now binds it once and treats "no store" as "no controls to apply".
  - CRS regression 2757/2757, unchanged.
- The access phase now initialises its per-request context before anything can
  leave the function. It has four early exits — the sibling-cache short-circuit,
  the reserved `/.well-known/karna` self-identification path, the profiling
  trigger, and the `ignore_from_local_ips` skip — and each returned with
  `kong.ctx.plugin` still empty, while `header_filter`, `body_filter` and `log`
  ran anyway, for this plugin and for every other plugin in the chain. Karna's own
  later phases are nil-guarded, so a Karna-only deployment never noticed. A chained
  deployment can, and the symptom is both ugly and hard to trace: no response
  headers at all, the connection dies (`INTERNAL_ERROR` on HTTP/2, a plain reset or
  a hang on HTTP/1.1), and only ever on the one path that exits early — which reads
  like a protocol problem rather than a state problem. Every other terminal path (a
  rule block, the rate-limit 429) already ran well past the initialisation, which
  is why blocking worked while the identification endpoint did not. Initialising
  first costs four empty tables and one boolean, and makes the invariant simple:
  whatever happens next, the context exists. `rule_controls` is deliberately NOT
  hoisted — it is created after the always-on validation gates precisely so no
  `ctl:*` directive can switch them off, and that ordering is a security property.
  CRS regression 2757/2757, unchanged.

## [1.5.2] - 2026-08-11

### Fixed

- An inline `custom_secrules` rule with a disruptive action never blocked. Rules
  from that channel (and from the CRS exclusion-plugin `.conf` files) were handed
  to a single evaluator, the multi-match controls path, which deliberately ignores
  `fixed_response` because it exists to collect `ctl:*` side effects. So a
  hand-written `SecRule ... "id:1,phase:1,block"` was parsed, evaluated on every
  request, matched — and had its terminal action discarded. `schema.lua` described
  the intended behaviour ("added to the global rule pool"), but nothing wired it
  up. Nothing was wrong with the parsed rule: `REQUEST_URI` resolves, `phase:1`
  maps to access, and `__get_action` already emits `fixed_response` for both
  `block` and `deny` — CRS rules come out of the same parser and do block.
  - The channel is now pre-split into `controls` and `detection` and both halves
    are evaluated, reusing the classifier the global rules pack already uses
    (`rule_control` with no action → controls; anything with a real action →
    detection, so a rule carrying `rule_control` next to `setvar` / `set_variable`
    does not lose its side effects). The split is computed once per (worker,
    plugin_conf) and cached with the parse, so there is no per-request cost —
    Kong hands out a new `plugin_conf` table on every Admin API write, which
    invalidates the cache by itself.
  - Net effect on throughput is neutral to positive: these rules were already
    being evaluated on every request, just to no purpose. The controls half costs
    what it did before, and the detection half now runs on the first-terminal-
    match-wins path, which can exit early where the multi-match path could not.
  - Detection rules run in the same slot as their own exclusions, ahead of global,
    local and CRS rules: a rule an operator wrote by hand for one service wins
    over the shipped packs.
  - `phase:3` rules from this channel now run. seclang has always mapped `phase:3`
    to header_filter, but the channel was only ever evaluated in access, so such a
    rule did nothing at all.
- A matching `custom_secrules` / CRS-plugin rule now reaches the audit log. The
  log phase gates each record on `rule.log`, and only the CRS loader set it
  (`ka_engine.lua:531`) — rules parsed through `seclang.parse_isolated` never went
  through that loader, so they matched, acted, and left no trace. seclang now reads
  ModSec's logging flags off the action list: `auditlog` on, `noauditlog` off,
  `nolog` off, default on, with `noauditlog` tested first because `auditlog` is a
  substring of it. `nolog,auditlog` — the CRS idiom for "no error log, yes audit
  log" — logs, since the audit log is the only log Karna has. Flags are matched on
  comma boundaries so the free text in `msg:'…'` and `logdata:'…'` is not read as
  a flag.
- Covered by `ka-unittest/custom_secrules_split.lua` (the classifier truth table
  both copies must implement, bucketing including author order and dropped phases,
  and the logging flags). CRS regression 2757/2757, unchanged.

### Security

- `isSet` with `negated: true` — the documented way to spell "this variable is
  absent" — now actually fires on a missing variable. It never could: the
  rule-control removal block collapses an emptied values table to `nil`, so by
  the time the operator was dispatched `values` truthy always meant "at least one
  value", and the branch that handled absence sat behind `loop_counter == 0`,
  which that collapse had already made unreachable. The operator failed silently
  and in the unsafe direction: a rule that reads as an access control ("deny
  unless this API key header is present") matched nothing and allowed everything,
  while looking armed in the config. The Redis allowlist form documented in
  `docs/rules.html` (`negated: true` on a `redis.<key>` variable, presented as the
  canonical ban / ACL-TTL check) was dead for the same reason. A rule of that shape
  that was inert before will start enforcing after this upgrade.
  - Absence is now distinguished from three states that are not absence. A target
    deleted by a `ctl:ruleRemoveTargetById` / `ruleRemoveTargetByTag` exclusion
    keeps skipping the condition, as it does for every other operator — the flag
    is captured before the removal block, not after. A `response.*` variable read
    in the access phase, and a variable name no resolver claims, both read as
    absent: Karna does not validate variable names anywhere and does not start
    here, so a typo makes the condition always true and blocks every request,
    which is visible on the first request after deploy.
  - Redis is now a third state, "unknown", rather than being folded into
    present/absent. Mapping an unreadable Redis onto presence was safe while only
    the positive `isSet` existed (a ban check with `redis_on_error = fail_closed`
    pretends the ban is there and denies), but it inverts under negation: an
    allowlist rule would have denied every request on `skip` — the default —
    turning a Redis outage into a total outage, and allowed every request on
    `fail_closed`, the opposite of both settings. `redis_on_error` is now honoured
    in terms of the rule's decision rather than the key's presence, and
    `redis_inspect_enabled = false` counts as unknown too, so switching the
    feature off no longer denies everything.
  - A rule that carries `rule_control` **and** a negated `isSet` condition is now
    refused at load, with an error naming the rule id. A matching rule applies its
    `ctl:*` side effects, so it can switch detection rules off for the request;
    keyed on absence its trigger is the default state of ordinary traffic, meaning
    one such rule silently disables the WAF for everything. Every other way of
    writing an exclusion has to name something the request actually carries. Safe
    for the shipped rule packs: SecLang never emits a negated `isSet`, so CRS,
    `custom_secrules` and the CRS exclusion-plugin files cannot produce this
    shape — only hand-written JSON in `rules_request` or a global rules pack can.
  - Fixed along the way: the absence branch used to jump straight to the end of
    the rule after counting its condition, so a chained rule with a negated
    `isSet` link could never reach `matched_conditions == #conditions`. It now
    moves on to the next condition, and several variables in one condition read as
    "at least one absent", matching the per-condition counting the positive path
    uses.
  - Covered by `ka-unittest/negated_isset_absence.lua` (recognition of both input
    shapes, absence vs values present, the non-table-value guard, the Redis
    three-state matrix including an assertion that the old inverted mapping is
    gone, and the load-time refusal) and by
    `ka-integration-tests/001_negated_isset_bypass.sh`, an adversarial suite of 39
    cases run against a live Kong: header-name casing and duplication, token
    comparison games, paths that skip the rule loop, the `rule_control`
    activation vector, ModSec parity for every other negated operator on an absent
    variable, the Redis outage matrix, and the `count:` workaround's limits. CRS
    regression 2757/2757 (100%), unchanged.

## [1.5.1] - 2026-08-05

### Security

- An audit log record can no longer be made undecodable by the client. Every
  record is now validated as UTF-8 immediately before it is written, and any byte
  that is not part of a well-formed sequence is rewritten as the literal text
  `\xNN`. `cjson` does not validate UTF-8 — it copies bytes `>= 0x80` through
  untouched and reports no error — so a single bad byte produced a JSON Lines
  record that every UTF-8-strict consumer (Filebeat, Fluent Bit, Vector,
  Elasticsearch, a plain `json.loads`, `jq`) silently dropped. The bytes in a
  record are attacker-controlled, which made this an on-demand audit-trail
  suppression primitive: `?p=<script>alert(1)</script>%c3%28` was blocked with a
  403 whose record could not be read, and a request carrying
  `X-Evil: abc\xc3(def` corrupted its own record with **no rule match at all**.
  The same corruption occurred without any client intent, because `matched_value`
  is clipped with a byte-based `string.sub(v, 1, 100)`: a multibyte codepoint
  straddling byte 100 left an orphan lead byte, so any request whose payload
  carried an emoji, an accent, a typographic quote or non-Latin text near the cut
  fell out of the log pipeline. Escaping rather than dropping keeps the record
  forensically honest — the reader sees which byte arrived, and a clipped value
  now ends in a visible `\xc3` instead of losing its tail silently. The check
  runs in `ka_utils.write_auditlog`, inside the `ngx.timer.at()` callback: it is
  the single choke point every record passes through, it also covers the fields
  no truncation site touches (request and response headers, the URI, gate
  `logdata`, `external_matches`), and it costs nothing on the request path.
  Pure-ASCII records — the vast majority of traffic — leave after one C-level
  scan with no allocation. Covered by `ka-unittest/auditlog_utf8_sanitize.lua`
  (overlong forms, UTF-16 surrogate halves, values beyond U+10FFFF, stray
  continuation bytes, every clip offset inside a 4-byte codepoint, all 256 byte
  values), asserted against an independent UTF-8 validator. CRS regression
  unchanged (2757/2757).

### Fixed

- Removed the dead `gsub("[\r\n]", "")` from the audit log writer. It claimed to
  strip embedded CR/LF so the record stays one physical line, but it ran on the
  already-encoded JSON, where `cjson` has escaped every control character (keys
  included) — so it never matched anything. Code that looks like a safety net and
  is not one is worse than no net at all; the real invariant is now enforced by
  the UTF-8 validation above, at the same choke point.
- Argument names are now escaped before being spliced into the suffix pattern
  that resolves and removes them. The name went in verbatim, so any Lua pattern
  metacharacter changed its meaning — and the hyphen is the common case: in
  `wc-ajax` the `c-` reads as "zero or more c", so a condition on
  `request.arg.value:wc-ajax` did **not** match the argument it named and **did**
  match `wcajax`, while a `ctl:ruleRemoveTargetById=…;ARGS:g-recaptcha-response`
  exclusion removed nothing. Bracketed WordPress names
  (`data[wp_autosave][excerpt]`) became a character class and never matched, and a
  dotted JSON path matched any character instead of a literal dot. Application
  parameter names are not ours to choose, so every exclusion or rule targeting a
  hyphenated argument was silently inert, or silently pointed at a different
  argument. Fixed in all five places that build such a pattern: the
  `request.arg.value:<name>` and `request.query.value:<name>` resolvers in both
  the engine and the compiled path, and `remove_ctl_target`. Covered by
  `ka-unittest/variable_resolution.lua` (real resolvers, with decoys for what the
  unescaped pattern used to match) and
  `ka-unittest/wordpress_target_exclusion.lua`. CRS regression unchanged
  (2757/2757).
- The compiled resolver for `request.arg.value:<name>` was dead code: its guard
  compared a 19-character slice against the 18-character prefix
  `request.arg.value:`, which can never be equal, so every ARGS-by-name selector
  fell back to the engine's table-walk. It now uses the same anchored pattern test
  as the engine — identical behaviour, one less per-request table scan.

## [1.5.0] - 2026-07-30

### Added

- Client IP is now a rule variable. `request.remote_addr` is the address on the
  transport — the ModSecurity `REMOTE_ADDR` equivalent, and the same value the
  `%{remote_addr}` macro already resolved. `request.forwarded_addr` is Kong's
  forwarded view: `X-Forwarded-For` walked back through Kong's `trusted_ips`,
  falling back to the peer when the header is absent or the peer is not trusted —
  the one an IP allow/deny list needs behind a CDN or load balancer. Both work
  with `ipMatch` and in `%{}` macros (`set_log_fields`, `set_variable`, Redis
  keys). `REMOTE_ADDR` was mapped in the SecLang parser but had no resolver
  behind it, so every rule targeting the client IP silently never matched.
- Rule control `remove_rules_by_tag` (`ctl:ruleRemoveByTag=<tag>`): drop every
  rule carrying a tag for the rest of the request. Previously this existed only
  as a load-time control for `coreruleset_fix.lua`; the SecLang parser ignored
  the directive outright, so a CRS exclusion plugin or a `custom_secrules` rule
  using it did nothing.
- Rule control `detection_only` (`ctl:ruleEngine=DetectionOnly`): rules keep
  matching, logging and running their side effects, but every terminal action is
  suppressed for that request — `fixed_response`, the `rate_limit` 429, and
  `fix_matched_parts` sanitising. The audit log reports `engine.mode: "detection"`
  and `action: "detect"` so the record matches what actually happened. Use it to
  put one host or path in observe-only mode without a second Kong service.
- Rule control `body_access_off` (`ctl:requestBodyAccess=Off`): stop inspecting
  the request body for the rest of the request. `request.body`, the parsed body
  namespaces (json / xml / urlencode / multipart / files) and the body half of
  `request.arg.value` all resolve empty, while query args, path, headers and
  cookies are still inspected; `request.body.processor` stays set because it
  derives from `Content-Type`. Body-only rules are skipped outright rather than
  walked to an empty result. Intended for file-upload endpoints where scanning
  megabytes of payload buys nothing.
- Rule action `log_only`: record a **non-terminal** match in the audit log as a
  real match — the ModSecurity `pass,log` shape. The rule matches, runs its side
  effects, blocks nothing, and appears in `matches[]` (v2) / `messages[]` (v1)
  with its id, message, tags and matched value, labelled `action: "log"`. Works
  in `access` and `header_filter` alike. Before this, `loop_rules` returned only
  the first *terminal* rule, so a detection-only rule fired its side effects and
  then vanished: with `auditlog_only_on_match = true` it produced no entry at all
  in either format, and with it `false` it produced an entry on every request
  whose match array was empty — the rule was only visible as whatever
  `set_log_fields` had added. A `log_only` match now also satisfies
  `auditlog_only_on_match`, so a detection rule is visible without logging every
  request. `ka_utils` already had the `action: "log"` label for "rule fired
  without a response action" and could never reach it.
  Opt-in rather than the default for non-terminal rules, because the CRS is full
  of `pass`-action helper rules (setvar counters, `ctl:` gates, chain
  scaffolding) that would otherwise flood the audit log and cannot be filtered
  out by `log` — `load_rules` sets `log = true` on the whole CRS pack.
  `rule_action_overrides` do not reach a `log_only` rule.

### Changed

- CRS 905100 and 905110 (the Apache "common exceptions" — SSL pinger and internal
  dummy connection) are now removed by `coreruleset_fix.lua`. Both chain
  `REMOTE_ADDR @ipMatch 127.0.0.1,::1` with `ctl:ruleRemoveByTag=OWASP_CRS`, i.e.
  they disable the entire rule set for a loopback-sourced request. They were
  inert only because Karna resolved neither the variable nor the directive;
  now that it resolves both, a Karna behind a local reverse proxy would be one
  upstream change away from a ruleset-wide kill switch. Karna does not front
  Apache, so the exceptions are dropped rather than left armed.
- The three copies of the `rule_control` applier (two in `handler.lua`, one in
  `ka_engine.lua`) are collapsed into one, in `ka_engine`. They had to be kept
  byte-identical by hand, and a directive added to only one of them was a silent
  no-op on the other paths.

### Fixed

- `engine_off` (`ctl:ruleEngine=Off`) set by a rule now stops the rest of the
  rule list it was set from, not just the lists evaluated after it. `loop_rules`
  only checked the flag on entry, so an exclusion living in `rules_request`
  alongside detection rules bypassed the CRS as intended but let the remaining
  local rules keep firing. The global pack never showed it, because its controls
  run as a separate earlier pass and the entry check catches those.
  `loop_rule_controls_pass` already broke mid-loop; the two now behave the same.
- `remove_target_rule_by_tag` (`ctl:ruleRemoveTargetByTag=<tag>;<target>`) now
  works for any tag. The reader was an unreferenced stub with a TODO, so only the
  `OWASP_CRS` special case did anything and an exclusion written against, say,
  `attack-sqli` was silently a no-op — the exact failure mode that keeps a false
  positive alive while the config says it was excluded. Removal is name-based and
  namespace-gated, identical to the by-id path, so an `ARGS`-scoped exclusion
  still cannot silence a header or cookie of the same name. `tag: "OWASP_CRS"`
  keeps its documented "all rules" meaning and its flat fast path.
## [1.4.4] - 2026-07-29

### Added

- Global rules from disk: set `KARNA_GLOBAL_RULES_PATH` to a `.json` file, or to
  a directory whose `*.json` files are loaded in filename order, and that pack is
  evaluated on every service just like the Redis-distributed one. Each file is a
  bare JSON array of rules in the Karna rule format — the same array
  `rules_request` carries and the same payload published to Redis as `json`, so a
  pack moves between the two channels verbatim (no SecLang on this channel). The
  pack is read synchronously once per worker at `init_worker`, so it is live
  before the first request and there is no cold-start window; there is no
  filesystem watcher by design, so edits take effect on `kong reload` or a
  restart. It carries no signature: on disk the filesystem is the trust anchor,
  exactly as for the CRS rules. Each worker logs one `notice` summary with the
  path, file and rule counts, and a `sha256` fingerprint of the bytes the pack
  was built from — how you verify a fleet runs the same global rules. Redis is
  no longer required to ship one rule pack to every service.
- Global rules: blocking rules and CRS exclusions can now live in the same pack
  regardless of their order in it. Each pack is split at load time — rules with a
  `rule_control` and no `action` go to a *controls* list evaluated first on the
  multi-match path, so every matching exclusion applies its `ctl:*` side effects
  in time to affect the global detection rules, the local rules and the CRS;
  everything else keeps the standard first-terminal-wins path and full action
  dispatch. Previously a blocking rule that matched early ended the pass and
  swallowed any exclusion declared after it, visible in detection mode as a
  request reaching the CRS with fewer exclusions applied than the pack declared.
- Global rules: with both sources configured, the disk pack is evaluated before
  the Redis one and duplicate rule ids are first-wins, so Redis can add rules but
  cannot silently replace a rule deployed on disk with one carrying the same id.
  Discarded duplicates are logged, naming both sides (file and source). The same
  applies between two files of a directory: the earlier filename wins.

### Changed

- Global rules: `@pmFromFile` is no longer supported on the global channel
  (either source). A rule using it is dropped with a warning instead of being
  kept as a condition that can never match, and global packs no longer write into
  the engine's shared data-file store. A rule declaring a phase the channel never
  evaluates (e.g. `body_filter`) is likewise dropped with a warning rather than
  parked in the pack looking like coverage it does not provide.

### Fixed

- `request.path` is now resolvable in rule conditions. It was published in the
  access-phase inspection table (and as the `%{request.path}` macro) but had no
  branch in the condition resolver, so a rule targeting it resolved no value and
  silently never matched — no error, no warning, just a rule that looks active
  and is not. It resolves to nginx's normalized path (dot segments resolved,
  percent-encoding decoded except `%2F`), which is deliberately NOT the same as
  `request.raw_path` (verbatim, encoding intact): `/x/../y` is `/y` in
  `request.path` and `/x/../y` in `request.raw_path`. Match `raw_path` for
  traversal / encoding evasion, `path` for the view the upstream routes on. Both
  the interpreted and the compiled resolver paths were updated; new unit test
  `ka-unittest/variable_resolution.lua` pins the distinction. CRS unaffected (no
  CRS variable maps to `request.path`).
- Audit log v2: an empty per-match `tags` or `matched_parts` now serialises as
  a JSON array `[]` instead of an object `{}`. cjson encodes an empty Lua table
  as `{}`, so a match on a rule with no tags (e.g. a custom `rate_limit` rule)
  emitted `"tags": {}`, and a match with no recorded parts emitted
  `"matched_parts": {}`. A consumer that maps/iterates those fields (`.map` /
  `.find`) would break on the object form. The top-level `matches` /
  `external_matches` / `messages` arrays already used `cjson.empty_array` for
  this reason; the per-match arrays now do too. Detection unchanged.

## [1.4.3] - 2026-07-24

### Fixed

- CRS exclusion plugins (e.g. the WordPress rule-exclusions plugin) now
  correctly exclude **body** parameters. A `ctl:ruleRemoveTargetById=942100;ARGS:pwd`
  maps to the internal target `request.arg.value:pwd`, but the parser stores a
  urlencoded `pwd` field under the source-prefixed key
  `request.body.urlencode.value:pwd` — the removal used an exact-key lookup that
  never matched, so the exclusion was a silent no-op and the rule kept firing
  (e.g. 942100 SQLi blocking a legit WordPress login). The removal now matches
  by field name (the same suffix logic the rule side uses to resolve ARGS),
  gated by namespace so an `ARGS:pwd` exclusion can never strip a `pwd` carried
  in a header or cookie. Covers all three ctl removal paths
  (`ruleRemoveTargetById`, `ruleRemoveTargetByTag` on `OWASP_CRS`, and exact
  names). New unit test `ka-unittest/wordpress_target_exclusion.lua`.
- SecLang parser no longer drops the variable list for rules whose only (or
  first) variable is not one of the three "priority" args. The variable list
  was rebuilt at fixed indices (`request.arg.value`→1, `request.arg.name`→2,
  `request.path_with_query`→3, rest from 4), which left holes when a priority
  variable was absent; `ipairs`/`#` over a holed table is undefined, so a rule
  like `SecRule REQUEST_FILENAME …` / `SecRule REQUEST_HEADERS …` collapsed to
  an empty variable list and silently never matched. This disabled, among
  others, the CRS exclusion pass-rules (which key on `REQUEST_FILENAME`
  `@rx /wp-login\.php$`). The list is now rebuilt contiguously. CRS regression
  unchanged (2757/2757); reactivated rules verified against a benign-request
  matrix for over-blocking.

## [1.4.2] - 2026-07-22

### Added

- **Default rate-limit page** (`default_ratelimit_response_body` /
  `default_ratelimit_response_headers`): a dedicated page for the `429` served
  by the `rate_limit` action, so throttled but legitimate clients no longer see
  the attack-block page. Body precedence: the rule's own `response` → these
  fields → `default_block_response_*` (deployments that only set the block page
  keep today's 429) → built-in "Too Many Requests". The automatic `Retry-After`
  still applies. Served verbatim (no `%{var}` macros, same reflected-input
  rationale as the block page).
- **Default 50x page** (`default_50x_response_body` /
  `default_50x_response_headers`): when the upstream answers `500-599`, Karna
  replaces the body and headers with an operator page while preserving the
  status code — info-leak hygiene, so stack traces, framework error pages, and
  server banners never reach the client. Setting the body enables it; unset
  leaves 5xx responses untouched. Only responses that came from the upstream or
  Kong's error handler are masked — never responses generated by Karna itself
  or sibling plugins. Independent of `engine_blocking_mode`. CRS regression
  unchanged.
- **Global rules**: one Redis-distributed rule pack evaluated on every service
  Karna is attached to, hot-reloaded with no `kong reload` and no per-service
  configuration. Karna is a per-service plugin (Kong runs one plugin instance
  per request, so a global instance would be shadowed by per-service ones);
  the pack closes that gap. Operators publish two payloads — a JSON rule array
  (the `rules_request` format) and/or a SecLang text — to the Redis hash
  `karna:global_rules` with `scripts/karna-rules.py --type global-rules`
  (also `--show` to inspect, `--pull` to recover the authoring files,
  `--dry-run`; the Redis client is stdlib-only). Workers poll the pack's
  version field (`KARNA_GLOBAL_RULES_POLL`, default 30s; one `HGET` per poll)
  and atomically hot-swap the parsed, compiled pack when it changes. Packs are
  HMAC-SHA256-signed (`KARNA_GLOBAL_RULES_HMAC_KEY` on publisher and nodes):
  with the key set, a missing/invalid signature or a version rollback is
  rejected and the last known good pack stays active — Redis is a transport,
  not a trust anchor. Without the key, packs load unsigned with a loud startup
  warning. Redis outages keep the last known good pack; deleting the hash
  explicitly clears it. Global rules run after rule controls (so per-service
  `ctl:*` exclusions and overrides can tame them) and before local + CRS
  rules, in phases `access`, `header_filter`, and `mcp_event`. Feature switch:
  `KARNA_REDIS_URL` env var (unset = off, zero overhead). New module
  `ka_global_rules.lua`, unit tests in `ka-unittest/global_rules.lua` (wired
  into CI), docs in `docs/rules.html#global-rules` and
  `docs/configuration.html#env`.
- The production Docker image now bakes the `KARNA_*` env whitelist
  (`main-env.conf` + `KONG_NGINX_MAIN_INCLUDE`), so
  `docker run -e KARNA_REDIS_URL=…` works without extra nginx plumbing.

### Fixed

- The SecLang parser now maps the `deny` action to a blocking
  `fixed_response`, honouring an explicit `status:NNN` (else 403). Previously
  only the CRS spelling `block` produced a terminal action, so hand-written
  `custom_secrules` (and the docs' own example) using `deny,status:403`
  matched and logged but silently never blocked. The loaded CRS pack is
  unaffected (its `deny` occurrences are comments; 901/949/959 are excluded)
  — CRS regression unchanged, 2757/2757.

### Changed

- `scripts/karna-rules.py` now requires the Kong Admin API address: pass
  `--admin URL` or set `KARNA_ADMIN_URL`. It used to silently fall back to
  `http://localhost:28001` — the dev stack's host-mapped Admin port — so on
  any other deployment it pointed at the wrong gateway (or nothing) by
  default. `--help` is also reworked: every option is documented, with
  usage examples and the expected file format for each `--type`.

## [1.4.1] - 2026-07-20

### Fixed

- Multipart body parser no longer rejects binary file uploads that carry a
  bare CR (a `0x0D` byte not followed by `0x0A`). Such bytes are ordinary data
  inside opaque part content — a ~1 MB image contains thousands of them — but
  the old body-wide bare-CR scan treated any of them as a framing desync and
  blocked the request with `request_body_parser_violation`. In practice that
  rejected essentially every real file upload (for example an image POST to
  Ghost's admin upload endpoint). Strict-CRLF enforcement is now scoped to the
  multipart framing (boundary lines, part headers, the header/body separator),
  the same way bare LF was already handled; inside a part body a bare CR or LF
  is kept verbatim. A bare CR embedded in framing is still rejected, and CRS
  regression is unchanged (2757/2757).
- Closed a related evasion and O(n²) cost in the same parser. The line splitter
  used to drop the bytes between a bare CR and the next LF, which let a payload
  hidden in a non-file field value skip ARGS inspection; it now splits on `\n`
  only so those bytes survive and are scanned. Part-body reconstruction also
  buffers lines and joins once instead of concatenating per line, so a large
  upload (or a body padded with newlines) no longer costs seconds of worker CPU.

## [1.4.0] - 2026-07-15

### Added

- `default_block_response_body` and `default_block_response_headers` config
  fields: a default block page for every terminal response Karna generates —
  CRS / local / custom rule blocks, the always-on validation gates, and the
  rate-limit 429 — wherever nothing more specific was authored. `body` is a
  static string served verbatim (no `%{var}` macros, so request data is never
  reflected into the block page); `headers` is merged over the built-in
  defaults (`content-type: text/plain` + no-cache) with operator keys winning,
  so setting `content-type: text/html` turns the body into a proper HTML
  page. Status codes are not configurable and stay semantic per block point
  (403 rules and most gates, 405 method gate, 400 arg-length gate, 429
  rate-limit). Precedence: rule-authored `fixed_response` body/headers, a
  matching `rule_response_overrides` entry, and a rate-limit rule's `response`
  all still win; the default only fills what used to be hardcoded.

### Changed

- Block response body/headers are no longer baked into every parsed SecLang
  rule; they are resolved at block time by a single builder
  (`ka_utils.build_block_response`), which is what lets
  `default_block_response_*` reach CRS rule blocks. With the new fields unset
  the on-wire responses are unchanged, with two footnote-level exceptions:
  a JSON local rule that declares `fixed_response` without a `body` now
  returns `Forbidden` instead of `Access Denied` (all built-in fallbacks are
  unified), and headers authored on a rule / override / rate-limit `response`
  are now merged over the built-in defaults (lowercased, most specific wins)
  instead of replacing them wholesale — an authored `content-type` still
  wins, but the standard `cache-control` no longer disappears. Header maps
  passed by rules are copied, never mutated, so the cached rule pack can no
  longer be dirtied by per-request additions like `Retry-After` or the
  `private_debug` rule-id echo.

## [1.3.0] - 2026-07-06

### Added

- Rule conditions can now match on `response.*` variables — `response.status`,
  `response.header.value[:name]`, `response.header.name[:name]`, and
  `response.set_cookie.*` — in the `header_filter` phase. These were already
  populated for `%{...}` macro substitution (audit-log fields, Redis keys) but
  had no branch in the condition matcher, so a condition on `response.status`
  silently never matched. A response-phase rule can now key on a response
  signal — for example a failed login, which returns a distinct status — and
  drive a side effect such as a `redis_incr_key` counter, with an access-phase
  rule reading that counter to rate-limit or ban the source. Access-phase rules
  run before the response exists, so `response.*` resolves to nothing there.

### Changed

- Audit log files are now written one per worker per minute instead of one per
  request. Each Kong worker appends its JSON Lines records to
  `karna_auditlog_<worker_id>_<YYYYMMDDHHMM>.jsonl` (UTC minute) and rolls over
  to a new file when the minute changes. This removes the per-request file (and
  inode) churn of the old `<timestamp>-ka-auditlog-<request_id>.json` scheme and
  is what log collectors expect: a few growing files to tail rather than a flood
  of tiny ones. The record content is unchanged — `request_id` is still a field
  in every entry, so logs stay searchable. **Breaking** for anything that
  discovers audit files by the old filename pattern; the on-disk JSON is the
  same.

### Removed

- The `rules_response` config field. It was declared in the schema but consumed
  nowhere — a rule placed there never ran, silently. All custom rules go in
  `rules_request` and run in the phase named by each rule's `phase` field
  (`access` or `header_filter`); the header_filter subset is now precomputed and
  cached, so a response pass iterates only response-phase rules — which is what
  the separate array was meant to achieve. **Breaking** only if a deployment
  declared `rules_response`: Kong rejects an unknown config field on reload, so
  drop the entry. It was a no-op, so nothing of substance is lost.

### Fixed

- `__get_value_from_inspection_table` no longer crashes when the inspection
  table holds a bare-string entry. A Set-Cookie value can flatten to a plain
  string rather than a `{key=value}` table (the same shape the 1.2.1
  response-cookie fix handled on the population side); the reader assumed every
  entry was a table and called `pairs()` on it. It now skips non-table entries.
  The crash was latent — reachable by any `%{...}` macro resolved in
  `header_filter` after a cookie-setting response — and was surfaced by the new
  `response.*` condition resolver, which reads the same table during matching.

## [1.2.1] - 2026-06-26

### Fixed

- `header_filter` no longer crashes when an upstream response carries a
  `Set-Cookie` header whose value flattens to a plain string (e.g.
  `PHPSESSID=abc123; path=/`). The response-cookie inspection loop assumed
  every flattened value was a table and called `pairs()` on it, which aborted
  the response phase ("upstream sent no response") for any cookie-setting
  backend (WordPress, PHP sessions, and the like). The value is still added to
  the inspection table, so response-rule detection is unchanged.

### Changed

- Audit log files now end with a trailing newline. Each record was already a
  single physical line (embedded CR/LF are stripped); terminating it with a
  newline makes the output valid JSON Lines (NDJSON), so log collectors that
  split on newline and parse one object per line — Filebeat, Fluent Bit,
  Vector, Promtail — ingest the files without extra configuration. The record
  content is otherwise unchanged.

## [1.2.0] - 2026-06-19

### Added

- Audit log v2 now records a `response.latencies` breakdown in milliseconds —
  `total` (the whole request, from nginx `$request_time`), `upstream` (time
  waiting for the upstream, the existing `latency_ms`), and `kong` (the
  gateway's own processing: Karna plus any other plugins and the proxy, i.e.
  total minus upstream, clamped at zero). The values are read from the nginx
  timers in the `log` phase, so no earlier phase is touched and there is no
  added request-path cost. This makes the WAF/gateway processing time visible
  to log consumers (SIEM, log pipelines) without an external timing source; the
  pre-existing `response.latency_ms` is unchanged for backward compatibility.

### Security

- `rule_response_overrides` no longer resolves `%{var}` macros in the response
  `body`. That body is reflected back to the client in Karna's own block
  response, so resolving request-derived macros there (`%{request.path}`,
  `%{request.host}`) let an operator unintentionally place attacker-controlled
  input into the response — a reflected-XSS sink when the page is served as
  HTML. HTML-escaping the value is not a reliable fix because safety depends on
  the output context the operator chose, so the body is now served verbatim as
  the operator-authored static string. Other macro sinks are unchanged: the
  `rate_limit` counter key and `set_variable` values still resolve, since those
  feed internal state (a Redis key, a context value), not the client response.

## [1.1.5] - 2026-06-15

### Security

- Cap XML nesting depth to stop a quadratic-parser DoS. The XML body flatten
  rebuilds the element path string on every open and close, and the path grows
  with depth, so a deeply-nested document costs O(depth²): a ~56 KB body
  (8000 levels) burned ~2.6s of worker CPU, and the request-argument DoS gate
  never caught it (XML keys aren't shaped like ARGS). Nesting beyond 256 levels
  — far past any SOAP / SAML / config document — now aborts the parse from
  inside the SAX callback, so the always-on body-parser gate rejects the
  request (403) in a few milliseconds instead of grinding. Genuine shallow XML
  is unaffected. Reported by BackBox AI (https://backbox.dev).

### Fixed

- Sanitise JSON request bodies per-field instead of mangling the whole
  document. The `fix_matched_parts` action ("sanitize-not-block") raw-stripped
  the entire body for a JSON match, deleting every structural `"` and
  unconditionally removing `%` / `\`, which corrupted unrelated, legitimate
  fields and handed the upstream malformed JSON. It now parses the body, cleans
  only the matched field's value in place, and re-serialises — so the structure
  and the other fields survive. Unresolvable key paths fall back to the prior
  raw-strip (the attack is still neutralised). Reported by BackBox AI
  (https://backbox.dev).

## [1.1.4] - 2026-06-11

### Fixed

- Stop rejecting legitimate file uploads that contain Unix (LF) newlines. The
  multipart `strict_crlf` guard scanned the entire body for a bare `\n` and
  403'd any request whose body contained one — including the bytes of an
  uploaded text file (CSV, JSON, logs, source code), which use `\n` line
  endings. A bare LF inside opaque part content is just data, not a desync. The
  bare-LF check is now scoped to the multipart framing (boundary lines, part
  headers, the header/body separator, and the CRLF preceding every delimiter),
  where a bare LF genuinely desyncs WAF from backend, and allowed inside part
  content. Every bare-LF framing desync vector stays blocked and part content
  is still inspected; bare CR remains rejected body-wide. Verified with CRS PL1
  regression at 2757/2757.

### Security

- Reject malformed multipart parts with no body section. A part whose boundary
  is glued directly onto the headers terminator (`...name="x"\r\n\r\n--boundary`
  — two CRLFs) instead of the well-formed empty-field form
  (`...name="x"\r\n\r\n\r\n--boundary` — three CRLFs) is malformed: RFC 2046
  delimits a part body with `CRLF--boundary`, so even an empty field carries
  its body's trailing CRLF. A backend that honours that delimiter reads the
  following boundary line as this part's body and swallows the next part, while
  a line-based WAF sees an empty part — the multipart empty-part desync from
  terjanq's WAF-bypass write-up (#3), which let an attack hidden in a file part
  reach the backend as a regular field value. Such a body is now rejected by
  the always-on body-parser gate (403). Legitimate empty fields (curl and
  browsers emit the full three-CRLF form) are unaffected. Verified with CRS PL1
  regression at 2757/2757.

## [1.1.3] - 2026-06-10

### Security

- Inspect top-level JSON scalar request bodies. A body that decodes to a bare
  JSON scalar — a string, number, or boolean (e.g. `"' OR '1'='1"`) — has no
  object or array to flatten, so the value never reached ARGS and slipped past
  the rule engine, while a lenient backend that re-parses the body as form data
  still acted on it (the JSON content-type-confusion bypass from terjanq's
  WAF-bypass write-up). The body parsed cleanly, so the always-on body-parser
  gate didn't catch it either — the JSON twin of the XML empty-document gap
  closed in 1.1.2. The scalar is now surfaced as a single argument value and
  inspected like any other parameter. Benign scalar bodies (`"hello"`, `123`)
  are unaffected. Verified with CRS PL1 regression at 2757/2757.

## [1.1.2] - 2026-06-10

### Security

- Fixed a body-parser content-type desync bypass. `request_body_parser_type`
  selected the parser with a case-insensitive *substring* match over the whole
  `Content-Type` header, using sequential `if` blocks where the last match won.
  A parser keyword smuggled into a parameter — e.g.
  `application/json;charset=myxml` — matched "json" and then "xml" (inside
  "myxml"), so Karna XML-parsed a JSON body while a backend read the base type
  `application/json` and parsed it as JSON. The parser desync left the
  arguments un-flattened, so a body attack (SQLi/XSS/…) skipped the rule
  engine. Combined with the XML empty-parse gap fixed below, the misclassified
  body reached the backend uninspected — a working bypass at every paranoia
  level. The selector fix also stops a keyword inside a parameter from
  misrouting a legitimate body, and closes a related desync via a parser that
  never errors (urlencoded). Classification now keys off the base
  media type only (the token before the first `;`/space), mirroring
  `check_request_content_type_enforce`, with `elseif` ordering instead of
  last-match-wins. Structured subtype suffixes (`+json`, `+xml`) are still
  honoured. Reported by Davide Virruso (z3er01 @ zeronvll).
- Deny XML-declared bodies that contain no XML elements. The SAX parser
  (slaxml) accepts a tag-less payload — a JSON or plain-text body with no
  `<...>` element — as a "successful" parse of an empty document: zero
  elements, no error. The body-parser gate keys off a parse *error*, so such a
  body slipped through with an empty argument set and was never inspected,
  while a lenient backend (e.g. one that force-parses the body as JSON
  regardless of `Content-Type`) still acted on it. A request with a valid
  `Content-Type: application/xml` / `text/xml` and a JSON SQLi body was a full
  bypass even after the content-type classification fix above. A non-whitespace
  body declared as XML that yields no element is now treated as a parse failure
  and blocked by the always-on body-parser gate. Genuine XML (including
  attribute-only and self-closing elements) and empty/whitespace bodies are
  unaffected. Verified with CRS PL1 regression at 2757/2757. Same report.

### Fixed

- Wired the `@validateUrlEncoding` and `@validateUtf8Encoding` operators into
  the SecLang parser. The engine already implemented both, but the parser's
  operator map was missing them, so any rule using them (CRS 920220 / 920250,
  in the default-off 920 protocol-enforcement family) loaded with a nil
  operator and silently never matched. No effect on the default configuration;
  enabling the 920 family now actually enforces these checks. Found during a
  white-box bypass audit.

## [1.1.1] - 2026-06-09

### Security

- Fixed a path-confusion inspection bypass (CVE-2024-1019 class). A payload
  hidden in the request path — after an encoded `?` (`%3f`), e.g.
  `/1%3f' OR '1'='1`, or inside a `;key=value` path parameter (matrix params,
  jsessionid-style) — never entered the query string, so the ARGS-targeted
  rules (libinjection SQLi / XSS, …) never saw it, even though a backend that
  decodes `%3f` or parses path parameters would. That hidden path material is
  now surfaced into ARGS and inspected, the same way a real query argument is.
  Additive — nothing is removed from existing path inspection, and benign
  paths (matrix params, `jsessionid`, encoded filenames) are unaffected. Found
  while reviewing public path-confusion bypass research; verified locally with
  CRS PL1 regression at 2757/2757.

## [1.1.0] - 2026-06-09

Continues the request-body inspection bypass hunt started in 1.0.1, guided by
public WAF-bypass research on parser discrepancies. Closes the remaining
content-type and structured-body evasion classes.

### Security

- Block body-bearing requests Karna cannot inspect. A request body with no
  `Content-Type`, or one that maps to the raw "text" fallback (`text/plain`,
  `application/octet-stream`, `image/*`, `application/foo`, …), was never
  flattened into arguments, so a structured attack smuggled inside it skipped
  the rule engine entirely. A body's base `Content-Type` must now be present and
  in `request_content_type_allowed`, else the request is blocked. "Deny what you
  can't inspect."
- Block structured bodies that fail to parse. A body declared as JSON but
  carrying a lone NUL byte, trailing junk after the object, a duplicate key, or
  a truncated object — and a body declared as XML with a raw `<` inside an
  attribute value — could not be parsed, so it slipped past every rule with an
  empty argument set. These parser-discrepancy evasions (different parser on the
  WAF vs the backend) are now rejected by the always-on body-parser gate, the
  same way malformed multipart already was.
- Inspect XML attribute values. Attack rules targeting `XML:/*` only scanned
  element text, so SQLi / XSS hidden in an XML *attribute*
  (`<x q="1' OR '1'='1"/>`) was never inspected. `XML:/*` now scans element
  values and attribute values (names are still excluded — folding names in is
  the 944120-class false-positive vector).

### Added

- `request_content_type_enforce` (boolean, default `true`) — the toggle for the
  uninspectable-body gate above. Set it `false` to restore the permissive
  behaviour for deployments that legitimately accept arbitrary body content
  types.

### Changed

- Default behaviour change: requests carrying a body with a missing or
  non-allow-listed `Content-Type` are now blocked by default. Review
  `request_content_type_allowed` (or set `request_content_type_enforce=false`)
  if your services accept `text/plain`, `application/octet-stream`, or other
  unparsed body types.

## [1.0.1] - 2026-06-09

### Security

- Fixed a request-body inspection bypass with `Transfer-Encoding: chunked`. A
  chunked request carries no `Content-Length`, and the engine keyed body
  inspection (and the "skip body rules" fast path) off `Content-Length`, so an
  attack payload sent in a chunked body skipped inspection entirely and reached
  the upstream. Body presence is now derived from `Content-Length` OR
  `Transfer-Encoding`, and the buffered-to-disk path no longer requires
  `Content-Length`. Reported externally; reproduced and fixed.
- Fixed two more request-body inspection bypasses of the same shape, found while
  auditing the chunked fix. The body-parser dispatch matched the `Content-Type`
  header case-sensitively, so `application/JSON` or
  `APPLICATION/X-WWW-FORM-URLENCODED` fell through to the raw "text" path and
  the structured arguments were never inspected; the header is now lowercased
  before matching, per its case-insensitive definition. Separately, a JSON body
  sent with `text/plain` or with no `Content-Type` at all also fell through to
  the raw path, so a lax upstream that parses it as JSON anyway would process an
  attack that the WAF had skipped; bodies without a structured content-type are
  now content-sniffed and, when they are well-formed JSON, inspected as JSON
  (matched arguments fold into ARGS exactly like the declared-JSON path).
- Hardened CI and the build supply chain: pinned every GitHub Action, the Docker
  base image, libinjection, and the CRS tarball by commit SHA / digest / sha256;
  added least-privilege `permissions: contents: read`, per-job timeouts, and a
  concurrency guard to the Actions workflow; pinned and hashed the Python test
  dependency. (Pair with the repo setting "Require approval for all external
  contributors".)

### Changed

- Updated the base image and dev stack: Kong 3.9.2, Postgres 17, lua-zlib 1.4.

## [1.0.0] - 2026-06-08

First public release. Karna is a self-contained Web Application Firewall that
runs as a native Kong Gateway plugin (priority 8300), compatible with the OWASP
Core Rule Set. It needs no other plugin to work.

### Added

- OWASP CRS 4.x loader at worker start (tracked against 4.26.0), with SecLang
  operators mapped to engine-native names.
- SQLi / XSS detection via libinjection (FFI).
- Rules in SecLang or JSON, per service, changeable at runtime through Kong's
  Admin API with no reload.
- `fix_matched_parts` — sanitize matched input in place instead of blocking.
- Config-level action and response overrides (`rule_action_overrides`,
  `rule_response_overrides`) and a rule-control layer to patch CRS rules without
  forking the pack.
- Native Redis rate limiting (`rate_limit`) and counters (`redis_incr_key`).
- Redis inspection: `redis.<key>` variables and the `redis_sismember` /
  `redis_hexists` operators (gated by `redis_inspect_enabled`), plus the
  `redis_set` / `redis_sadd` / `redis_del` write actions for distributed state
  and auto-ban.
- MCP (Model Context Protocol) request inspection and SSE response reassembly,
  with per-event rules.
- Always-on request-validation gates: method, path characters, denied headers,
  content-type / charset.
- CRS exclusion plugins loaded from disk (WordPress, Drupal, …) and inline
  `custom_secrules`.
- Per-service CRS category toggles (`coreruleset_rulesets`).
- JSON audit log v2 (one entry per request, all matches in `matches[]`) with
  custom fields via `set_log_fields`; a ModSecurity-compatible v1 is also
  available.
- Request enrichment: `geoip.*` / `asn.*` rule variables and audit-log blocks
  populated by sibling plugins.
- `set_variable` action to pass state to sibling Kong plugins via
  `kong.ctx.shared`.
- Tooling: `scripts/install.sh` (one-command install into an existing Kong),
  `scripts/karna-rules` (push rules and overrides via the Admin API), and a
  self-contained Docker dev/prod stack.
- Self-identification endpoint `GET /.well-known/karna` returning
  `{engine, version, commit, commit_short, built_at}`; the same version + commit
  are recorded in the `engine` block of every audit-log v2 entry. The build
  stamps `version.lua` (Docker build arg / `scripts/install.sh`).

### Performance

- RE2::Set gate for the `@rx` operator — linear-time, ReDoS-safe matching, with
  body-namespace coverage and a literal prefilter.
- Aho-Corasick (`libka_ac`) backing for `@pm` / `@pmFromFile`.
- Hot-path work reduced: per-request caches, transform-chain caching, a
  precompiled per-rule resolver, and keeping file-upload bodies out of ARGS
  scope. The native scanners ship in the image and fall back to pure Lua if
  absent.

### Notes

- `protocol_enforcement` (CRS 920) ships disabled by default: nginx and Karna's
  always-on gates already enforce request well-formedness.
- `ignore_from_local_ips` defaults to `false`: loopback / RFC1918 source IPs are
  inspected by default (set it to `true` to bypass trusted internal ranges).
- The PL1 OWASP CRS regression suite passes at 100%.

[Unreleased]: https://github.com/sicuranext/karna/compare/v1.9.1...HEAD
[1.9.1]: https://github.com/sicuranext/karna/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/sicuranext/karna/compare/v1.8.2...v1.9.0
[1.8.2]: https://github.com/sicuranext/karna/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/sicuranext/karna/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/sicuranext/karna/compare/v1.7.4...v1.8.0
[1.7.4]: https://github.com/sicuranext/karna/compare/v1.7.3...v1.7.4
[1.7.3]: https://github.com/sicuranext/karna/compare/v1.7.2...v1.7.3
[1.7.2]: https://github.com/sicuranext/karna/compare/v1.7.1...v1.7.2
[1.7.1]: https://github.com/sicuranext/karna/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/sicuranext/karna/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/sicuranext/karna/compare/v1.5.10...v1.6.0
[1.5.8]: https://github.com/sicuranext/karna/compare/v1.5.7...v1.5.8
[1.5.7]: https://github.com/sicuranext/karna/compare/v1.5.6...v1.5.7
[1.5.6]: https://github.com/sicuranext/karna/compare/v1.5.5...v1.5.6
[1.5.5]: https://github.com/sicuranext/karna/compare/v1.5.4...v1.5.5
[1.5.4]: https://github.com/sicuranext/karna/compare/v1.5.3...v1.5.4
[1.5.3]: https://github.com/sicuranext/karna/compare/v1.5.2...v1.5.3
[1.5.2]: https://github.com/sicuranext/karna/compare/v1.5.1...v1.5.2
[1.5.1]: https://github.com/sicuranext/karna/compare/v1.5.0...v1.5.1
[1.1.5]: https://github.com/sicuranext/karna/compare/v1.1.4...v1.1.5
[1.1.4]: https://github.com/sicuranext/karna/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/sicuranext/karna/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/sicuranext/karna/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/sicuranext/karna/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/sicuranext/karna/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/sicuranext/karna/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/sicuranext/karna/releases/tag/v1.0.0
