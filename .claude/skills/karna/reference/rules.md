# Karna rule reference

A rule is a JSON object placed in the `rules_request` array — every custom rule
goes there regardless of phase, and the engine runs it in the phase named by its
`phase` field. There is no separate response array; the engine dispatches by
phase. A rule fires when **all** its conditions match, then runs its `action`.
Authoritative engine: `kong/plugins/karna/modules/ka_engine.lua`.

## Rule shape

```json
{
  "id": "1234",
  "phase": "access",
  "conditions": [
    { "op": "rx", "transform": ["urlDecodeUni"], "value": "['\"`]+",
      "variables": ["request.arg.value"], "multi_match": false }
  ],
  "action": { "fixed_response": { "status_code": 403, "body": "Forbidden\r\n" } },
  "log": true,
  "message": "Example rule",
  "tags": ["injection"],
  "rule_control": []
}
```

Fields: `id`, `phase`, `conditions[]`, `action`, `message`, `tags[]`, `log`, optional `rule_control[]`.
**Always set `"log": true` on a local rule.** `rules_request` / `custom_secrules` rules are NOT logged when the field is
absent (only a global pack defaults it to true, and only CRS rules are forced to true at load), so a rate-limit rule
without it throttles the client and leaves nothing in the audit log.
Condition fields: `variables[]`, `op`, `value`, `transform[]` (omit/`[]` for none), `negated` (bool), `multi_match` (bool).
Conditions are AND-ed (a chain). Later conditions can read `matched.value` and capture groups `group:0`, `group:1`, …

## JSON Schema
The format is published as JSON Schema draft 2020-12: `docs/schema/karna-rule.schema.json`
(one rule) and `docs/schema/karna-rules.schema.json` (an array — a global pack file or
the Redis `json` payload), served at `https://karna.sicuranext.com/docs/schema/`.
Validate with `python3 scripts/validate-rules.py <file>...` (needs `pip install jsonschema`),
or any draft 2020-12 validator. It rejects unknown fields, unknown operators and
transformations, a missing operator argument, a `set_variable` without `type`, a numeric
`id`, and a ModSecurity variable name; it checks variables on their namespace only, so a
full name that resolves to nothing still passes. Keep the `$defs` blocks in lockstep with
the engine when an operator / transform / action / control is added or renamed.

## Phases
Set a rule's `phase` to one of these. Custom rules run in `access` and
`header_filter` only.
- `access` — before upstream. Inspects method/path/query/headers/cookies/parsed body. Can block, sanitize, modify. Most rules.
- `header_filter` — after upstream responds. Sees the request plus `response.status` / `response.header.*` / `response.set_cookie.*` (resolvable in conditions, not just in `%{}` macros). Use this to react to the response — e.g. count a failed login by its status. Also evaluated on a **sibling-cache hit** (a plugin earlier in the chain served the response from its cache and set `kong.ctx.shared.response_from_cache`; Kong skips Karna's `access` there, so it is the only phase where local rules see such a request): request headers / cookies / `tls.*` / `%{remote_addr}` resolve, the body namespaces resolve empty, Redis actions go through a timer. A request-side counter that must see every asset a client fetches (cached or not) belongs in this phase. Releases before 1.7.0 skipped every rule on a cache hit.
- `body_filter` — response body. Custom rules in this phase are **not currently evaluated** (the handler dispatch is commented out); the phase is used internally for MCP SSE reassembly.
- `mcp_event` — per reassembled SSE event (Karna-native, MCP only); can drop/replace/terminate/inject events.

## Evaluation order
Within a phase the engine runs, in this order: rule controls → CRS exclusion
plugins + `custom_secrules` pass-rules (ctl side effects) → **global rules
exclusions** (disk pack, then Redis pack) → **global rules detection** (disk,
then Redis) → local rules (`rules_request`) → CRS. Within each list rules run in
order. Non-terminal side effects
(`set_variable`, `set_log_fields`, `redis_incr_key`) fire on **every** matching
rule. The first rule whose action is **terminal** (`fixed_response`,
`fix_matched_parts`, `rate_limit`) stops evaluation and wins. So a counter that
must always increment belongs on a non-terminal rule, and a "block if already
banned" check placed first short-circuits the rest.

## Variables (append `:<selector>` to target a named element)
Two surfaces, and they are NOT the same set. Everything below resolves in a
CONDITION. The names under "Macro-only" further down do not: they live in the
inspection table (built in `header_filter`) and work only as `%{...}` macros.
A name with no resolver resolves to nothing: the rule never fires, and with
`isSet` + `negated:true` it fires on every request instead. Karna logs a WARN at
rule load for each such name (`uses condition variable '…', which the engine
does not resolve`) and `scripts/validate-rules.py` rejects it: run it on every
rule you write.

- `request.arg.value` / `.name` — query + parsed body args (canonical "any arg"). Target one: `request.arg.value:<name>` (every occurrence of a repeated name: the 2nd `a` is keyed `a:2` and included).
- `request.query.value` / `.name` — query string only; `request.query.value:<name>` targets one.
- `request.body.urlencode.value:<name>`, `request.body.json.value:<path>`, `request.body.xml.<path>`, `request.body`.
- `request.body.length` (bytes, numeric ops), `request.body.processor` (`JSON`|`XML`|`URLENCODED`|`MULTIPART`, from Content-Type; resolves even with no body — ModSec `REQBODY_PROCESSOR`).
- `request.header.value` (`request.header.value:host`). There is no `request.header.name` condition variable — see Macro-only.
- `request.cookie.value` — values AND names in one map (the resolved map also carries `request.cookie.name:<n>`, so an operator scans both; ModSec `REQUEST_COOKIES` + `REQUEST_COOKIES_NAMES`). One cookie: `request.cookie.value:<name>` (case-insensitive; a JSON cookie resolves to its `request.cookie.json.<name>.*` keys, so it is present; a repeated cookie name resolves to every occurrence, keyed `<name>:2`, …). Names only: `request.cookie.name`, one name: `request.cookie.name:<name>`. These three need Karna >= 1.7.1; on older versions they resolve to nothing in a condition (negated `isSet` always true).
- `request.raw_path` (verbatim path — percent-encoding intact, dot segments intact; match this for traversal/encoding evasion), `request.path` (nginx-normalized: dot segments resolved, percent-decoded except `%2F` — the view the upstream routes on), `request.path_with_query` (verbatim + query string), `request.raw_query` (query string alone, verbatim), `request.basename`, `request.method`.
- `request.line` (`<method> <path?query> HTTP/<ver>`, ModSec `REQUEST_LINE`), `request.http_version` (`HTTP/1.1`, `HTTP/2`).
- `request.file`, `request.body.multipart.filename` (ModSec FILES), `request.body.multipart.name` (FILES_NAMES), `request.body.multipart.file_head` (first 64 bytes of every uploaded file, any field name, duplicates included; magic-byte checks with `rx` on raw bytes, `^` = file start, `\xNN` = one byte, no transforms; one file: `file_head:<name>`; not in ARGS; a `fix_matched_parts` match on it blocks instead; Karna >= 1.8.2), `request.body.multipart.part.<name>` (everything under one part), `request.body.multipart.header.value`.
- `response.status` (string; Karna's OWN terminating responses are seen too, so a rule can count the 429s its own `rate_limit` produced), `response.header.value:<name>` / `.name:<name>`, `response.set_cookie.value` / `.name` (header_filter phase; resolvable in conditions).
- `request.remote_addr` — client IP as seen on the transport (ModSec `REMOTE_ADDR`; same value as the `%{remote_addr}` macro). `request.forwarded_addr` — Kong's forwarded client (`X-Forwarded-For` walked back through Kong's `trusted_ips`, falling back to the peer when the header is absent or the peer is untrusted). Behind a CDN/LB use the second. Pair either with `ipMatch`.
- `matched.value`, `group:<n>` (chain refs).
- `tx:<name>` — one TX variable set earlier by a `setvar` action. `group_rx:<regex>` — every TX variable whose NAME matches the regex (CRS `TX:/pattern/`).
- `count:<variable>` — how many values the variable resolves to, as a number (ModSec `&VAR`). Numeric ops: `count:request.arg.value` + `gt`, `count:request.header.value:x-api-key` + `eq 0` = "header missing". Counts only `request.arg.value|name`, `request.header.value[:<n>]`, `request.cookie.value|name[:<n>]`, `request.body`, `request.body.multipart*`; anything else is always 0 (e.g. `count:request.arg.value:<n>`).
- `redis.<key>` — inspect a Redis key (read-only). Everything after `redis.` is the key name (macros allowed: `%{remote_addr}`, `%{request.method|host|scheme|path}`, `%{request_headers.X}`, `%{connection.id}`, plus the per-client key macros below). The **operator picks the command**: `isSet`→EXISTS (ban/existence check; `negated:true`→absent), `eq`/`rx`/`contains`/`beginsWith`→GET+compare, `gt`/`lt`/`ge`/`le`→GET+numeric, `redis_sismember`→SISMEMBER, `redis_hexists`→HEXISTS. Needs `redis_inspect_enabled`. (Legacy `redis.key:<macro>` GET form is dead — use `redis.<key>`.)
- `mcp.*` (when mcp_enabled).
- `time.*` — when the request arrived, in the service's `time_zone` (default `UTC`, DST included; a global-pack rule uses the receiving service's zone): `time.epoch` (Unix seconds, zone-independent), `time.hour` 0-23, `time.minute` 0-59, `time.minute_of_day` 0-1439 (hour*60+minute, the one for windows), `time.weekday` 1-7 (1 = Monday), `time.day`, `time.month`, `time.date` `YYYY-MM-DD`. No leading zeros. One clock read per request. `value` may be a string or a number. Unknown `time.*` = WARN at load, never matches. Needs Karna >= 1.10.0. See "Time windows" below.
- `connection.id` — pseudonymous per-TCP-connection id (`kc1_<32 hex>`, HMAC of the nginx connection serial + per-worker nonce; same for all keep-alive requests and h2 streams of a connection). Also a macro `%{connection.id}` (e.g. rate_limit key).
- `tls.*` — negotiated TLS, read-only: `tls.enabled` (`true`/`false`) and `tls.capture_status` (`not_tls`|`complete`|`partial`|`error`) always resolve; on TLS also `tls.protocol`, `tls.cipher`, `tls.curve`, `tls.alpn`, `tls.sni`, `tls.session_reused`, `tls.early_data` (booleans as strings), `tls.client_ciphers`, `tls.client_curves` (client-offered lists, colon-separated, client order, GREASE/unknowns as `0xNNNN`). Absent on plain HTTP (isSet false); empty list = `""` (present). Macros `%{tls.sni}` etc. `tls.fingerprint` (64 hex, `karna-tls-v1` = SHA-256 of the client-offered cipher list in client order, GREASE removed, SCSV kept; only when `tls.capture_status` = `complete`) and `tls.fingerprint_version`. It is NOT JA3/JA4; see the karna-tls-v1 section in docs/rules.html for the exact canonical form and five example rules.

### Time windows
06:00 to 06:30 local time (06:30:59 included), with `time_zone: "Europe/Rome"` on the service:
```json
{
  "id": "nightly-import-window",
  "phase": "access",
  "conditions": [
    { "op": "rx", "value": "^/api/import$", "variables": ["request.raw_path"] },
    { "op": "rx", "value": "^ExampleImporter/",
      "variables": ["request.header.value:user-agent"] },
    { "op": "ge", "value": "360", "variables": ["time.minute_of_day"] },
    { "op": "le", "value": "390", "variables": ["time.minute_of_day"] }
  ],
  "action": { "set_variable": { "name": "trusted_job", "value": true, "type": "shared" } },
  "log": false,
  "message": "Import job, only between 06:00 and 06:30"
}
```
A window that crosses midnight needs **two rules** (all conditions of a rule are required): for 23:50-00:10, one with `ge 1430` and one with `le 10`, same action. On DST nights a 02:00-03:00 window happens twice in autumn and never in spring.
Per-local-day counter: `rate_limit` with `"key": "import:%{time.date}"` and `"window_seconds": 86400` (a shorter window restarts the count during the day).

## Macro-only names (NOT usable in conditions)
In the inspection table only, which `handler.lua` builds in `header_filter`.
They resolve as `%{...}` in `set_variable` / `redis_incr_key` from
`header_filter` on, and in `set_log_fields` at log time. Put one of these in a
condition and the rule never fires.
- `geoip.country_code` / `country_name` / `continent_code` / `continent_name`, `asn.id` / `asn.org` — sibling-plugin enrichment off `kong.ctx.shared`; also emitted in the v2 `enrichment` block.
- `request.header.name:<name>` — the header name as the client spelled it.
- `request.header_no_fp.value:<name>` — header values minus the FP-prone ones (User-Agent, Referer, …).
- `request.header.referer.{path,query,scheme,host}` — parsed `Referer` components.
- `request.forwarded_scheme` / `_host` / `_port` / `_path` / `_prefix` — Kong's forwarded view. NOTE the address counterpart `request.forwarded_addr` IS a condition variable.
- `var:<name>` — legacy alias for TX vars; use `tx:<name>` in conditions. `var:paranoia_level` resolves nowhere at all: the PL gate is the rule's own `paranoia_level` field, compared to the plugin config in `loop_rules` before the rule runs (the seclang line that injected that condition is commented out).
- `plugin.<plugin>.<key>` — free-form sibling-plugin values under its own namespace on `kong.ctx.shared`.

## Operators (`op`)
`rx` (regex), `eq`, `ge`/`gt`/`lt`/`le` (numeric, non-numeric fails closed), `beginsWith`/`endsWith`, `contains`, `within` (token list), `isSet`, `pm`/`pmFromFile` (phrase match), `ipMatch` (CIDR list), `libinjection_sqli`/`libinjection_xss`, `validateUrlEncoding`, `validateUtf8Encoding`, `validateByteRange` (`"32-126,9,10,13"`), `unconditionalMatch`, `mcp_method_in`, `mcp_jsonrpc_valid`, `redis_sismember` (value ∈ Redis SET named by the `redis.<key>` var; negatable=not-a-member/allowlist), `redis_hexists` (Redis HASH named by `redis.<key>` has field=value; negatable). The two `redis_*` ops need `redis_inspect_enabled`.
Use `value: ""` for operators that take no argument (`isSet`, `libinjection_*`).
Not implemented (rules skipped with WARN at parse): `@ipMatchFromFile`, `@verifyCC`, `@verifySSN`, `@geoLookup`, `@inspectFile`.

## Negation
Canonical: `"negated": true` (separate boolean, not a `!` prefix). Legacy `"op": "!rx"` still accepted on input; prefer `negated`.
A negated condition fires when the positive fails AND the value is present. Exception: `isSet` + `negated:true` is how you spell "variable absent" and fires on a missing variable.

`isSet` + `negated:true` specifics:
- Does NOT fire on: a target removed by a `ctl:ruleRemoveTargetById`/`ByTag` exclusion (excluded is not missing); an unreadable Redis key; a Redis read with `redis_inspect_enabled` off. For the Redis cases the condition matches only under `redis_on_error: fail_closed`, whichever way the rule is written, so an allowlist rule does not turn a Redis outage into a total outage.
- DOES fire on: a variable name no resolver recognises (typos are not validated, so the rule blocks every request), and a `response.*` variable in an `access`-phase rule. Both are visible on the first request after deploy.
- Refused at load on a rule that also carries `rule_control`: such a rule applies its `ctl:*` side effects when it matches, and keyed on absence it fires on ordinary traffic, disabling detection for every request. Key the exclusion on something the request carries.
- Usable as one link of a chain; several variables in one condition mean "at least one absent".

## Transformations (in `transform`, applied in order; no implicit transforms)
`lowercase`, `urlDecodeUni`(=`urlDecode`), `hexSequenceDecode`, `htmlEntityDecode`, `jsDecode`, `cssDecode`, `escapeSeqDecode`, `base64Decode`(=`base64decode`), `removeNulls`, `removeWhitespace`, `compressWhitespace`, `replaceComments`, `removeCommentsChar`, `normalisePath`(=`normalizePath`), `normalizePathWin`, `cmdLine`, `utf8toUnicode`, `length` (→ number), `sha1`, `hexEncode`.

## Actions (side-effect actions fire even in detection-only; terminal actions block only when engine_blocking_mode is on)
- `fixed_response`: `{ status_code, headers, body }` — standard block.
- `fix_matched_parts`: `{ remove_chars_pattern }` — strip chars from matched targets in place, forward upstream; logs `action:"sanitized"`. **Takes precedence over `fixed_response`.**
- `rate_limit`: `{ key (macro, default %{remote_addr}), limit, window_seconds, response{} }` — Redis fixed-window, 429 + auto Retry-After over limit. Counter increments even in detection-only. Increment + TTL are one atomic server-side script; `window_seconds <= 0` falls back to 60 (an unbounded counter would 429 forever).
- `redis_incr_key`: `{ key (macro), expire }` — increment a Redis key with TTL. `expire` seconds is a fixed window: armed by the increment that created the key, re-armed if the key is ever found without a TTL, not pushed forward by later increments.
- `redis_set` / `redis_sadd` / `redis_del`: write cluster-wide state on a match (auto-ban primitive). Fire-and-forget (sync in `access`, timer-deferred later; never blocks). Keys/values/members are macro-resolved.
  - `redis_set`: `{ key, value (default "1"), expire, nx (default false) }` → `SET key value [EX expire] [NX]`. `nx: true`: only the write that creates the key lands; later writes leave value and TTL untouched (a "first seen" mark).
  - `redis_sadd`: `{ key, member, expire }` → `SADD key member` [+ `EXPIRE key expire`].
  - `redis_del`: `{ key }` → `DEL key` (manual unban/clear).
  - Close the auto-ban loop: `redis_set ban:%{remote_addr} EX 600` (write) + a rule with `isSet` on `redis.ban:%{remote_addr}` (read) blocks every node.
- `set_variable`: `{ name, value, type }` — `type` required: `shared` → `kong.ctx.shared`, `plugin` → `kong.ctx.plugin`. String values support `%{var}` macros. `value:false` is valid; only `nil` means "absent".
- `set_log_fields`: `[ { name, value } ]` — add fields to the audit log (value supports `%{var}`).
- `log_only`: `true` — record this **non-terminal** match in the audit log as a real match (ModSec `pass,log`). Nothing blocked, nothing rewritten. Lands in `matches[]` (v2) / `messages[]` (v1) with id, message, tags and matched value, labelled `action: "log"`; works in `access` and `header_filter`. Being a real match it **satisfies `auditlog_only_on_match`** — without it a non-terminal rule writes nothing under that setting. Several can fire per request and all are kept (the loop doesn't stop). Opt-in on purpose: collecting every non-terminal match would flood the log with CRS `pass` helper rules, which can't be filtered by `log` (every CRS rule has `log = true`). `log_only` = collected, `log` = written, so `log: false` still suppresses it. `rule_action_overrides` do not reach a `log_only` rule.
Macros, and **the phase they resolve in** (getting this wrong is silent, not an error):
- **Request-context macros resolve in EVERY phase** — `%{remote_addr}`, `%{request.method|host|scheme|path}`, `%{request_headers.X}`, `%{connection.id}`, `%{time.*}`. Read straight off the request. Every macro-accepting field takes these.
- **Per-client key macros** (Redis keys/members/values, `redis.<key>`, `redis_incr_key`, `rate_limit.key` / `ban.key`): `%{request_cookies.<name>}` (one request cookie, works in access, name case-insensitive, first duplicate wins, raw value cut to 256 B), `%{response_set_cookie.<name>}` (one response Set-Cookie value, attributes dropped, last header wins, header_filter on, absent in access), `%{request.query.value:<name>}` (one query-string argument, query ONLY), `%{request.body.urlencode.value:<name>}` (one urlencoded body argument, body ONLY; a JSON/multipart/XML body, no body or `ctl:requestBodyAccess=Off` → absent) — argument names case-insensitive, first occurrence wins, decoded value cut to 256 B, no ARGS-style "either source" macro by design, `%{sha256:<macro>}` (lowercase hex SHA-256 of any key macro, whole value hashed; use it so session ids are not stored in clear). Absent value (missing/empty cookie or argument) → the write is SKIPPED, rate_limit counts nothing, and the `redis.<key>` read matches NEITHER `isSet` nor negated `isSet` (Redis not queried). `%{request_headers.X}` still resolves a missing header to "" (compat); `%{sha256:request_headers.X}` follows the absent rule.
- **Any other rule variable** (`%{request.header.value:host}`, `%{response.status}`, …) comes from the inspection table, built in `header_filter`. Only `set_variable` / `redis_incr_key` (from `header_filter` on) and `set_log_fields` (at log time) can use them; in `access` they stay **literal**. `rate_limit.key`, `redis_set/sadd/del` keys and the `redis.<key>` variable never resolve them.
- The `redis_sismember`/`redis_hexists` needle (condition.value) takes the request-context set minus `%{request_headers.X}`.
- Unresolvable macros stay literal, no error. So **a Redis key written by one rule and read back by another must use only request-context macros** — otherwise the writer resolves it, the reader does not, and the threshold is never crossed.

## Rule controls (`rule_control[]` — modify this/other rules by id or tag)
Per-request (a matching rule applies these to every rule evaluated after it — this is the `ctl:*` surface, and what a global-pack/local exclusion rule uses):
- `remove_rule` `{rule_id}` (range ok: `"920100-920199"`) ← `ctl:ruleRemoveById`.
- `remove_rules_by_tag` `{tag}` ← `ctl:ruleRemoveByTag`. Drops every rule carrying the tag.
- `remove_target_from_rule_by_id` `{rule_id, target}` ← `ctl:ruleRemoveTargetById`. `target` is either **one field** (`request.arg.value:pwd` = `ARGS:pwd`, `request.cookie.value:session` = `REQUEST_COOKIES:session`; name-based, lowercase, and it also strips every key derived from the field: JSON expansion `request.cookie.json.session.*` / `request.query.json:pwd.*`, base64 variant `…_ka_b64_decoded`, indexed duplicates `…:pwd:2`) or a **whole collection** as a bare namespace (`request.cookie.value` = `REQUEST_COOKIES`, `request.cookie.name` = `REQUEST_COOKIES_NAMES`, `request.header.value` = `REQUEST_HEADERS`, `request.arg.value` = `ARGS`, `request.query.value` = `ARGS_GET`): the rule stops inspecting that collection; on a merged variable only the folded part goes (`request.query.value` on an `ARGS` rule removes the query half, keeps body args). Both forms are namespace-gated (a cookie target never touches a header/arg of the same name).
- `remove_target_rule_by_tag` `{tag, name}` ← `ctl:ruleRemoveTargetByTag`. Works on any tag; `name` takes the same two forms as `target` above. `tag: "OWASP_CRS"` is special-cased to mean **all rules** (custom ones included), not just CRS-tagged ones.
- `engine_off: true` ← `ctl:ruleEngine=Off`. Skips all remaining rule evaluation.
- `detection_only: true` ← `ctl:ruleEngine=DetectionOnly`. Rules still match, log, and run side effects; every terminal action is suppressed (`fixed_response`, the `rate_limit` 429, and `fix_matched_parts` sanitising). Audit log reports `engine.mode: "detection"` and `action: "detect"`.
- `body_access_off: true` ← `ctl:requestBodyAccess=Off`. The request body stops being inspected: `request.body`, the parsed body namespaces (json/xml/urlencode/multipart/files) and the body half of `request.arg.value` all resolve empty; query args, path, headers and cookies are unaffected. `request.body.processor` stays set (it comes from Content-Type).
- `engine_on: true` ← `ctl:ruleEngine=On`. Force blocking for the rest of the request, even on a service with `engine_blocking_mode: false` or after an earlier `detection_only`: every terminal action is enforced from here on. Applied BEFORE the carrying rule's own action, so `engine_on` + `fixed_response` on one rule is the virtual-patch shape (blocks on a detection-only service). `engine_off` still wins; between `detection_only` and `engine_on` the last applied wins. Audit log: `action: "block"`, `engine.mode: "blocking"`, `engine.forced_by_rule: "<id>"` (v2); tag `karna/engine-forced-on/<id>` on the message (v1). In SecLang put the ctl on the LAST link of the chain (fires only on a full match).
- `allow_duplicate_header: {"name": "<header>"}` (no SecLang equivalent, JSON only). Lets this request repeat that header past the header gate. Only works on a pre-body control rule (access phase, `rule_control` only, conditions on method / path / headers / cookies / query / client address); any other rule gets a load-time WARN and the control does nothing. Same limits as `request_headers_duplicate_allowed` (never content-length / transfer-encoding / host; content-type / authorization only byte-identical). Audit: `action:"allowed"`, message `... allowed by rule <id>`. Needs Karna >= 1.9.0.
- `audit_request_body: true` ← `ctl:auditLogParts=+C`. Attach the raw request body to the audit record, if one is written. Enrichment, not detection: the rule (no `action`) is not recorded as a match and does not force a write (`auditlog_only_on_match` still applies). v2: `request.body_raw` + `body_encoding` (`utf-8`|`base64`) / `body_truncated` / `body_length`; v1: `transaction.request.body` (ModSecurity part C slot) + same siblings. Clipped at `auditlog_request_body_max_bytes` (16384); nothing attached under `body_access_off`. Logs whatever the client sent — on a login form, credentials. Key it on method + narrow path.
- Controls on a rule that also has a terminal action are applied first, then the action is dispatched against the state they set (ModSecurity order). So `detection_only` + `fixed_response` on ONE rule observes; `engine_on` + `fixed_response` blocks.

**The method / path / content-type charset gates run before any rule control exists**, so no control can switch them off. **The header gate** (denied headers, repeated headers) **and the body gates** (`request_content_type_enforce`, body size limit, body parser, `limit_arg_num`) run after the *pre-body controls pass*: control-only access rules whose conditions never read the body (path, headers, cookies, query — `request.arg.*` counts as body) are evaluated first. Two controls they apply reach a gate: `allow_duplicate_header` lets one repeated header past the header gate (the deny list still applies), and `body_access_off` takes the body out of the body gates; the body is then never parsed or counted for that request (ModSecurity phase 1). This is how an endpoint that legitimately receives a 20 000-field form is excluded: one control-only rule keyed on its path with `body_access_off`, on any channel (`custom_secrules`, global pack, `rules_request`), no `limit_arg_num` change. Nothing else reaches a gate; use the schema knobs for that.

Load-time (applied once at worker start, used by `coreruleset_fix.lua`):
- `remove_variable_from_rule_conditions` `{rule_id, variable_name}`.
- `remove_variable_rx` `{name, rx}` — drop variables whose key matches a regex (libinjection header FPs).
- `remove_target_rule_by_pattern` `{rule_id, pattern}`, `remove_target_tag_by_pattern` `{tag, pattern}`.
- `change_rule_action` `{rule_id, action}`, `change_condition_tfunc` `{rule_id, condition_number, new_tfunc}` (1-based), `change_condition_value` `{rule_id, condition_number, new_value}`.
- `replace_condition` / `remove_condition` / `add_condition` `{rule_id, condition_number, ...}`.

## SecLang option
`custom_secrules` accepts raw `SecRule <vars> "<op>" "<actions>"` strings (only the canonical form; `SecRule*` derivatives skipped). Parsed at worker start into the global pool. `deny` and `block` both map to a 403 `fixed_response`; an explicit `status:NNN` is honoured.

## Global rules (one pack for every service)
Karna is attached per-service; the global rules pack is how one rule set reaches
**all** services with no per-service config. Two independent sources, either or
both:

**Disk** — `KARNA_GLOBAL_RULES_PATH` points at a `.json` file or at a directory
whose `*.json` files load in filename order (prefix them `00-`, `10-` to control
it). Each file is a bare JSON array of rules in the Karna rule format, the same
array `rules_request` and the Redis `json` payload carry; no SecLang here. Read
synchronously once per worker at `init_worker`, so it is live before the first
request and there is no watcher: edits need `kong reload` or a restart. Not
signed — on disk the filesystem is the trust anchor. Each worker logs one
`notice` summary with the path, counts and a `sha256:` fingerprint of the bytes
(use it to check a fleet runs the same pack).

**Redis** — publish a JSON array and/or a SecLang text to the hash
`karna:global_rules` with
`scripts/karna-rules.py --type global-rules --redis <url> --json f.json --seclang f.conf`
(also `--show` to inspect, `--pull` to recover the files, `--dry-run`). Workers
poll the version field (env `KARNA_GLOBAL_RULES_POLL`, default 30s) and hot-swap
the pack. Enable with `KARNA_REDIS_URL`; sign packs with
`KARNA_GLOBAL_RULES_HMAC_KEY` (same key on publisher and nodes — unsigned mode
works but warns loudly). Bad signature / Redis outage → last known good pack
stays; `DEL karna:global_rules` → pack cleared.

**Both configured**: disk is evaluated before Redis, and duplicate rule ids are
first-wins, so Redis can add rules but cannot replace a rule deployed on disk
with one carrying the same id (the discarded copy is logged, naming both sides).
Same rule between two files of a directory: earlier filename wins.

**Blocking rules and exclusions in one pack**: order in the file does not
matter. At load each pack is split — rules with `rule_control` and no `action`
go to a *controls* list evaluated first on the multi-match path (so every
matching exclusion applies its `ctl:*`, in time to affect global detection
rules, local rules and the CRS); everything else goes to *detection* on the
standard first-terminal-wins path with the full action dispatch. A rule with
`rule_control` **plus** a real action stays in detection so it keeps that
dispatch.

Phases: `access`, `header_filter`, `mcp_event` (no `body_filter`).
`@pmFromFile` is not supported on this channel (rule dropped with a warning —
a pack ships no data files). Anything the engine could not evaluate (missing
`id`/`phase`/`conditions`, unsupported op, unevaluated phase) is dropped with
the id and reason; a file that does not decode is skipped and the others still
load. Global rules run before local rules. There is no per-service opt-out —
tag pack rules (e.g. `global-pack`) so per-service `rule_action_overrides` or
`ctl:*` exclusions can tame one rule where needed. Blocking still follows each
service's `engine_blocking_mode`.

See `recipes.md` for end-to-end examples; the public docs at `/docs/rules.html` carry fuller worked examples.
