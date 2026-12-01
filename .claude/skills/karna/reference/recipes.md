# Karna recipes

Concrete tasks. Each assumes Karna is already attached to a service (see
`deploy.md`). Add rules as JSON strings to the plugin's `rules_request` array —
every custom rule goes there regardless of phase; the engine runs each in the
phase named by its `phase` field (`access` or `header_filter`). Config-level
overrides tune the CRS pack.

Combining several rules in one phase? Order matters, and you don't need to read
the engine to know how: within a phase the engine runs the rules in array order,
the first rule with a *terminal* action (`fixed_response` / `fix_matched_parts` /
`rate_limit`) wins and stops the phase, while *non-terminal* actions
(`redis_incr_key` / `set_variable` / `redis_set`) apply their effect and let
evaluation continue. So put the most general terminal check (e.g. "block if
already banned") first, and keep counters/side-effects on non-terminal rules.
Full detail in `rules.md` → "Evaluation order".

## Turn on blocking (after tuning)
Only after the audit log is clean in detection-only:
```sh
curl -X PATCH http://localhost:8001/plugins/<plugin_id> \
  -d config.engine_blocking_mode=true
```
Then re-send a known-bad request and confirm the 403.

## Block a specific attack on one parameter
```json
{ "id": "blk-sqli-q", "phase": "access",
  "conditions": [ { "op": "libinjection_sqli", "value": "", "transform": ["urlDecodeUni"],
                    "variables": ["request.arg.value:q"] } ],
  "action": { "fixed_response": { "status_code": 403, "body": "Forbidden\r\n" } },
  "message": "SQLi in q", "tags": ["attack-sqli"] }
```

## Sanitize instead of block (false-positive killer)
Strip dangerous characters in place and let the request through:
```json
{ "id": "san-name", "phase": "access", "log": true,
  "conditions": [ { "op": "rx", "transform": [], "value": "[<>\"'&;]",
                    "variables": ["request.arg.value:name"] } ],
  "action": { "fix_matched_parts": { "remove_chars_pattern": "[<>\"'&;]" } },
  "tags": ["sanitize"] }
```

## Rate-limit an endpoint
Needs Redis (`redis_host`/`redis_port`). Caps per source IP. Keep `"log": true`
(local rules don't log unless asked) so the throttled 429s show up in the audit
log:
```json
{ "id": "rl-login", "phase": "access", "log": true,
  "conditions": [ { "op": "beginsWith", "value": "/api/login", "transform": [],
                    "variables": ["request.raw_path"] } ],
  "action": { "rate_limit": { "key": "%{remote_addr}", "limit": 5, "window_seconds": 60,
              "response": { "status_code": 429, "body": "Too many attempts.\r\n" } } },
  "tags": ["ratelimit"] }
```

## Distributed auto-ban (write + inspect, cluster-wide)
Needs Redis and `redis_inspect_enabled=true`. One rule bans the source on an attack;
a second blocks every request from a banned IP, on every node. Ban write is
fire-and-forget; the read fails open (`redis_on_error=skip`) if Redis is down.
```json
{ "id": "ban-on-sqli", "phase": "access",
  "conditions": [ { "op": "libinjection_sqli", "value": "", "transform": ["urlDecodeUni"],
                    "variables": ["request.arg.value"] } ],
  "action": { "redis_set": { "key": "ban:%{remote_addr}", "value": "1", "expire": 600 },
              "fixed_response": { "status_code": 403, "body": "Forbidden\r\n" } },
  "message": "SQLi — ban 10 min", "tags": ["attack-sqli"] }
```
```json
{ "id": "block-banned", "phase": "access",
  "conditions": [ { "op": "isSet", "value": "", "variables": ["redis.ban:%{remote_addr}"] } ],
  "action": { "fixed_response": { "status_code": 403, "body": "Forbidden\r\n" } },
  "message": "source is banned", "tags": ["banlist"] }
```

## Rate-limit / ban on repeated failed attempts (detected in the response)
A failed login or failed auth looks legitimate in the request — a well-formed
POST with credentials — so you cannot key on the request alone. Detect the
failure in the *response*, count it per source in Redis, then block on the next
request once the count crosses a threshold. This is the generic "lock out an IP
after N bad logins" pattern and works for any endpoint with a distinct failure
response.

Needs Redis and `redis_inspect_enabled=true` (the threshold read is off by
default). `redis_incr_key` needs both `key` and `expire`; the TTL is set on the
first failure and not refreshed, so the counter is a fixed window that resets
`expire` seconds after the first failure (a key ever found without a TTL is
re-armed, so a counter cannot get stuck above the threshold). Key the counter
on request-context macros only — the writer and the `redis.<key>` reader must
derive the same string. The terminal block only fires in
blocking mode.

Count the failures (response phase). Most APIs answer a bad login with 401/403:
```json
{ "id": "authfail-count", "phase": "header_filter",
  "conditions": [ { "op": "beginsWith", "value": "/login", "variables": ["request.raw_path"] },
                  { "op": "eq", "value": "401", "variables": ["response.status"] } ],
  "action": { "redis_incr_key": { "key": "authfail:%{remote_addr}", "expire": 900 } },
  "message": "failed auth", "tags": ["auth", "bruteforce"] }
```
Block once over the threshold (access phase, so a banned source never reaches
the backend):
```json
{ "id": "authfail-block", "phase": "access",
  "conditions": [ { "op": "beginsWith", "value": "/login", "variables": ["request.raw_path"] },
                  { "op": "gt", "value": "5", "variables": ["redis.authfail:%{remote_addr}"] } ],
  "action": { "fixed_response": { "status_code": 429, "body": "Too many failed attempts.\r\n",
              "headers": { "Retry-After": "900" } } },
  "message": "auth brute-force throttled", "tags": ["auth", "bruteforce", "ban"] }
```
The failure signal is app-specific. Some apps never return 401: WordPress
re-renders the login form with 200 on failure and answers success with 302 plus
a `wordpress_logged_in` cookie, so key on a POST that comes back 200 instead —
swap the counting rule's conditions for:
```json
"conditions": [ { "op": "eq", "value": "POST", "variables": ["request.method"] },
                { "op": "beginsWith", "value": "/wp-login.php", "variables": ["request.raw_path"] },
                { "op": "eq", "value": "200", "variables": ["response.status"] } ]
```
For a ban that outlives the counter window, replace the block action with
`redis_set` (`{ "key": "ban:%{remote_addr}", "expire": 3600 }`) on the threshold
and reuse the `block-banned` rule above.

Rule order when you combine these (all in `rules_request`, access phase runs in
array order): put **`block-banned` first** — it's the most general terminal check,
so once an IP is banned it short-circuits the rest and never touches the backend
— then `authfail-block` (the threshold check), then any broad `rate_limit` rule
last. A `rate_limit` on `/login` is terminal and matches every login request, so
if you place it first it stops the phase and the ban rules never run. The
`authfail-count` rule is `header_filter` phase, so it lives in the response pass
and doesn't compete for order with the access rules.

## Reject a revoked credential from a shared set
Needs `redis_inspect_enabled=true`. A sibling plugin (or your auth service) keeps a
Redis SET `revoked_tokens`; this blocks any request whose `Authorization` header is in it:
```json
{ "id": "blk-revoked", "phase": "access",
  "conditions": [ { "op": "redis_sismember", "value": "%{request_headers.authorization}",
                    "variables": ["redis.revoked_tokens"] } ],
  "action": { "fixed_response": { "status_code": 401, "body": "Token revoked\r\n" } },
  "tags": ["auth"] }
```

## Tame a CRS false positive — three escalating options

1. **Sanitize the whole family instead of blocking** (best when the rules are right
   but blocking is too harsh). Config-level:
   ```json
   { "selector": { "tags": ["attack-xss"] },
     "action": { "type": "fix", "remove_chars_pattern": "[<>\"'&;]" } }
   ```
   Put it in `rule_action_overrides`.

2. **Drop one FP-prone target from a rule** (e.g. libinjection firing on
   `User-Agent`). In the rule's `rule_control`:
   ```json
   { "remove_variable_rx": { "name": "request.header.value",
       "rx": ".*(?:[Uu]ser\\-[Aa]gent|[Rr]eferer|[Aa]uthorization).*" } }
   ```

3. **Disable a specific rule for this service** (last resort):
   ```json
   { "selector": { "ids": ["941110"] }, "action": { "type": "passthrough" } }
   ```
   Put it in `rule_action_overrides`. Prefer 1 or 2 — disabling loses coverage.

## Custom-block response (status / body / headers)
For a global block page, set the plugin config fields — they apply to every
block (CRS/local/custom rules AND the always-on validation gates) unless
something more specific was authored:
```json
{ "default_block_response_body": "<html><body><h1>Request blocked</h1></body></html>",
  "default_block_response_headers": { "content-type": "text/html" } }
```
Status codes stay semantic (403 rules/most gates, 405 method, 400 arg-length,
429 rate-limit). For a per-rule/per-tag response instead, use
`rule_response_overrides`. In both cases `body` is a static string served
verbatim — no `%{var}` macros, so request data is never reflected into the
block response:
```json
{ "selector": { "tags": ["attack-sqli"] },
  "response": { "status_code": 451, "body": "Request refused.",
                "headers": { "x-blocked-by": "waf" } } }
```

## Signal a sibling plugin (skip downstream behaviour)
```json
{ "id": "trust-internal", "phase": "access",
  "conditions": [ { "op": "beginsWith", "value": "/internal/", "variables": ["request.raw_path"] } ],
  "action": { "set_variable": { "name": "skip_js_challenge", "value": true, "type": "shared" } },
  "log": false }
```

## Ship one rule pack to every service, from disk (global rules)
The simplest global pack is a file. Put the rules in a JSON array — same format
as `rules_request` — mount it, and point `KARNA_GLOBAL_RULES_PATH` at it
(declare the var in `main-env.conf`, see `deploy.md`):
```sh
docker run ... \
    -e KARNA_GLOBAL_RULES_PATH=/etc/kong/karna/global-rules.d \
    -v ./global-rules.d:/etc/kong/karna/global-rules.d:ro \
    karna:latest
# ./global-rules.d/00-exclusions.json   loaded first (filename order)
# ./global-rules.d/10-blocking.json
```
A directory loads every `*.json` in filename order; a single `.json` file works
too. Blocking rules and CRS exclusions can share the pack in any order — the
exclusions (rules with `rule_control` and no `action`) are always evaluated
first. The pack is read once per worker at startup, so an edit needs
`kong reload` or a container restart; each worker logs a `notice` line with the
counts and a `sha256:` fingerprint, which is how you verify every node runs the
same pack. A rule the engine cannot evaluate is dropped with its id and the
reason (`@pmFromFile` is not supported here); a file that does not decode is
skipped and the rest still load, so a typo never takes a node down.

## Ship one rule pack to every service, hot (global rules via Redis)
Same pack, delivered over Redis when you need to change it on a running fleet
without touching the nodes. One-time setup: `openssl rand -hex 32`, put the key
on the Kong nodes as `KARNA_GLOBAL_RULES_HMAC_KEY` together with
`KARNA_REDIS_URL=redis://…` (declare both in `main-env.conf` — see `deploy.md`),
restart Kong once. Then, from wherever the rule files live:
```sh
export KARNA_GLOBAL_RULES_HMAC_KEY=...        # same key as the nodes, via env — never argv
./scripts/karna-rules.py --type global-rules \
    --redis redis://localhost:6379/0 \
    --json global_rules.json --seclang global_rules.conf --dry-run   # preview
# repeat without --dry-run to publish; workers apply within ~30s (KARNA_GLOBAL_RULES_POLL)
```
`--json` takes the same rule array as `--type rules`; `--seclang` a raw
`.conf`. Omitting one preserves the published payload for that format.
`--show` inspects what is live (version, counts, signature status); `--pull`
writes the published payloads back to local files — the recovery path when the
authoring files are lost, since Redis holds the only live copy.
Tampered/unsigned packs are rejected when the key is set (workers keep the last
good pack and log an error per poll); `DEL karna:global_rules` in Redis is the
explicit kill switch. Global rules run before local rules on every service —
there is no per-service opt-out, so tag them (e.g. `"tags": ["global-pack"]`)
and use per-service `rule_action_overrides` (`passthrough`) for exceptions.
With both sources configured, disk wins: it is evaluated first, and a rule id
already provided by the disk pack is discarded when Redis sends it again (logged,
naming both sides). So the hot channel can add rules but cannot quietly replace
a rule you deployed on disk.

## Run the CRS regression locally (do this after any rule/engine change)
```sh
# bring up the dev stack (Postgres + echo + live plugin reload)
docker compose -f docker/docker-compose.dev.yml up -d --build
# fetch the CRS test YAMLs and configure Kong at PL1
cd crs-regression-test && ./fetch-tests.sh && PARANOIA=1 ./configure-kong.sh
# run; compare the pass count to the prior baseline
python3 start.py --testfile tests/ | tee regression.log
grep -E 'Passed tests:' regression.log
```
A drop in the pass count is a regression — investigate before shipping.

## TLS fingerprint and connection id (five patterns)
`tls.fingerprint` is `karna-tls-v1`: SHA-256 of the client-offered cipher list
(client order, GREASE `0x?a?a` removed, `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` kept),
present only when `tls.capture_status` is `complete`. Not JA3/JA4. Read real
values from your audit log (`tls.fingerprint.value`) before writing allow/deny
lists; the `<fp-…>` below are placeholders. None of these ships enabled.

1. Deny a known-bad fingerprint (scanner cipher lists):
```json
{ "id": "tls-deny-fp", "phase": "access",
  "conditions": [ { "op": "within", "transform": [], "value": "<fp-scanner-A> <fp-scanner-B>",
                    "variables": ["tls.fingerprint"] } ],
  "action": { "fixed_response": { "status_code": 403, "body": "Forbidden\r\n" } },
  "message": "TLS fingerprint on deny list", "tags": ["tls-fingerprint"] }
```
2. SNI and Host disagree (log first, CDNs/proxies legitimately differ):
```json
{ "id": "tls-sni-host", "phase": "access", "log": true,
  "conditions": [
    { "op": "eq", "value": "true", "transform": [], "variables": ["tls.enabled"] },
    { "op": "rx", "value": "^(.+)$", "transform": ["lowercase"], "variables": ["tls.sni"] },
    { "op": "eq", "value": "%{group:1}", "negated": true, "transform": ["lowercase"], "variables": ["request.host"] } ],
  "action": { "log_only": true }, "message": "SNI does not match Host", "tags": ["tls-sni"] }
```
3. User-Agent says Chrome, TLS stack does not (feed a scoring step, do not block alone: Chrome behind a TLS-inspecting proxy shows the proxy's fingerprint):
```json
{ "id": "tls-ua-mismatch", "phase": "access", "log": true,
  "conditions": [
    { "op": "eq", "value": "complete", "transform": [], "variables": ["tls.capture_status"] },
    { "op": "rx", "value": "Chrome/\\d+", "transform": [], "variables": ["request.header.value:user-agent"] },
    { "op": "within", "negated": true, "transform": [], "value": "<fp-chrome-desktop> <fp-chrome-android> <fp-chrome-ios>",
      "variables": ["tls.fingerprint"] } ],
  "action": { "set_variable": { "type": "shared", "name": "karna_tls_ua_mismatch", "value": "%{tls.fingerprint}" } },
  "message": "Chrome UA with a non-Chrome TLS stack", "tags": ["tls-fingerprint", "bot"] }
```
4. Legacy protocol (or ALPN policy: `{ "op": "eq", "value": "http/1.1", "variables": ["tls.alpn"] }`):
```json
{ "id": "tls-legacy-version", "phase": "access",
  "conditions": [ { "op": "within", "value": "TLSv1 TLSv1.1", "transform": [], "variables": ["tls.protocol"] } ],
  "action": { "fixed_response": { "status_code": 426, "body": "Upgrade Required\r\n" } },
  "message": "Legacy TLS version", "tags": ["tls-policy"] }
```
5. The guard, plus a per-connection throttle (`%{connection.id}` follows the TCP connection, not the IP: NAT-safe):
```json
{ "id": "tls-fp-guarded", "phase": "access",
  "conditions": [
    { "op": "eq", "value": "complete", "transform": [], "variables": ["tls.capture_status"] },
    { "op": "within", "negated": true, "transform": [], "value": "<fp-allowed-app-1> <fp-allowed-app-2>",
      "variables": ["tls.fingerprint"] } ],
  "action": { "rate_limit": { "key": "%{connection.id}", "limit": 30, "window_seconds": 60 } },
  "message": "Unknown TLS client: throttled per connection", "tags": ["tls-fingerprint"] }
```
On `partial` captures `tls.fingerprint` is absent and a negated `within` on an
absent variable does not fire, so rule 5 is safe even without its first
condition; the explicit `capture_status` check documents the intent. On plain
HTTP every `tls.*` except `tls.enabled` / `tls.capture_status` is absent.

## Read the audit log
Default `auditlog_path`: `/usr/local/openresty/nginx/logs`. Karna writes JSON
Lines, one file per worker per minute named
`karna_auditlog_<worker_id>_<YYYYMMDDHHMM>.jsonl` (UTC minute), appending one
record per line. To watch live, tail the newest file, e.g.
`tail -F "$(ls -t karna_auditlog_*.jsonl | head -1)"`. v2 format = one JSON
entry per request with all matches in a `matches` array. `action` values to look
for: `"block"`, `"detect"`, `"sanitized"`, `"rate_limited"`, `"banned"`, `"log"`,
`"allowed"` (a repeated header the header gate let through).

## Debugging "why was this blocked with everything off?"
The always-on gates (allowed methods, path char limits, denied headers,
content-type/charset, arg count) run regardless of `engine_blocking_mode` and the
CRS toggles. Check those config values first. See `configuration.md`.
A 403 with rule id `check_request_headers_allowed` and message `Request header
name duplicated` is a client repeating a header: allow that name with
`request_headers_duplicate_allowed` (whole service) or
`request_headers_duplicate_allowed_overrides` (one path), or with a pre-body rule:

```json
{"id": "1001", "phase": "access", "message": "webhook repeats x-vendor-retry",
 "conditions": [
   {"variables": ["request.method"], "op": "eq", "value": "POST"},
   {"variables": ["request.path"], "op": "rx", "value": "^/webhooks/(status|gather)$"}],
 "rule_control": [{"allow_duplicate_header": {"name": "x-vendor-retry"}}]}
```
Content-Length / Transfer-Encoding / Host can never be allowed; Content-Type /
Authorization only with identical copies. Needs Karna >= 1.9.0.
