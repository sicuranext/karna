--[[
    Karna - Engine module
]]--

local _M = {}

_M._VERSION = "0.1"
_M._NAME = "Karna"
_M._ka_dfiles = {}

local ngx                               = ngx
local kong                              = kong
local get_phase                         = ngx.get_phase
local ngx_re_match                      = ngx.re.match

-- safe_re_match wraps ngx.re.match so the rule engine can distinguish three
-- outcomes: match (m, false), no-match (nil, false), engine_error (nil, true).
-- The third bucket triggers when the PCRE backtracking budget set by
-- `lua_regex_match_limit` is exhausted (catastrophic-backtracking pattern,
-- adversarial input). Without this wrapper, ngx.re.match returns `nil, err`
-- on both real no-match (err == nil) and budget exhaustion (err ~= nil), and
-- callers that consume the return value as a boolean would treat a budget
-- failure as a no-match — which is wrong for negation operators (`!rx`,
-- `!isSet`-style logic) where `not m` flips the rule decision and a stuck
-- regex would otherwise spuriously fire the rule.
--
-- Positive operators (`rx`, `grx`) keep "no match" semantics on engine_error:
-- the rule simply doesn't fire when its detection regex blew up. Negation
-- operators check the second return value and bail out without firing,
-- failing closed on detection (skips the rule) rather than open (false
-- positive). Both branches log a single line so the operator regex can be
-- audited.
local function safe_re_match(subject, regex, opts)
    -- PCRE JIT bypasses `lua_regex_match_limit` on the OpenResty builds
    -- shipped with Kong 3.x: a JIT-compiled pattern that catastrophic-
    -- backtracks will spin the worker indefinitely instead of returning
    -- `nil, err`. Strip the `j` flag so the interpretive PCRE path is
    -- used here. We keep the `o` (compile cache) flag — the cache caches
    -- the interpretive compiled regex too. Throughput is lower than JIT
    -- for very long patterns, but correctness wins.
    if opts and opts:find("j", 1, true) then
        opts = opts:gsub("j", "")
    end
    local m, err = ngx_re_match(subject, regex, opts)
    if m ~= nil then
        return m, false
    end
    if err ~= nil then
        kong.log.warn("[karna] regex engine aborted (likely backtracking budget exhausted): " .. tostring(err) .. " | pattern: " .. tostring(regex))
        return nil, true
    end
    return nil, false
end
local ngx_re_gmatch                     = ngx.re.gmatch
local ngx_req_get_body_file             = ngx.req.get_body_file
local ngx_decode_base64                 = ngx.decode_base64

local string_match                      = string.match
local string_gmatch                     = string.gmatch
local table_insert                      = table.insert
local table_remove                      = table.remove
local string_gsub                       = string.gsub
local string_char                       = string.char
local string_lower                      = string.lower
local string_len                        = string.len
local string_find                       = string.find
local string_sub                        = string.sub

-- Escape Lua pattern magic characters in a field NAME before it is spliced
-- into a suffix pattern.
--
-- Argument and target names come from rules and from the application's own
-- parameters, so they routinely contain characters that mean something in a Lua
-- pattern. A hyphen is the dangerous one: in `wc-ajax` the `c-` is read as
-- "zero or more c", so the pattern `:wc-ajax$` does NOT match the key
-- `…:wc-ajax` and DOES match `…:wcajax` — the selector silently resolved the
-- wrong argument, and a `ctl:ruleRemoveTargetById=…;ARGS:g-recaptcha-response`
-- exclusion silently removed nothing. `[` `]` did the same for the
-- `data[wp_autosave][excerpt]` style of WordPress parameter, and `.` matched any
-- character instead of a literal dot (harmless but wider than declared).
--
-- Every place that builds `":" .. name .. "$"` must escape first. Mirrored in
-- ka_compile.lua for the compiled resolvers.
local function escape_lua_pattern(s)
    return (string_gsub(s, "([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1"))
end

-- Remove a ctl exclusion target from a resolved `values` map.
--
-- Historically this was an exact key lookup (`values[target] = nil`),
-- which silently failed for ARGS exclusions. A CRS exclusion plugin emits
-- `ctl:ruleRemoveTargetById=942100;ARGS:pwd`, which the seclang parser maps
-- to the target string `request.arg.value:pwd`. But the body parser stores
-- a urlencoded `pwd` field under the SOURCE-prefixed key
-- `request.body.urlencode.value:pwd` (query args under
-- `request.query.value:pwd`) — there is never a flat `request.arg.value:pwd`
-- key. The RULE side resolves ARGS by SUFFIX (see the `request.arg.value:`
-- branch in __match_rule_conditions: it keeps keys ending in `:<name>` /
-- `.<name>`), so the rule saw the field but the exclusion's exact lookup did
-- not — the exclusion was a no-op and the rule kept firing (false positive
-- on legitimate WordPress logins).
--
-- Three target shapes are accepted, every one of them NAMESPACE-GATED: a
-- target only ever touches the collection it names, so `request.arg.value:pwd`
-- can never silence a `pwd` carried in a header (`request.header.value:pwd`)
-- or a cookie, and a cookie target never strips an argument. That gate is the
-- security boundary of this function.
--
--   * `<ns>:<name>` — one field of one collection (ModSecurity `ARGS:pwd`,
--     `REQUEST_COOKIES:session`). Matches by FIELD NAME with the same suffix
--     test the rule side uses, so exclusion and rule look at exactly the same
--     keys — plus every key the resolver DERIVED from that field: the JSON
--     expansion of its value (`request.cookie.json.<name>.value:<path>`,
--     `request.query.json:<name>.value:<path>`,
--     `request.body.urlencode.json:<name>.value:<path>`), the base64 variant
--     (`…:<name>_ka_b64_decoded`) and the indexed duplicates (`…:<name>:2`).
--     None of those end in `:<name>`, so the suffix match alone left them in
--     place and the rule kept matching on a field the operator had excluded.
--     "Exclude field X" means X in every encoding Karna produced from it.
--     Names are compared lowercase because every resolver lowercases the
--     field name it stores.
--
--   * `<ns>` — a whole collection (ModSecurity
--     `ctl:ruleRemoveTargetById=<id>;REQUEST_COOKIES`). When the variable
--     being resolved IS that collection the map is emptied: the rule no
--     longer inspects it. When the variable FOLDS that collection in — ARGS
--     is query + body, and the cookie value map also carries the cookie
--     names — only the folded keys go (FOLDED_COLLECTIONS below). CRS 4.x
--     itself ships four such directives (942100 / 942450 / 932220 on
--     REQUEST_COOKIES and REQUEST_COOKIES_NAMES) and the WordPress exclusion
--     plugin uses the same idiom; before the collection form existed they
--     all parsed fine and then removed nothing.
--
--   * the exact key — kept as a first step for targets that already coincide
--     with a stored key.
--
-- Called on every per-request removal path (`ids_targets[rule.id]`,
-- `remove_target_from_all_rules`, per-tag targets, load-time
-- `remove_target_name`) so the four never drift apart.

-- Collection form: the sub-collections a merged variable folds into its
-- resolved map, with the keys each one contributed. `prefix` is a plain key
-- prefix ("" = every key); `names` restricts the match to `.name:` keys, the
-- same substring test the rule side uses to select names out of the merged
-- map. Keyed by the variable being resolved, then by the target.
local FOLDED_COLLECTIONS = {
    ["request.arg.value"] = {
        ["request.arg.name"]             = { prefix = "",                        names = true },
        ["request.query.value"]          = { prefix = "request.query." },
        ["request.query.name"]           = { prefix = "request.query.",          names = true },
        ["request.body.urlencode.value"] = { prefix = "request.body.urlencode." },
        ["request.body.urlencode.name"]  = { prefix = "request.body.urlencode.", names = true },
        ["request.body.json.value"]      = { prefix = "request.body.json." },
        ["request.body.json.name"]       = { prefix = "request.body.json.",      names = true },
        ["request.body.multipart.value"] = { prefix = "request.body.multipart." },
        ["request.body.multipart.name"]  = { prefix = "request.body.multipart.", names = true },
    },
    ["request.arg.name"] = {
        ["request.query.name"]           = { prefix = "request.query." },
        ["request.body.urlencode.name"]  = { prefix = "request.body.urlencode." },
        ["request.body.json.name"]       = { prefix = "request.body.json." },
        ["request.body.multipart.name"]  = { prefix = "request.body.multipart." },
    },
    ["request.cookie.value"] = {
        ["request.cookie.name"]          = { prefix = "request.cookie.name:" },
    },
}

-- Per-name form: the key prefixes under which each namespace re-emits a
-- field's value once it has been expanded as JSON, as `{ before, after }`
-- halves around the lowercase field name. Matched as a plain prefix, so no
-- pattern escaping is needed.
local DERIVED_KEY_PREFIXES = {
    ["request.cookie.value"]         = { { "request.cookie.json.", "." } },
    ["request.arg.value"]            = { { "request.query.json:", "." }, { "request.body.urlencode.json:", "." } },
    ["request.arg.name"]             = { { "request.query.json:", "." }, { "request.body.urlencode.json:", "." } },
    ["request.query.value"]          = { { "request.query.json:", "." } },
    ["request.query.name"]           = { { "request.query.json:", "." } },
    ["request.body.urlencode.value"] = { { "request.body.urlencode.json:", "." } },
    ["request.body.urlencode.name"]  = { { "request.body.urlencode.json:", "." } },
}

local function remove_ctl_target(values, target, variable)
    if not values or type(target) ~= "string" then return end

    -- 1) exact key — back-compat for targets that already match a values key
    if values[target] ~= nil then values[target] = nil end

    if type(variable) ~= "string" then return end
    local vcolon = string_find(variable, ":", 1, true)
    local var_ns = vcolon and string_sub(variable, 1, vcolon - 1) or variable

    local colon = string_find(target, ":", 1, true)

    -- 2) collection form — `request.cookie.value`, `request.arg.value`, …
    if not colon then
        if target == var_ns then
            for k in pairs(values) do values[k] = nil end
            return
        end
        local folded = FOLDED_COLLECTIONS[var_ns]
        local entry = folded and folded[target]
        if not entry then return end  -- namespace gate
        local prefix, names_only = entry.prefix, entry.names
        for k in pairs(values) do
            if (prefix == "" or string_find(k, prefix, 1, true) == 1)
               and (not names_only or string_find(k, ".name:", 1, true)) then
                values[k] = nil
            end
        end
        return
    end

    -- 3) per-name form — name-based, namespace-gated
    local t_ns   = string_sub(target, 1, colon - 1)
    local t_name = string_lower(string_sub(target, colon + 1))
    if t_name == "" then return end
    if t_ns ~= var_ns then return end  -- namespace gate

    -- suffix match, identical to the rule-side ARGS expansion, so exclusion
    -- and rule look at EXACTLY the same keys (no bypass, no over-removal);
    -- then the derived shapes (base64 variant, indexed duplicate, JSON
    -- expansion) that the suffix test cannot see.
    local t_esc = escape_lua_pattern(t_name)
    local suffix_dot   = "%." .. t_esc .. "$"
    local suffix_colon = ":" .. t_esc .. "$"
    local b64_dot      = "%." .. t_esc .. "_ka_b64_decoded$"
    local b64_colon    = ":" .. t_esc .. "_ka_b64_decoded$"
    local dup_colon    = ":" .. t_esc .. ":%d+$"
    local derived = DERIVED_KEY_PREFIXES[t_ns]
    local derived_prefixes, derived_dup_patterns
    if derived then
        derived_prefixes, derived_dup_patterns = {}, {}
        for i = 1, #derived do
            derived_prefixes[i] = derived[i][1] .. t_name .. derived[i][2]
            -- the expansion of an indexed duplicate (`request.cookie.json.<n>:2.`)
            derived_dup_patterns[i] = "^" .. escape_lua_pattern(derived[i][1]) .. t_esc
                .. ":%d+" .. escape_lua_pattern(derived[i][2])
        end
    end
    for k in pairs(values) do
        if string_find(k, suffix_dot) or string_find(k, suffix_colon)
           or string_find(k, b64_dot) or string_find(k, b64_colon)
           or string_find(k, dup_colon) then
            values[k] = nil
        elseif derived_prefixes then
            for i = 1, #derived_prefixes do
                if string_find(k, derived_prefixes[i], 1, true) == 1
                   or string_find(k, derived_dup_patterns[i]) then
                    values[k] = nil
                    break
                end
            end
        end
    end
end
-- Exposed for the unit tests (ka-unittest/rule_control_runtime.lua,
-- ka-unittest/wordpress_target_exclusion.lua), which used to carry an inline
-- copy of this function and drifted from it. Not part of the rule API.
_M.__remove_ctl_target = remove_ctl_target

--local request_get_query                 = kong.request.get_query
local request_get_scheme                = kong.request.get_scheme
local request_get_host                  = kong.request.get_host
local request_get_port                  = kong.request.get_port
local request_get_forwarded_scheme      = kong.request.get_forwarded_scheme
local request_get_forwarded_host        = kong.request.get_forwarded_host
local request_get_forwarded_port        = kong.request.get_forwarded_port
local request_get_forwarded_path        = kong.request.get_forwarded_path
local request_get_forwarded_prefix      = kong.request.get_forwarded_prefix
local request_get_http_version          = kong.request.get_http_version
local request_get_method                = kong.request.get_method
local request_get_path                  = kong.request.get_path
local request_get_raw_path              = kong.request.get_raw_path
local request_get_path_with_query       = kong.request.get_path_with_query
local request_get_raw_query             = kong.request.get_raw_query
local request_get_headers               = kong.request.get_headers
local request_get_header                = kong.request.get_header
local request_get_raw_body              = kong.request.get_raw_body

-- Request-body presence. A body exists when Content-Length > 0 OR a
-- Transfer-Encoding header is set: chunked requests carry a body with NO
-- Content-Length, and gating inspection on Content-Length alone let a
-- chunked-encoded body skip the engine entirely (WAF bypass). nginx dechunks
-- the body before the access phase, so request_get_raw_body() still returns it.
local function request_has_body()
    local cl = tonumber(request_get_header("content-length") or "")
    if cl and cl > 0 then return true end
    if request_get_header("transfer-encoding") then return true end
    return false
end

-- The raw request body as the client sent it, read once per request and kept on
-- kong.ctx.plugin.ka_raw_body (`false` = read attempted, no body). Every
-- inspection-side reader goes through here, so the bytes are copied out of the
-- nginx buffer once instead of once per reader, and the log phase — where
-- kong.request.get_raw_body() is not callable — can still attach the body to
-- the audit record (rule control `audit_request_body`). Falls back to the
-- on-disk temp file when nginx buffered the body there (large body, large
-- chunked body with no Content-Length).
--
-- Deliberately NOT invalidated by fix_matched_parts: the sanitiser rewrites
-- what upstream receives, while this is what the client sent — the view the
-- audit log wants. The sanitiser reads the live body itself for that reason.
local function get_raw_request_body()
    local ctx = kong.ctx and kong.ctx.plugin
    if ctx and ctx.ka_raw_body ~= nil then
        return ctx.ka_raw_body or nil
    end
    -- kong.request.get_raw_body() is callable in rewrite and access only. A
    -- request whose body was never read there (a sibling plugin's early exit
    -- skipped the access phase, and a response-phase rule now asks for it) has
    -- no readable body: record the attempt instead of throwing from a phase
    -- that cannot turn an error into a response.
    local phase = get_phase()
    if phase ~= "access" and phase ~= "rewrite" then
        if ctx then ctx.ka_raw_body = false end
        return nil
    end
    local body = request_get_raw_body()
    if not body then
        local body_file = ngx_req_get_body_file()
        if body_file then
            -- (kong.log.debug spelled out: the module-level `debug` alias is
            -- declared further down this file and is not in scope here)
            kong.log.debug("-> Reading request body from file")
            local file = io.open(body_file, "r")
            if file then
                body = file:read("*a")
                file:close()
            end
        end
    end
    if ctx then ctx.ka_raw_body = body or false end
    return body
end

-- ctl:requestBodyAccess=Off, set by a rule control earlier in this request.
-- Read by the three body getters and by the two rule loops.
--
-- The getters fold this into their CACHE KEY rather than clearing the cache: a
-- body-reading rule (or the always-on `check_request_body_parser` gate, when the
-- control comes from a post-body rule) can have parsed the body before the flag
-- flips, so the "raw"/"b64" entries may already be warm. A distinct key means a
-- flag set halfway through a request is still honoured, with no invalidation
-- logic to get wrong. When the control comes from the pre-body pass
-- (handler.lua:access) the flag is set before any getter runs, and the body is
-- never parsed at all.
-- Also true when check_request_body_limit let an oversized octet-stream body
-- through uninspected (ka_body_uninspected): every body getter then resolves
-- empty, exactly as under the control.
local function body_access_off()
    local ctx = kong.ctx and kong.ctx.plugin
    if not ctx then return false end
    if ctx.ka_body_uninspected == true then return true end
    local rc = ctx.rule_controls
    return (rc and rc.body_access_off) == true
end
local function body_cache_key(try_b64)
    if body_access_off() then
        return try_b64 and "b64:nobody" or "raw:nobody"
    end
    return try_b64 and "b64" or "raw"
end

local response_get_headers              = kong.service.response.get_headers
-- The status the CLIENT receives, NOT the upstream's. They agree on a proxied
-- request and differ exactly when a plugin generated the response — Karna's own
-- rate_limit 429, its own blocks — which is the case a rule needs to see. This
-- used to be kong.service.response.get_status, the upstream status, which does
-- not exist on a response Karna produced itself: `response.status` then resolved
-- to the string "nil" and a header_filter rule keyed on it could never match,
-- with nothing logged. The audit log has always reported the client-facing
-- status (ka_utils, both v1 http_code and v2 status), so the record said 429
-- while no rule could see 429.
local response_get_status               = kong.response.get_status
local response_exit                     = kong.response.exit

local body_parser                       = require "kong.plugins.karna.ka_body_parser"
local utils                             = require "kong.plugins.karna.ka_utils"

-- Per-request Redis connection settings (ka_utils.redis_conf), built once from
-- the plugin config and pinned in kong.ctx.plugin so the inspection reads, the
-- write actions and the counters of one request share one table instead of
-- each rebuilding it. A fresh table when there is no request context.
local function get_redis_conf(plugin_conf)
    local ctx = kong.ctx and kong.ctx.plugin
    local rconf = ctx and ctx.karna_redis_conf
    if not rconf then
        rconf = utils:redis_conf(plugin_conf)
        if ctx then ctx.karna_redis_conf = rconf end
    end
    return rconf
end
_M.get_redis_conf = function(self, plugin_conf)
    return get_redis_conf(plugin_conf)
end
local seclang                           = require "kong.plugins.karna.ka_seclang"
local libinjection                      = require "kong.plugins.karna.libinjection"

local ka_rules_crs_fix                  = require "kong.plugins.karna.ka_rules_crs_fix"
local ka_compile                        = require "kong.plugins.karna.ka_compile"
local ka_dup_headers                    = require "kong.plugins.karna.ka_dup_headers"
local ka_ac                             = require "kong.plugins.karna.ka_ac"

-- module-level debug flag for hot-path gating (set in loop_rules from plugin_conf.private_debug)
local private_debug_enabled = false

-- module-level flag: replace Lua @pm/@pmFromFile loops with libka_ac (set in
-- loop_rules from plugin_conf.engine_ac_pm). Aho-Corasick automata are built
-- lazily and cached per keyword-set (race-safe: pure function of a static key,
-- same idempotent-write policy as _ka_dfiles_lower).
local ac_pm_enabled = false
local ka_re2 = require "kong.plugins.karna.ka_re2"
-- engine_re2_match: run the @rx operator's match via RE2 (linear-time, ReDoS-safe
-- by construction) instead of ngx.re/PCRE. Per-pattern RE2 handles are precompiled
-- at init on condition._re2_re; RE2-rejected patterns (lookaround/backref) fall
-- back to ngx.re.match. Set per-request in loop_rules from plugin_conf.
local re2_match_enabled = false
-- The following three engine optimizations are UNCONDITIONAL (no config flag):
-- each is behaviour-identical / detection-neutral, proven by a CRS regression
-- empty-diff (off-vs-on, baseline 2755/2757). Per project policy a sound
-- optimization is not made optional. They were flag-gated only during their
-- A/B validation; the flags were removed once empty-diff passed.
--   * skip body-requiring rules on a bodyless request — a rule whose gating
--     condition is a positive per-value op over body-only variables (multipart
--     / json / xml / urlencoded body, uploaded files) iterates an empty
--     values-table with no body, so it can never match. `_needs_body` is
--     precomputed at init (ka_compile); `has_body` is read once per request
--     from Content-Length (matches the body parser's own gate).
--   * transform-cache hoist — resolve kong.ctx.plugin.ka_tx_cache ONCE per RE2
--     pre-pass / per __match_rule_conditions call and thread it into
--     __apply_transformation, instead of a ctx-__index metamethod per value.
--   * skip multipart-namespace scans on non-multipart bodies — the three
--     full-body pairs() scans only match request.body.multipart.* keys, which
--     the parser emits solely when request_has_multipart(); otherwise they
--     iterate every arg and find nothing.
local _ka_ac_available = ka_ac and ka_ac.available()
_M._ka_ac_cache = {}

local math_floor = math.floor

-- CRS ruleset category code (= file number = floor(rule.id/1000)) -> the
-- coreruleset_rulesets schema switch that enables/disables it per service.
-- Used in loop_rules to skip a whole attack category for a given service.
-- Only request-side attack categories are listed; common-exception files
-- (905/999) and anything we don't load (anomaly/response/init) are absent and
-- therefore never gated.
local CRS_CAT_KEYS = {
    [911] = "method_enforcement",
    [913] = "scanner_detection",
    [920] = "protocol_enforcement",
    [921] = "protocol_attack",
    [922] = "multipart_attack",
    [930] = "lfi",
    [931] = "rfi",
    [932] = "rce",
    [933] = "php",
    [934] = "generic",
    [941] = "xss",
    [942] = "sqli",
    [943] = "session_fixation",
    [944] = "java",
}

-- Build the set of DISABLED category codes for a service from its plugin_conf
-- (coreruleset_rulesets). Returns nil when everything is enabled (the common
-- case) so the per-rule check is a cheap short-circuit. A missing record or a
-- nil sub-field means enabled (fail-open).
local function crs_disabled_categories(plugin_conf)
    local rsets = plugin_conf.coreruleset_rulesets
    if rsets == nil then return nil end
    local disabled
    for cat, key in pairs(CRS_CAT_KEYS) do
        if rsets[key] == false then
            disabled = disabled or {}
            disabled[cat] = true
        end
    end
    return disabled
end

-- Once-per-request "did the body parser route this body as multipart?" memo.
-- This MUST be the exact predicate the parser dispatches on, otherwise the
-- skip below could drop a scan that would have matched. The parser routes to
-- multipart for ANY `multipart` subtype (multipart/form-data, multipart/mixed,
-- multipart/related, …) via utils:request_body_parser_type() == "multipart"
-- (string.match(content_type, "multipart")), and only those produce the
-- request.body.multipart.* keys the gated scans look for. Delegating to that
-- single source of truth makes the gate identical to the dispatch condition,
-- so it can never drift (a hand-rolled "multipart/form-data" substring was the
-- original bug — too narrow on the subtype axis). Memoised on kong.ctx.plugin
-- (false is cached; nil = unset).
local function request_has_multipart()
    local c = kong.ctx.plugin
    local m = c._ka_has_multipart
    if m == nil then
        m = (utils:request_body_parser_type() == "multipart")
        c._ka_has_multipart = m
    end
    return m
end

-- Get-or-build a cached AC automaton for a keyword list. `key` namespaces the
-- cache (F: @pmFromFile / P: @pm); `keywords_fn` produces the list on a miss.
-- Empty/oversized inputs => false (caller falls back to the Lua loop). The
-- cache is bounded so a macro-varying @pm value can't grow it unbounded.
local _ka_ac_cache_count = 0
local function ac_get(key, keywords_fn)
    local cached = _M._ka_ac_cache[key]
    if cached ~= nil then return cached end
    local h = false
    if _ka_ac_cache_count < 1024 then
        local raw = keywords_fn()
        if type(raw) == "table" and #raw > 0 then
            local kws = {}
            for i = 1, #raw do
                local w = raw[i]
                if type(w) == "string" and #w > 0 then kws[#kws + 1] = w end
            end
            if #kws > 0 then
                local built = ka_ac.build(kws)
                if built then h = built end
            end
        end
    end
    _M._ka_ac_cache[key] = h
    _ka_ac_cache_count = _ka_ac_cache_count + 1
    return h
end

local cjson                             = require "cjson"
local cjson_safe                        = require "cjson.safe"
local ka_mcp                            = require "kong.plugins.karna.ka_mcp"
local ka_time                           = require "kong.plugins.karna.ka_time"
-- ka_tls resolves the tls.* / connection.id variables. Required under pcall
-- so the engine stays loadable when the module is absent (unit tests that stub
-- only what they exercise); the stub resolves nothing, i.e. fail-open.
local ka_tls
do
    local ok_tls, mod = pcall(require, "kong.plugins.karna.ka_tls")
    if ok_tls and type(mod) == "table" then
        ka_tls = mod
    else
        ka_tls = { resolve_variable = function() return nil end,
                   populate_inspection_table = function() end }
    end
end
--local httpc                           = require "resty.http"
local ipmatcher                         = require "resty.ipmatcher"
local b64                               = require "ngx.base64"
local md5                               = ngx.md5

--local debug       = function(i) return end
--local inspect     = function(i) return end
local debug     = kong.log.debug
local inspect   = kong.log.inspect

_M.load_rules = function(self)
    local rules = {}
    local rcontrol_rules = {}
    local dfiles = {}

    --[=[

        {
            "id": "local_1",
            "phase": "access",
            "conditions": [{"op": "beginsWith", "transform": [], "value": "/pippo", "variables": ["request.path_with_query"]}],
            "action": {"fixed_response": {"body": "Forbidden", "headers": {"cache-control":"max-age=0, private, no-store, no-cache, must-revalidate", "content-type":"text/plain"}, "status_code": 403}},
            "log": true,
            "message": "Test local service rule",
            "tags": ["local", "test"]
        }

        {
            "id": "local_2",
            "phase": "access",
            "conditions": [{"op": "beginsWith", "transform": [], "value": "/", "variables": ["request.path_with_query"]}],
            "action": {},
            "log": false,
            "rule_control": [
                {
                    "remove_variable_from_rule_conditions": {
                        "rule_id": "local_1",
                        "variable_name": "request.path_with_query"
                    }
                }
            ]
        }

        rules["1234"] = {
            id = "1234",
            phase = "access",
            conditions = {
            {
                multi_match = false,
                op = "rx",
                transform = { "urlDecodeUni" },
                value = "['\"`]+.*['\"`;&|]+",
                variables = { "request.arg.value" }
            },
            {
                multi_match = false,
                op = "ge",
                value = "1",
                variables = { "var:paranoia_level" }
            }
            },
            action = {
                fix_matched_parts = {
                    remove_chars_pattern = "[\"';&|`]*"
                }
            },
            logdata = "",
            message = "",
            rule_control = {},
            tags = {}
        }
        ]=]--

        --[[
        rules["1235"] = {
            id = "1235",
            phase = "access",
            conditions = {
            {
                multi_match = false,
                op = "rx",
                transform = { "urlDecodeUni" },
                value = "[$][^(]*[(].+[)]",
                variables = { "request.arg.value", "request.raw_path", "request.header.value" }
            },
            {
                multi_match = false,
                op = "ge",
                value = "1",
                variables = { "var:paranoia_level" }
            }
            },
            action = {
                fix_matched_parts = {
                    remove_chars_pattern = "[$()]"
                }
            },
            logdata = "",
            message = "",
            rule_control = {},
            tags = {}
        }
        ]]--

        --[[
        rules["1239"] = {
            id = "1239",
            phase = "access",
            conditions = {
                {
                    multi_match = false,
                    op = "beginsWith",
                    transform = { "none" },
                    value = "/",
                    variables = { "request.raw_path" }
                }
            },
            rule_control = {
                {
                    change_rule_action = {
                        rule_id = "933160",
                        action = {
                            fix_matched_parts = {
                                remove_chars_pattern = "[\"';|`()]"
                            }
                        }
                    }
                }
            }
        }
    ]]--

    -- Loading CRS-fix rules (rule controls that patch known false-positive-
    -- prone CRS rules in production deployments).
    for _,rule in pairs(ka_rules_crs_fix.global_fps) do

        -- Sort conditions by estimated cost (simple first)
        if rule.conditions then
            table.sort(rule.conditions, function(a, b)
                -- Put simple equality checks before regex
                --if a.op == "eq" and b.op ~= "eq" then return true end
                --if a.op ~= "eq" and b.op == "eq" then return false end

                -- Put "isSet" checks before matching operations
                if a.op == "isSet" and b.op ~= "isSet" then return true end
                if a.op ~= "isSet" and b.op == "isSet" then return false end

                -- Default order
                return false
            end)
        end

        rules[#rules+1] = rule
    end

    -- Loading CRS rules
    local parsed_rules = {}
    local crs_files_contents = seclang.collect_crs_conf_files()
    table.sort(crs_files_contents)
    for filename,content in pairs(crs_files_contents) do
        parsed_rules = seclang.parse(content)
        kong.log.debug("Parsed " .. tostring(#parsed_rules) .. " rules from CRS file: " .. filename)
        for rule_id,rule in pairs(parsed_rules) do
            kong.log.debug("  -> Rule ID: " .. tostring(rule_id) .. " / Message: " .. tostring(rule.message))
        end
    end

    -- Order the rule pool deterministically by rule id BEFORE
    -- copying into the array-indexed `rules` table that loop_rules
    -- iterates. `parsed_rules` is a `{[rule_id] = rule}` hash, and
    -- `pairs()` on a hash iterates in hash-table order — which in
    -- LuaJIT depends on the per-state hash seed and therefore
    -- *differs across nginx workers*. Without an explicit sort,
    -- two workers ended up with the same 292 rules in completely
    -- different orders, so when an attack payload matched multiple
    -- rules, the first-match-wins `loop_rules` returned a different
    -- "fired" rule on each worker — and in the worst case the
    -- payload reached upstream because the rule that would have
    -- caught it sat past one that didn't match.
    --   Sorting policy: non-numeric IDs first (Karna-native fix
    --   rules like `crs_compat_method_enforcement`, alpha-sorted),
    --   then numeric IDs ascending (CRS 9xxxxx range). Stable
    --   across workers, predictable for operators reading the
    --   audit log.
    local rules_count = 0
    local ordered_ids = {}
    for rule_id in pairs(parsed_rules) do
        ordered_ids[#ordered_ids+1] = rule_id
    end
    table.sort(ordered_ids, function(a, b)
        local an, bn = tonumber(a), tonumber(b)
        if an and bn then return an < bn end
        if an and not bn then return false end
        if bn and not an then return true end
        return tostring(a) < tostring(b)
    end)

    for _, rule_id in ipairs(ordered_ids) do
        local rule = parsed_rules[rule_id]
        rules_count = rules_count + 1
        rule.log = true

        -- Tag the CRS ruleset category (file code = floor(id/1000): 942 = SQLi,
        -- 941 = XSS, 920 = protocol-enforcement, …). Per-service
        -- coreruleset_rulesets switches use this to skip a whole category at
        -- eval time. Only CRS rules (this loop) are tagged — custom/local rules
        -- carry no _crs_cat and are never category-gated.
        local _crs_nid = tonumber(rule.id)
        if _crs_nid then rule._crs_cat = math_floor(_crs_nid / 1000) end

        -- Sort conditions by estimated cost (simple first)
        if rule.conditions then
            table.sort(rule.conditions, function(a, b)
                -- Put "isSet" checks before matching operations
                if a.op == "isSet" and b.op ~= "isSet" then return true end
                if a.op ~= "isSet" and b.op == "isSet" then return false end
                return false
            end)
        end

        rules[#rules+1] = rule
    end
    debug("Rules Count: " .. tostring(rules_count))


    --[[local rules_total_count = 0
    for rule_id,rule in pairs(rules) do
        rules_total_count = rules_total_count + 1
    end
    debug("Rules Total Count: " .. tostring(rules_total_count))]]--

    -- temp disabled
    rules = self:__evaluate_rule_control(rules,rules)

    -- Load CRS dfiles
    table.sort(parsed_rules) -- check if this is needed / if a metadata is needed
    for _,rule in pairs(rules) do
        if rule.conditions then
            for _,condition in pairs(rule.conditions) do
                if condition.op == "pmFromFile" then
                    local dfile = seclang.collect_data_file(seclang.crs_path .. condition.value)
                    dfiles[condition.value] = dfile
                end
            end
        end
    end

    -- Store dfiles in module for access during rule evaluation
    _M._ka_dfiles = dfiles
    -- Invalidate the lowercased-dfile memo so it's rebuilt against the
    -- freshly-loaded data files on the next pmFromFile match.
    _M._ka_dfiles_lower = {}

    -- Compile rules into closures (workstream #2). Stage 1 emits a thin
    -- wrapper that delegates back to __match_rule_conditions_impl, so
    -- behaviour is identical to the table-walk; subsequent stages
    -- specialise the wrapper body in place. compile_rule may return nil
    -- for shapes the compiler can't handle — those rules keep
    -- rule._compiled unset and the engine's table-walk fallback fires.
    local compiled, total = ka_compile.compile_rules(rules, nil)
    debug("+++++++++> Compiled " .. tostring(compiled) .. "/" .. tostring(total) .. " rules into closures")

    debug("+++++++++> Sending " .. tostring(#rules) .. " rules")

    return rules, rcontrol_rules, dfiles
end

_M.__get_values_request_body = function(try_b64)
    if get_phase() == "init_worker" then
        return {}, nil
    end

    -- cache lookup: avoid re-parsing the body on every condition that reads it
    local cache_key = body_cache_key(try_b64)
    if kong.ctx.plugin then
        if not kong.ctx.plugin.body_values_cache then
            kong.ctx.plugin.body_values_cache = {}
        end
        if kong.ctx.plugin.body_values_cache[cache_key] ~= nil then
            return kong.ctx.plugin.body_values_cache[cache_key], nil
        end
    end

    local values = {}
    local result_values = values
    local result_err = nil

    -- ctl:requestBodyAccess=Off — the body exists but is not inspected. Every
    -- body namespace (urlencoded / json / xml / multipart / files) resolves
    -- empty, which also takes the body out of the merged ARGS map below.
    if request_has_body() and not body_access_off() then

        -- get request body (read once per request, see get_raw_request_body)
        local request_body = get_raw_request_body()

        -- parse request body
        if request_body and request_body ~= "" then
            -- Normalise every body parser's output to a flat
            -- `{ [variable_name] = value }` dict. The parsers are inconsistent:
            -- urlencoded already returns flat, multipart / xml return an array
            -- of single-key tables, json returns an array of single-key tables
            -- too. Flatten uniformly here so the caller can iterate with
            -- `for k,v in pairs()` and treat every body shape the same way.
            local function flatten_into(dst, src)
                if type(src) ~= "table" then return end
                for k, v in pairs(src) do
                    if type(k) == "number" and type(v) == "table" then
                        for kk, vv in pairs(v) do
                            dst[kk] = vv
                        end
                    else
                        dst[k] = v
                    end
                end
            end

            -- get request body type
            local request_body_type = utils:request_body_parser_type()

            if request_body_type == "json" then
                local json_flattened, err = body_parser:json("request.body.json", request_body, try_b64)
                if json_flattened then
                    flatten_into(values, json_flattened)
                    result_values = values
                else
                    result_values = nil
                    result_err = err
                end
            elseif request_body_type == "xml" then
                -- Flatten XML the same way the other body types do —
                -- previously the parser was called and its return value
                -- discarded, so rules targeting XML attribute / element
                -- content never saw the data.
                local xml_flattened, xml_err = body_parser:xml("request.body.xml", request_body)
                flatten_into(values, xml_flattened)
                result_values = values
                if xml_err then
                    -- malformed XML: surface to check_request_body_parser so a
                    -- broken-structure body (attack hidden in unparseable XML)
                    -- is blocked rather than slipping through with empty values.
                    result_err = xml_err
                end
            elseif request_body_type == "urlencoded" then
                local urlencoded_flattened = body_parser:urlencoded("request.body.urlencode", request_body, try_b64)
                flatten_into(values, urlencoded_flattened)
                result_values = values
            elseif request_body_type == "multipart" then
                -- Capture the parser rejection (hardening flags in
                -- ka_multipart.lua return `nil, err`). The error is
                -- surfaced via the result_err return so the
                -- check_request_body_parser gate can emit a synthetic
                -- match + optional 403. The (possibly empty) values
                -- table is still flattened so rules that don't depend
                -- on the rejected body see a consistent shape.
                local multipart_flattened, mp_err = body_parser:multipart("request.body.multipart", request_body, try_b64)
                flatten_into(values, multipart_flattened)
                result_values = values
                if mp_err then
                    result_err = mp_err
                end
            elseif request_body_type == "text" then
                -- Content-sniff bodies that arrived without a structured
                -- content-type (header absent, or a non-structured type like
                -- text/plain). A lax upstream may parse a JSON payload
                -- regardless of the declared content-type, so an attacker can
                -- hide a structured-arg attack behind text/plain (or no
                -- content-type at all) to skip ARGS inspection — a WAF bypass
                -- of the same shape as the content-type case-sensitivity one.
                -- If the raw body is well-formed JSON, fold it into ARGS
                -- exactly like the json content-type path does. urlencoded is
                -- intentionally NOT sniffed: the `a=b&c=d` shape is too weak a
                -- signal and would fold arbitrary prose into ARGS.
                local first = string_match(request_body, "^%s*(.)")
                if first == "{" or first == "[" then
                    local json_flattened = body_parser:json("request.body.json", request_body, try_b64)
                    if json_flattened then
                        flatten_into(values, json_flattened)
                        result_values = values
                    end
                end
            end
        end
    end

    -- store in cache (including empty results, to avoid re-parsing on subsequent calls)
    if kong.ctx.plugin and result_values ~= nil then
        kong.ctx.plugin.body_values_cache[cache_key] = result_values
    end

    return result_values, result_err
end
-- Scalar body variables — request.body (raw bytes), request.body.length,
-- request.body.processor. Kept separate from __get_values_request_body so
-- that callers feeding the ARGS namespace (which by ModSec semantics only
-- contains parsed args, not the raw body) don't accidentally pick the raw
-- body up as a synthetic ARG. Cached per-request like the structured
-- getter.
_M.__get_values_request_body_scalars = function()
    if get_phase() == "init_worker" then
        return {}
    end

    -- Keyed like the other two body getters so ctl:requestBodyAccess=Off gets its
    -- own entry rather than reading back a warm one that still carries the body.
    local scalars_key = body_cache_key(false)
    if kong.ctx.plugin then
        if not kong.ctx.plugin.body_scalars_cache then
            kong.ctx.plugin.body_scalars_cache = {}
        end
        if kong.ctx.plugin.body_scalars_cache[scalars_key] ~= nil then
            return kong.ctx.plugin.body_scalars_cache[scalars_key]
        end
    end

    local values = {}
    -- ModSec selects REQBODY_PROCESSOR from the Content-Type header
    -- before the body is parsed, so the variable is set even when the
    -- body is empty. CRS rule 920539 (and any future helper) relies on
    -- that to disable an attack rule for the chosen processor without
    -- caring whether the request actually carried a body. Mirror that:
    -- emit `request.body.processor` whenever a recognised CT is
    -- present, independent of body length. `request.body.length` is
    -- still derived from the actual bytes.
    do
        local content_type = kong.request.get_header("content-type")
        if content_type then
            local proc_type = utils:request_body_parser_type()
            -- ModSec's REQBODY_PROCESSOR exposes the processor as an
            -- uppercase token (URLENCODED / MULTIPART / XML / JSON / …).
            -- CRS rules (e.g. 920539's `@streq JSON`, 901's
            -- `!@rx (?:URLENCODED|MULTIPART|…)`) compare
            -- case-sensitively. Karna's internal type tag stays
            -- lowercase everywhere else. "text" is the default fallback
            -- shape Karna uses for unrecognised CTs; only surface it
            -- when CT is actually present (above) so unset stays unset.
            if proc_type then
                values["request.body.processor"] = proc_type:upper()
            end
        end
    end
    -- `request.body.processor` above stays populated under
    -- ctl:requestBodyAccess=Off — it is derived from Content-Type, not from the
    -- bytes, and CRS helper rules key ctl gates off it. The raw body and its
    -- length are what the control suppresses.
    if request_has_body() and not body_access_off() then
        local request_body = get_raw_request_body()
        if request_body and request_body ~= "" then
            local request_body_type = utils:request_body_parser_type()
            -- ModSecurity semantics: REQUEST_BODY (raw) is populated only when
            -- the body was NOT consumed by a structured parser. For
            -- urlencoded and unparsed text, REQUEST_BODY is the raw body. For
            -- multipart / XML / JSON, the structured XML:/*, ARGS,
            -- MULTIPART_* variables carry the content and REQUEST_BODY is
            -- left empty. Mirroring that here avoids broad regex / pmFromFile
            -- targets accidentally matching the raw wire bytes of an XML or
            -- multipart payload when the rule author expected only structured
            -- inspection. request.body.length is metadata.
            if request_body_type == "urlencoded" or request_body_type == "text" then
                values["request.body"] = request_body
            end
            values["request.body.length"] = tostring(#request_body)
        end
    end

    if kong.ctx.plugin then
        kong.ctx.plugin.body_scalars_cache[scalars_key] = values
    end
    return values
end

_M.__get_values_request_query_value = function(try_b64)
    -- skip if phase init_worker
    if get_phase() == "init_worker" then
        return {}, nil
    end

    -- Per-request cache. CRS bundles ~100 rules whose variables list
    -- includes ARGS_GET / ARGS_GET_NAMES — without caching, every rule
    -- iteration was re-parsing the query string fresh, which on
    -- random-fields traffic with a couple dozen args meant
    -- urldecoding the same payload ~100× per request. The cache holds
    -- a `{ [variable] = value }` dict keyed by the cache index
    -- (`b64` vs `raw`).
    local cache_key = try_b64 and "b64" or "raw"
    if kong.ctx.plugin then
        if not kong.ctx.plugin.query_values_cache then
            kong.ctx.plugin.query_values_cache = {}
        end
        if kong.ctx.plugin.query_values_cache[cache_key] ~= nil then
            return kong.ctx.plugin.query_values_cache[cache_key], nil
        end
    end

    local values, err = body_parser:urlencoded("request.query", request_get_raw_query(), try_b64)
    if err then
        return nil, err
    end

    -- Phantom-query / path-confusion defence (CVE-2024-1019 class). A backend
    -- may treat an encoded `?` (%3f) in the path as a real query separator, or
    -- parse `;key=value` path parameters (matrix params, jsessionid-style),
    -- so an attacker can hide a payload in the path that Kong never split into
    -- the query string — and the ARGS-targeted rules (libinjection SQLi/XSS,
    -- …) never see it. Surface that hidden material as extra query values so it
    -- is inspected too. Additive: nothing is removed from existing inspection,
    -- and each fragment is added whole (one value) so libinjection scans the
    -- full payload even when it isn't shaped like key=value.
    local raw_path = request_get_raw_path()
    if raw_path then
        local fragments = {}
        -- everything after the first encoded `?` (%3f / %3F)
        local after_q = string_match(raw_path, "%%3[fF](.+)$")
        if after_q then
            fragments[#fragments + 1] = after_q
        end
        -- each `;<segment>` path parameter
        for seg in string_gmatch(raw_path, ";([^;/?]+)") do
            fragments[#fragments + 1] = seg
        end
        for i = 1, #fragments do
            local ok, decoded = pcall(ngx.unescape_uri, fragments[i])
            if ok and decoded and decoded ~= "" then
                values["request.query.value:__ka_path_confusion_" .. i] = decoded
            end
        end
    end

    if kong.ctx.plugin then
        kong.ctx.plugin.query_values_cache[cache_key] = values
    end
    return values, nil
end
_M.__get_values_request_args = function (self, try_b64, rule_control)
    if get_phase() == "init_worker" then
        return {}, nil
    end

    -- Two-tier per-request cache. The merged BASE map (query + body,
    -- minus XML-when-body-is-xml) is identical across every rule
    -- that doesn't carry a `rule_control.ignore_variables` directive
    -- — i.e. the vast majority of CRS rules. Without this cache the
    -- merge ran ~50 times per request on a 5-arg GET, which dropped
    -- bench scenario 02 (random-fields) from 460 RPS to 39 RPS. The
    -- few rules that DO set ignore_variables get the filtering
    -- branch on top of the cached base, which is still cheaper than
    -- rebuilding from scratch.
    local has_ignore = (rule_control and rule_control.ignore_variables) and true or false
    -- body_cache_key so a request flipped to ctl:requestBodyAccessOff gets its own
    -- merged map (query only) instead of reading back one that still has the body
    -- args folded in.
    local cache_key = body_cache_key(try_b64)
    if kong.ctx.plugin then
        if not kong.ctx.plugin.args_values_cache then
            kong.ctx.plugin.args_values_cache = {}
        end
        if not has_ignore and kong.ctx.plugin.args_values_cache[cache_key] ~= nil then
            return kong.ctx.plugin.args_values_cache[cache_key], nil
        end
    end

    local values = {}

    local query_values, err = self.__get_values_request_query_value(try_b64)
    if err then
        return nil, err
    end

    local body_values, err = self.__get_values_request_body(try_b64)
    if err then
        return nil, err
    end

    -- merge query_values and body_values
    if query_values then
        for k,v in pairs(query_values) do
            if not values[k] then
                if has_ignore then
                    if rule_control.ignore_variables["request.query.value"] then
                        if rule_control.ignore_variables["request.query.value"][k] then
                            goto continue
                        end
                    end
                end
                values[k] = v
            end
            ::continue::
        end
    end
    -- ModSec-compat ARGS scope: ARGS / ARGS_NAMES variables refer to
    -- parameter-style key/value pairs (query string + urlencoded body
    -- + multipart parts). They specifically do NOT include XML element
    -- names / attribute names / element values — those live in their
    -- own XML:/* and XML://@* variables. JSON keys/values map onto
    -- ARGS in ModSec (the JSON processor synthesises ARGS entries),
    -- so json.* is kept in scope here.
    --
    -- Without this filter, Karna previously folded `request.body.xml.*`
    -- entries (incl. element names) into ARGS, causing CRS rules whose
    -- ARGS-targeted regex incidentally matched an XML element name
    -- to fire on benign XML payloads — a 944120-class false positive
    -- that the regression suite catches with `no_expect_ids`.
    local body_type = utils:request_body_parser_type()
    local skip_body_for_args = (body_type == "xml")
    if body_values and not skip_body_for_args then
        for k,v in pairs(body_values) do
            -- Multipart file-upload bodies are emitted under
            -- `.file_content:` (see ka_body_parser). They are NOT
            -- parameters — ModSec keeps file bytes out of ARGS — so
            -- skip them from the merged ARGS map. This both matches
            -- ModSec scope and keeps multi-KB uploads out of every
            -- ARGS-targeted regex. `.file_head:` (the first bytes of each
            -- file) stays out for the same reason.
            --
            -- Anchored on the multipart prefix: an unanchored find also
            -- dropped any OTHER key that merely contained the marker, so an
            -- urlencoded argument named `a.file_content:b` or a JSON key
            -- `{"a":{"file_content:b":…}}` left ARGS uninspected.
            if string_find(k, "request.body.multipart.file_content:", 1, true) == 1
               or string_find(k, "request.body.multipart.file_head:", 1, true) == 1 then
                goto continue
            end
            if not values[k] then
                if has_ignore then
                    if rule_control.ignore_variables["request.body.value"] then
                        if rule_control.ignore_variables["request.body.value"][k] then
                            goto continue
                        end
                    end
                end
                values[k] = v
            end
            ::continue::
        end
    end

    if not has_ignore and kong.ctx.plugin then
        kong.ctx.plugin.args_values_cache[cache_key] = values
    end

    return values, nil
end
_M.__get_values_request_raw_path = function()
    if get_phase() == "init_worker" then
        return {}, nil
    end

    local values = {}

    local raw_path = request_get_raw_path()
    if raw_path then
        values["request.raw_path"] = raw_path
    end

    return values, nil
end
_M.__get_values_basename = function()
    if get_phase() == "init_worker" then
        return {}, nil
    end

    local values = {}

    local raw_path = request_get_raw_path()
    if raw_path then
        local basename = string_match(raw_path, ".*/([^/]*)$")
        if basename then
            values["request.basename"] = basename
        end
    end

    return values, nil
end
-- Client IP, two flavours.
--
-- `request.remote_addr` is the transport peer — the same value ModSec's
-- REMOTE_ADDR carries, the same value the `%{remote_addr}` macro resolves
-- (`__resolve_reqctx_only`) and the same value `ignore_from_local_ips` matches
-- on. Keeping all three on ngx.var.remote_addr means a rule and a rate-limit
-- key never disagree about who the client is.
--
-- `request.forwarded_addr` is Kong's forwarded-IP view: X-Forwarded-For walked
-- back through `trusted_ips`. Behind a CDN or load balancer the peer is the
-- proxy, so an IP allow/deny list has to match on this one instead. It is
-- Karna-native — SecLang has no equivalent variable.
_M.__get_values_remote_addr = function()
    if get_phase() == "init_worker" then
        return {}, nil
    end

    local values = {}

    local remote_addr = ngx.var.remote_addr
    if remote_addr and remote_addr ~= "" then
        values["request.remote_addr"] = remote_addr
    end

    return values, nil
end
_M.__get_values_forwarded_addr = function()
    if get_phase() == "init_worker" then
        return {}, nil
    end

    local values = {}

    -- Kong resolves this from X-Forwarded-For honouring `trusted_ips`; it falls
    -- back to the peer address when the header is absent or the peer is not
    -- trusted, so there is no spoofing surface Kong hasn't already gated.
    local ok, forwarded = pcall(kong.client.get_forwarded_ip)
    if ok and forwarded and forwarded ~= "" then
        values["request.forwarded_addr"] = forwarded
    end

    return values, nil
end
_M.__get_values_request_raw_query = function()
    if get_phase() == "init_worker" then
        return {}, nil
    end

    local values = {}

    local raw_query = request_get_raw_query()
    if raw_query and raw_query ~= "" then
        values["request.raw_query"] = raw_query
    end

    return values, nil
end
_M.__get_values_request_headers_all = function()
    if get_phase() == "init_worker" then
        return {}, nil
    end

    local values = {}
    local headers = request_get_headers()
    for header_name, header_value in pairs(headers) do
        if type(header_value) == "table" then
            header_value = table.concat(header_value, ", ")
        end
        values["request.header.value:" .. header_name] = header_value
    end

    return values, nil
end
_M.__get_values_request_header = function(variable_with_header_name)
    if get_phase() == "init_worker" then
        return {}, nil
    end

    -- request.header.value:<header_name>
    local header_name = string_match(variable_with_header_name, "request%.header%.value%:(.*)")

    local values = {}

    local header_value = request_get_header(header_name)
    if header_value then
        values["request.header.value:" .. header_name] = header_value
    end

    return values, nil
end
-- Cookie resolver. Self-less like the other request getters: call it with a
-- DOT (`engine.__get_values_request_cookie(false)`), never a colon. Two
-- colon-call sites (the compiled `request.cookie.value` resolver in
-- ka_compile.lua and the `count:request.cookie.value` probe) passed the
-- engine table as `try_b64`; a table is truthy, so every JSON cookie was
-- flattened WITH the base64 pass on, regardless of the plugin flag. A JSON
-- consent/preference cookie whose short opaque string values happen to be
-- valid base64 then grew `request.cookie.json.<name>.value:<key>_ka_b64_decoded`
-- entries holding binary garbage, and CRS rules targeting REQUEST_COOKIES
-- matched the garbage (932340 blocking ordinary browsers). `try_b64` is
-- therefore normalised to a strict boolean here as well, so no caller can
-- switch the pass on by accident.
--
-- The rule-matching path passes a literal `false`, exactly as it does for
-- ARGS / query / body (`__get_values_request_args(false, …)` in ka_compile
-- and in the dispatcher): `try_bas64decode_if_possible` does not reach the
-- request-phase resolvers, for any collection, by design — the base64 pass
-- is a parse-time enrichment consumed by the gates and the inspection table.
-- Cookies follow the same convention rather than growing a private switch.
_M.__get_values_request_cookie = function(try_b64)
    if get_phase() == "init_worker" then
        return {}, nil
    end

    -- strict boolean: only `true` turns the base64 pass on (see above)
    try_b64 = (try_b64 == true)

    local values = {}

    local function split(input, delimiter)
        local result = {}
        for match in (input .. delimiter):gmatch("(.-)" .. delimiter) do
            table.insert(result, match)
        end
        return result
    end

    -- use utils:urldecode() to decode the raw_string
    local cookie_header_value = request_get_header("Cookie") or ""
    if cookie_header_value == "" then
        return values, nil
    end

    -- DO NOT %HH DECODE HERE
    --local raw_string = utils:urldecode(cookie_header_value) -- decoding here creates issues with some cookies containing %3D (=) signs
    local raw_string = cookie_header_value
    local key_value_cookies = split(raw_string, ";")

    local unnamed_n = 0

    -- Duplicate cookie names: every occurrence is kept, the first under the
    -- plain `<name>` and each further one under the first free `<name>:<n>`
    -- (the urlencoded / multipart scheme). Only the first used to survive,
    -- so `c=clean; c=<payload>` was never inspected, while a backend that
    -- reads the last duplicate got the payload. A literal name that lands on
    -- a taken suffix (`c:2` after two `c`) is indexed too, never dropped.
    local used_suffixes, dup_counts = {}, {}

    for _,pair in ipairs(key_value_cookies) do
        -- `([^=]+)` needs at least one character, so string_match returns NIL
        -- for an empty segment — and `split` above yields one for every shape a
        -- client can send: a trailing `;` ("a=1;"), a leading one (";a=1"), a
        -- doubled one ("a=1;;b=2"). Calling string_gsub on that nil raised an
        -- unhandled Lua error, and nothing between here and handler.lua:access
        -- pcalls loop_rules, so the proxy answered 500. Any unauthenticated
        -- client could trigger it with one malformed request header, on every
        -- service carrying a rule that resolves cookies (a single CRS rule
        -- targeting REQUEST_COOKIES is enough).
        --
        -- A whitespace-only segment ("a=1; ;b=2", "a=1; ") did not crash but
        -- trimmed down to an empty name and inserted a junk
        -- `request.cookie.name:` / `request.cookie.value:` pair under an empty
        -- selector — a key no rule can address, carried through every
        -- collection scan. Both shapes are skipped: a segment with no name is
        -- not a cookie.
        --
        -- Deliberately NOT rewritten as a split on the first `=`. The pattern
        -- stays byte-identical so every well-formed segment parses exactly as
        -- before (a key-only "foo" stays a name-only cookie, surrounding
        -- whitespace is still trimmed). This is a totality fix, not a re-parse.
        local key,value = string_match(pair, "([^=]+)=?(.*)")
        if not key or not value then
            goto continue
        end

        -- remove trailing and leading whitespaces from cookie name
        key = string_gsub(key, "^%s*(.-)%s*$", "%1")
        if key == "" then
            -- An empty or whitespace-only segment carries nothing: drop it.
            --
            -- `<whitespace>=<value>` is the one empty-name shape that still
            -- carries attacker-controlled BYTES (`[^=]+` matches the leading
            -- whitespace, so the name trims to empty while the value survives).
            -- The old code did surface that value — under the junk empty
            -- selector — and a REQUEST_COOKIES collection scan walked it, so
            -- dropping it here would turn an availability fix into an
            -- inspection gap. Keep it addressable under a synthetic name
            -- instead, exactly as the path-confusion defence surfaces hidden
            -- path material as `request.query.value:__ka_path_confusion_<n>`:
            -- value only (an empty name has nothing to inspect, and inventing a
            -- NAME the client never sent would put it in front of every
            -- REQUEST_COOKIES_NAMES rule), added whole and not re-parsed, so
            -- libinjection and the regex operators still scan it. No browser
            -- emits this shape, so it costs nothing on real traffic.
            if value ~= "" then
                unnamed_n = unnamed_n + 1
                local unnamed_value = "request.cookie.value:__ka_unnamed_cookie_" .. unnamed_n
                if not values[unnamed_value] then
                    values[unnamed_value] = value
                end
            end
            goto continue
        end

        --[[table.insert(values, {
            [prefix .. ".name:"..key:lower()] = key
        })]]--

        local key_lower = key:lower()
        local suffix = key_lower
        if used_suffixes[suffix] then
            local n = dup_counts[key_lower] or 1
            repeat
                n = n + 1
                suffix = key_lower .. ":" .. tostring(n)
            until not used_suffixes[suffix]
            dup_counts[key_lower] = n
        end
        used_suffixes[suffix] = true

        local element_name = "request.cookie.name:" .. suffix
        local element_value = "request.cookie.value:" .. suffix
        if not values[element_name] then
            values[element_name] = key
        end

        -- if value starts with %7B%22 or %7b%22, then urldecode it
        -- since utils:urldecode decodes three times, I'm using ngx.unescape_uri here
        if string_match(value, "^%%7[bB]%%22") then
            value = ngx.unescape_uri(value)
        end

        -- usgin pcall as a "try-catch" alternative
        -- it doesn't need to catch any error, or return any feedback
        --[[if string_match(value, "^[%{%[]") and pcall(cjson.decode,value) then
            local cookie_json_flat = self:json("request.cookie", value, try_base64decode_if_possible)
            for _,vv in pairs(cookie_json_flat) do
                table.insert(values, {
                    [prefix .. ".value:"..key:lower()] = vv
                })
            end
        else
            table.insert(values, {
                [prefix .. ".value:"..key:lower()] = value
            })
        end]]--

        local cookie_val_json_decoded, err = pcall(function()
            -- try to decode cookie value as json
            if string_match(value, "^[%{%[]") then
                local cookie_json_flat, err = body_parser:json("request.cookie.json." .. suffix, value, try_b64)
                if err then
                    kong.log.debug("Error decoding cookie " .. key .. " value as JSON: " .. err)
                    goto notjson
                end
                for k,v in pairs(cookie_json_flat) do
                    local element_value_json = k
                    if not values[element_value_json] then
                        values[element_value_json] = v
                    end
                end
                return
            end

            ::notjson::
            if not values[element_value] then
                values[element_value] = value
            end
        end)

        --[[if not cookie_val_json_decoded then
            if not values[element_value] then
                values[element_value] = value
            end
        end]]--

        ::continue::
    end

    return values, nil
end

-- One cookie, or the cookie NAMES, out of the map the resolver above builds:
--   request.cookie.value:<n>  the plain value key, plus the derived
--                             `request.cookie.json.<n>.*` keys (a JSON cookie
--                             gets only those, never the plain key)
--   request.cookie.name:<n>   the name key (holds the name as sent)
--   request.cookie.name       every name key (REQUEST_COOKIES_NAMES)
-- Names compare lowercase on both sides, as the resolver stores them. A
-- cookie the request does not carry yields an empty table, which the engine
-- reads as absent.
--
-- Before this getter existed only the bare `request.cookie.value` collection
-- had a branch, so every named selector resolved to nothing on every request:
-- a negated `isSet` on a cookie always fired and a positive condition never
-- did. Self-less, call it with a DOT, like the other request getters.
_M.__get_values_request_cookie_selector = function(variable)
    local all = _M.__get_values_request_cookie(false)
    local values = {}
    if type(all) ~= "table" then
        return values, nil
    end

    if variable == "request.cookie.name" then
        for k, v in pairs(all) do
            if string_sub(k, 1, 20) == "request.cookie.name:" then
                values[k] = v
            end
        end
        return values, nil
    end

    local kind, name = string_match(variable, "^request%.cookie%.(%a+):(.+)$")
    if not name or (kind ~= "value" and kind ~= "name") then
        return values, nil
    end
    name = string_lower(name)

    -- The plain key plus every duplicate the resolver indexed as `<name>:<n>`
    -- (and, for values, the JSON expansion of each), so a repeated cookie
    -- cannot hide its second value from a rule written for that name. Same
    -- key set the target-removal applier strips for `request.cookie.value:<n>`.
    local key = "request.cookie." .. kind .. ":" .. name
    local esc = escape_lua_pattern(name)
    local dup_pattern = "^request%.cookie%." .. kind .. ":" .. esc .. ":%d+$"
    local json_prefix = "request.cookie.json." .. name .. "."
    local plen = #json_prefix
    local json_dup_pattern = "^request%.cookie%.json%." .. esc .. ":%d+%."
    for k, v in pairs(all) do
        if k == key or string_find(k, dup_pattern) then
            values[k] = v
        elseif kind == "value"
           and (string_sub(k, 1, plen) == json_prefix or string_find(k, json_dup_pattern)) then
            values[k] = v
        end
    end
    return values, nil
end



-- Apply the side-effects of a matched rule's `rule_control` list onto the
-- per-request `kong.ctx.plugin.rule_controls` store.
--
-- THE single applier. It used to exist in three copies (this one, plus
-- `apply_rule_controls` and an inline block in `evaluate_rules`, both in
-- handler.lua) that had to be kept byte-identical by hand; adding a directive
-- meant editing three places and a miss was a silent no-op on one path. Both
-- handler.lua entry points now delegate here.
--
-- Called from:
--   * loop_rules, when a matched rule is non-terminal, so later iterations in
--     the same pass see the accumulated state
--   * handler.lua:apply_rule_controls (the pass-rule / exclusion path)
--   * handler.lua:evaluate_rules (a terminal rule that also carries controls —
--     applied BEFORE the rule's own terminal action is dispatched, ModSecurity
--     order: ctl:* is non-disruptive and runs first, then the disruptive action
--     is checked against the engine state it just set)
--
-- `rule_id` names the carrying rule; only `engine_on` records it (the audit log
-- says which rule forced blocking). Optional for callers that don't have it.
_M.__apply_rule_controls_inline = function(controls, rule_id)
    if not controls or not kong.ctx.plugin or not kong.ctx.plugin.rule_controls then
        return
    end
    local rc = kong.ctx.plugin.rule_controls
    for _, control in pairs(controls) do
        if control.remove_rule and control.remove_rule.rule_id then
            local id_spec = control.remove_rule.rule_id
            local lo, hi = string.match(id_spec, "^(%d+)%-(%d+)$")
            if lo and hi then
                local lo_n, hi_n = tonumber(lo), tonumber(hi)
                if lo_n and hi_n then
                    for n = lo_n, hi_n do
                        rc.ids[tostring(n)] = { action = "remove" }
                    end
                end
            else
                rc.ids[id_spec] = { action = "remove" }
            end
        end

        if control.remove_target_from_rule_by_id then
            local r = control.remove_target_from_rule_by_id
            if r.rule_id and r.target then
                if not rc.ids_targets[r.rule_id] then
                    rc.ids_targets[r.rule_id] = {}
                end
                table_insert(rc.ids_targets[r.rule_id], r.target)
            end
        end

        if control.remove_target_rule_by_tag and control.remove_target_rule_by_tag.tag then
            local rt = control.remove_target_rule_by_tag
            if rt.tag == "OWASP_CRS" then
                table_insert(rc.remove_target_from_all_rules, rt.name)
            else
                if not rc.tags[rt.tag] then
                    rc.tags[rt.tag] = { action = "remove_target", target = { rt.name } }
                else
                    table_insert(rc.tags[rt.tag].target, rt.name)
                end
                -- Arm the reader in __match_rule_conditions_impl. Without this
                -- flag the tag walk there never runs (it is gated so benign
                -- traffic doesn't pay for it).
                rc._has_tag_targets = true
            end
        end

        -- ctl:ruleRemoveByTag=<tag> — drop every rule carrying <tag> for the rest
        -- of this request. Read by __rule_control_rule_removed, which runs for
        -- every rule of every request, hence the `_has_removed_tags` gate: with
        -- no tag control armed the reader costs one boolean test instead of
        -- walking ~10 tags across ~300 rules.
        if control.remove_rules_by_tag and control.remove_rules_by_tag.tag then
            rc.removed_tags[control.remove_rules_by_tag.tag] = true
            rc._has_removed_tags = true
        end

        -- ctl:ruleEngine=DetectionOnly — keep matching and logging, suppress
        -- every terminal action (fixed_response / rate_limit 429 /
        -- fix_matched_parts). Read by handler.lua:rule_blocking_enabled.
        -- DetectionOnly and On are the two states of one switch: whichever was
        -- applied last wins (ModSecurity semantics), so each clears the other.
        if control.detection_only then
            rc.detection_only = true
            rc.engine_on = false
            rc.engine_forced_by = nil
        end

        -- ctl:ruleEngine=On — force blocking for the rest of this request, even
        -- when the service runs `engine_blocking_mode = false` or an earlier rule
        -- applied DetectionOnly. This is how a virtual patch blocks on a service
        -- that is otherwise only observing. Read by handler.lua:rule_blocking_enabled
        -- and by the audit log (engine.mode / engine.forced_by_rule). Strict
        -- `== true`: a stray truthy string in hand-written JSON must not flip a
        -- detection service into blocking.
        if control.engine_on == true then
            rc.engine_on = true
            rc.detection_only = false
            if rule_id ~= nil then
                rc.engine_forced_by = tostring(rule_id)
            end
        end

        -- ctl:requestBodyAccess=Off — stop inspecting the request body. Read by
        -- the body getters (which fold it into their cache key) and by the two
        -- rule loops (a `_needs_body` rule is skipped outright).
        if control.body_access_off then
            rc.body_access_off = true
        end

        -- ctl:auditLogParts=+C — attach the raw request body to this request's
        -- audit record, if one is written (the control never forces a write and
        -- is not a match: nothing lands in matches[] / messages[]). The bytes
        -- are pinned now, while the request phase can still read them; the log
        -- phase cannot call kong.request.get_raw_body(). Under
        -- ctl:requestBodyAccess=Off nothing is read and nothing is attached,
        -- mirroring ModSecurity where part C is unavailable with body access off.
        if control.audit_request_body == true then
            rc.audit_request_body = true
            if not rc.body_access_off and get_phase() == "access" and request_has_body() then
                get_raw_request_body()
            end
        end

        if control.engine_off then
            rc.engine_off = true
        end

        -- allow_duplicate_header {name} — let this request carry header <name>
        -- more than once past the always-on header gate. Only effective from
        -- the pre-body controls pass, which runs before that gate; applied
        -- later it changes nothing (the gate already ran). The gate still
        -- refuses content-length / transfer-encoding / host and requires
        -- identical copies of content-type / authorization (ka_dup_headers).
        local adh = control.allow_duplicate_header
        if type(adh) == "table" and type(adh.name) == "string" and adh.name ~= "" then
            rc.duplicate_headers_allowed = rc.duplicate_headers_allowed or {}
            rc.duplicate_headers_allowed[string.lower(adh.name)] = rule_id ~= nil and tostring(rule_id) or "unknown"
        end
    end

    -- Off is the stronger state: whatever the order of the directives, a request
    -- that has been switched Off is never also forced On.
    if rc.engine_off and rc.engine_on then
        rc.engine_on = false
        rc.engine_forced_by = nil
    end
end

-- Like `loop_rules`, but returns *every* matching rule rather than
-- stopping at the first one. Intended for `pass`-action rule packs
-- (CRS exclusion plugins, custom_secrules whose action is purely
-- ctl:* / setvar:* side-effects) where multiple rules can legitimately
-- fire on a single request and each contributes its own rule_control
-- to `kong.ctx.plugin.rule_controls`. Caller is expected to walk the
-- returned list and apply controls — `loop_rules` itself never does
-- terminal response handling for this path.
_M.loop_rule_controls_pass = function(self, plugin_conf, raw_rules, phase)
    private_debug_enabled = plugin_conf.private_debug or false
    ac_pm_enabled = (plugin_conf.engine_ac_pm == true) and _ka_ac_available
    re2_match_enabled = (plugin_conf.engine_re2_match == true) and ka_re2.available()

    local matched = {}
    if not raw_rules or #raw_rules == 0 then return matched end

    -- Body presence, resolved once: Content-Length > 0 mirrors the body
    -- parser's gate, so a _needs_body rule skipped here is behaviour-identical
    -- to letting it resolve an empty values-table and bail.
    -- ctl:requestBodyAccess=Off makes the body invisible to rules, so it lands
    -- here too: a body-only rule then cannot fire, and skipping it saves the
    -- resolution instead of walking it to an empty result.
    local has_body = request_has_body() and not body_access_off()

    -- ctl:ruleEngine=Off short-circuit: a previously-applied control
    -- in this same evaluator pass could have flipped this on. Respect
    -- it across rules within the same pack.
    if kong.ctx.plugin and kong.ctx.plugin.rule_controls
       and kong.ctx.plugin.rule_controls.engine_off then
        return matched
    end

    for _, rule in pairs(raw_rules) do
        if kong.ctx.plugin.rule_controls.engine_off then break end
        if not rule._ka_rejected
           and not (rule._needs_body and not has_body)
           and rule.phase == phase then
            local rule_pl = tonumber(rule.paranoia_level) or 1
            local cfg_pl = tonumber(plugin_conf.paranoia_level) or 1
            if rule_pl <= cfg_pl then
                local rule_matched, _ = self:__match_rule_conditions(rule, plugin_conf)
                if rule_matched then
                    table.insert(matched, rule)
                end
            end
        end
    end

    return matched
end

_M.loop_rules = function(self, plugin_conf, raw_rules, phase)
    -- update module-level debug flag from plugin_conf for hot-path gating
    private_debug_enabled = plugin_conf.private_debug or false
    ac_pm_enabled = (plugin_conf.engine_ac_pm == true) and _ka_ac_available
    re2_match_enabled = (plugin_conf.engine_re2_match == true) and ka_re2.available()

    -- ctl:ruleEngine=Off short-circuit. A previously-evaluated rule
    -- (typically from a CRS exclusion plugin like wordpress-rule-exclusions)
    -- set this when its match condition fired, signalling "skip the
    -- entire WAF for this request". Honor it by returning immediately
    -- — no rule fires, no audit log row, request flows through.
    --
    -- `_rc` is also re-read per iteration below: a rule INSIDE this same list
    -- can set engine_off (a `rules_request` exclusion, which gets no
    -- controls/detection split — only the global pack does), and without the
    -- per-iteration check the remaining rules of the list kept evaluating. The
    -- global pack never hit it because its controls run as a separate earlier
    -- pass, so the entry check above catches them; local rules did.
    local _rc = kong.ctx.plugin and kong.ctx.plugin.rule_controls
    if _rc and _rc.engine_off then
        return
    end

    if #raw_rules > 0 then
        if private_debug_enabled then
            kong.log.debug("Looping rules for phase: " .. phase .. " / rule count: " .. tostring(#raw_rules) .. " / nginx worker number: " .. tostring(ngx.worker.id()))
        end

        -- RE2 @rx gate (engine_re2_scan spike — memory karna-re2-spike).
        -- Compute ONCE per request (cached on ctx, reused across rule packs):
        -- a single RE2::Set scan over the distinct transformed request values
        -- yields the set of @rx patterns that could match. Gateable rules whose
        -- gating pattern is absent are skipped below (their cond1 @rx matched
        -- nothing -> cannot fire). Fail-open: scan error / flag off / no gate ->
        -- re2_gate stays nil -> the skip is a no-op and every rule runs the
        -- normal Lua path. Captures/chains/setvar all stay in Lua, in rule-order.
        local re2_gate = nil
        if plugin_conf.engine_re2_scan and self._re2_gate and kong.ctx.plugin then
            if not kong.ctx.plugin._re2_done then
                local ok, m = pcall(self._re2_gate.run, self)
                kong.ctx.plugin._re2_matched = (ok and type(m) == "table") and m or false
                kong.ctx.plugin._re2_done = true
                if not ok and private_debug_enabled then
                    kong.log.debug("[re2] scan failed, falling back to Lua: " .. tostring(m))
                end
            end
            if kong.ctx.plugin._re2_matched then
                re2_gate = self._re2_gate
            end
        end

        -- A rule whose gating condition is a positive per-value op over
        -- body-only variables (multipart / json / xml / urlencoded body,
        -- uploaded files) cannot match when the request carries no body.
        -- Resolve body presence once: Content-Length > 0 mirrors the body
        -- parser's own gate (`__get_values_request_body`), so skipping such a
        -- rule here is behaviour-identical to letting it resolve an empty
        -- values-table and bail (CRS regression empty-diff confirmed).
        -- ctl:requestBodyAccess=Off has the same effect on a body-only rule:
        -- the body getters return empty, so the rule cannot fire either way.
        local has_body = request_has_body() and not body_access_off()

        -- Per-service CRS ruleset-type switches (coreruleset_rulesets): a set of
        -- disabled category codes for THIS service, or nil when all enabled
        -- (then the per-rule check short-circuits). Only CRS rules carry a
        -- _crs_cat, so custom/local rules are never category-gated.
        local crs_disabled = crs_disabled_categories(plugin_conf)

        for _,rule in pairs(raw_rules) do
            -- A rule earlier in THIS list may have just flipped engine_off.
            -- One local-field read per rule; mirrors loop_rule_controls_pass.
            if _rc and _rc.engine_off then break end
            -- Refused at load (see refuses_negated_isset_control in ka_compile).
            if rule._ka_rejected then
                goto continue
            end
            if rule._needs_body and not has_body then
                goto continue
            end
            if crs_disabled and rule._crs_cat and crs_disabled[rule._crs_cat] then
                goto continue
            end
            -- if plugin_conf.private_debug and request header x-karna-test-rule-id is set, filter rule.id for the header value
            -- Helper rules (no `fixed_response` action — i.e. `pass`-action
            -- ctl:/setvar: rules) are ALWAYS allowed through, even when a
            -- target rule id is pinned. Some CRS rules depend on a sibling
            -- helper firing first to set TX variables or call
            -- ctl:ruleRemoveById (e.g. 920539 disables 920540 when the
            -- body processor is JSON). Filtering helpers out alongside
            -- the target leaves the target running in an artificial
            -- context the rule wasn't written for, and the test mis-fires.
            if plugin_conf.private_debug then
                local test_rule_id = kong.request.get_header("x-karna-test-rule-id")
                if test_rule_id then
                    local rule_action = rule.action or {}
                    local is_terminal_rule = rule_action.fixed_response
                                          or rule_action.fix_matched_parts
                                          or rule_action.rate_limit
                                          or rule_action.mcp_event_action
                    if is_terminal_rule and test_rule_id ~= tostring(rule.id) then
                        goto continue
                    elseif test_rule_id == tostring(rule.id) then
                        kong.log.inspect(rule)
                    end
                end
            end

            if rule.phase == phase then
                --kong.log.debug("Checking rule " .. tostring(rule.id) .. " for phase " .. phase)

                -- Paranoia-level gate: skip rules whose declared PL exceeds
                -- the configured ceiling. CRS rules carry an explicit
                -- `paranoia_level` (string, set by seclang from the
                -- `paranoia-level/N` tag). Rules without a declared PL —
                -- e.g. rule controls from coreruleset_fix.global_fps or
                -- user-supplied JSON rules — default to PL1 and always
                -- run. plugin_conf.paranoia_level defaults to 1 per the
                -- schema, so a vanilla deployment loads only PL1 rules.
                local rule_pl = tonumber(rule.paranoia_level) or 1
                local cfg_pl = tonumber(plugin_conf.paranoia_level) or 1
                if rule_pl > cfg_pl then
                    goto continue
                end

                -- RE2 gate skip: this rule's gating @rx (cond1) matched no
                -- request value in the pre-pass scan, so it cannot fire. Only
                -- rules in re2_gate.gate are gateable (positive cond1 @rx, all
                -- vars resolvable, RE2-accepted pattern); all others fall
                -- through to the full Lua evaluation. SOUND: see ka_re2_gate.
                if re2_gate then
                    local sid = re2_gate.gate[tostring(rule.id)]
                    if sid ~= nil and not kong.ctx.plugin._re2_matched[sid] then
                        goto continue
                    end
                end

                local rule_matched, matches = self:__match_rule_conditions(rule, plugin_conf)
                if rule_matched then
                    if private_debug_enabled then
                        kong.log.debug("----> (loop_rules) Rule " .. tostring(rule.id) .. " matched on phase " .. phase)
                        kong.log.inspect(rule)
                        kong.log.inspect(matches)
                    end

                    -- Non-terminal side-effect actions (set_variable,
                    -- set_log_fields, redis_incr_key) fire on every match,
                    -- terminal or not — applied here BEFORE the terminal
                    -- check so a blocking rule can still set a variable /
                    -- log field before it returns.
                    self:apply_action_side_effects(rule, plugin_conf, phase)

                    -- Only terminal actions stop the rule loop. Pass-
                    -- action rules (e.g. CRS 921170, which fires on
                    -- every ARGS name only to setvar a paramcounter
                    -- TX variable for 921180 to consume) must NOT
                    -- short-circuit the rest of the rule pack. The
                    -- side effects of a non-terminal match — setvar
                    -- (already done inside __match_rule_conditions),
                    -- rule_control entries — are applied inline so
                    -- the next iteration sees up-to-date state, then
                    -- iteration resumes. This matches ModSec
                    -- semantics; previously Karna would return early
                    -- on the first pass-action match and the
                    -- attack-detection rules downstream of the
                    -- helper never got a chance to run.
                    local action = rule.action or {}
                    local is_terminal = action.fixed_response
                                     or action.fix_matched_parts
                                     or action.rate_limit
                                     or action.mcp_event_action
                    if is_terminal then
                        return true, rule, matches, nil
                    end

                    -- `log_only`: record this non-terminal match so it reaches the
                    -- audit log as a real entry in `matches[]` (v2) /
                    -- `messages[]` (v1), with its id, message, tags, severity and
                    -- matched parts — the ModSecurity `pass,log` shape. Because
                    -- `loggable_matches` is then non-empty, the rule also SATISFIES
                    -- `auditlog_only_on_match`, so a detection-only rule no longer
                    -- needs the whole service to log every request to be visible.
                    -- `ka_utils.get_auditlog_v2` labels it `action: "log"` — the
                    -- branch it always had for "rule fired without a response
                    -- action" and could never reach.
                    --
                    -- Opt-in on purpose. Collecting EVERY non-terminal match would
                    -- pull in the CRS `pass` helper rules (setvar counters, ctl
                    -- gates, chain scaffolding), and those cannot be filtered out
                    -- by `log` because `load_rules` sets `rule.log = true` on the
                    -- whole CRS pack. One flag per rule keeps the audit log the
                    -- operator's decision.
                    --
                    -- Note: `rule_action_overrides` are applied in
                    -- handler.lua:evaluate_rules on the rule it gets back from
                    -- here, so they do not reach a `log_only` match. Promoting one
                    -- to blocking means editing the rule.
                    if action.log_only == true and kong.ctx.plugin
                       and kong.ctx.plugin.ka_matched_rules then
                        table_insert(kong.ctx.plugin.ka_matched_rules, {
                            rule      = rule,
                            part      = matches,
                            sanitized = false,
                        })
                    end

                    -- non-terminal pass: apply rule_control inline so
                    -- multiple helper rules can contribute to
                    -- kong.ctx.plugin.rule_controls in one pass
                    if rule.rule_control then
                        _M.__apply_rule_controls_inline(rule.rule_control, rule.id)
                    end
                end

                --return true, nil
            end

            ::continue::

        end

    end
end



_M.__match_op_rx = function(variable_name, value_to_match_on, regex, re2_re)
    if variable_name and value_to_match_on then
        local matched_table = {}
        local m
        if re2_match_enabled and re2_re then
            m = ka_re2.re_match(re2_re, value_to_match_on)
        else
            m = safe_re_match(value_to_match_on, regex, "sjo")
        end
        if m then
            matched_table["matched_on"] = variable_name
            -- `matched_value` is the operator-detail field exposed in
            -- audit logs and capped at 100 chars for readability.
            -- `matched_value_full` carries the entire untruncated value
            -- the rule actually saw — chained CRS rules use
            -- `MATCHED_VARS` (mapped to Karna's `matched.value`) to
            -- re-inspect that value with an FP-suppression regex
            -- (e.g. 942440's second condition: "the matched arg looks
            -- like a JWT, so don't fire"). Truncating to 100 chars
            -- breaks JWTs longer than that — the suppression regex
            -- never matches a chopped JWT and the FP suppression
            -- silently regresses. Keep the cap for the log view,
            -- expose the full value for chain semantics.
            matched_table["matched_value"] = string.sub(value_to_match_on, 1, 100)
            matched_table["matched_value_full"] = value_to_match_on
            for i=0,#m do
                matched_table["matched_group_"..i] = m[i]
            end

            return true, matched_table
        end
    end
    return false, nil
end
_M.__match_op_rx_negative = function(variable_name, value_to_match_on, regex, re2_re)
    if variable_name and value_to_match_on then
        local matched_table = {}
        local m, engine_error
        if re2_match_enabled and re2_re then
            -- RE2 is linear/total: no backtracking-abort, so engine_error stays
            -- nil — the fail-closed branch below is simply never taken for RE2.
            m = ka_re2.re_match(re2_re, value_to_match_on)
        else
            m, engine_error = safe_re_match(value_to_match_on, regex, "sjo")
        end
        -- Fail closed on engine error: a pathological regex must not flip
        -- the negation into a spurious match. See safe_re_match docstring.
        if not m and not engine_error then
            matched_table["matched_on"] = variable_name
            matched_table["matched_value"] = string.sub(value_to_match_on, 1, 100)
            return true, matched_table
        end
    end
    return false, nil
end
_M.__match_op_beginswith = function(variable_name, value_to_match_on, string_to_match)
    -- Plain prefix match. The previous implementation built a Lua pattern
    -- `"^" .. string_to_match` and called `string.match`, which broke for
    -- any prefix containing Lua-pattern metacharacters (`-`, `.`, `(`,
    -- `+`, `*`, `?`, `[`, `]`, `^`, `$`, `%`) — e.g. `beginsWith
    -- "/ratelimit-probe"` would silently never match because `-` is a
    -- quantifier. Use `string.find` with the plain flag set and check
    -- the start offset for true prefix semantics. Matches the
    -- escape-and-anchor approach already used by __match_op_endswith.
    if variable_name and value_to_match_on and string_to_match then
        local start_idx = string_find(tostring(value_to_match_on),
                                      tostring(string_to_match),
                                      1, true)
        if start_idx == 1 then
            return true, {
                ["matched_on"]    = variable_name,
                ["matched_value"] = string.sub(tostring(value_to_match_on), 1, 100),
            }
        end
    end
    return false, nil
end
_M.__match_op_isset = function(values)
    for variable_name,orig_value in pairs(values) do
        if variable_name and orig_value then
            local matched_table = {}
            matched_table["matched_on"] = variable_name
            matched_table["matched_value"] = orig_value
            return true, matched_table
        end
    end

    return false, nil
end
_M.__match_op_isset_negative = function(values)
    if #values > 0 then
        return false, nil
    end

    return true, {}
end
_M.__match_op_libinjection_xss = function(variable_name, value_to_match_on)
    local matched_table = {}
    local isxss = libinjection.xss(value_to_match_on)
    if isxss then
        matched_table["matched_on"] = variable_name
        matched_table["matched_value"] = string.sub(value_to_match_on, 1, 100)
        return true, matched_table
    end
    return false, nil
end
_M.__match_op_libinjection_sqli = function(variable_name, value_to_match_on)
    local matched_table = {}
    local issqli = libinjection.sqli(value_to_match_on)
    if issqli then
        matched_table["matched_on"] = variable_name
        matched_table["matched_value"] = string.sub(value_to_match_on, 1, 100)
        return true, matched_table
    end
    return false, nil
end
_M.__match_op_pm = function(variable_name, valute_to_match_on, condition_value)
    -- AC fast path: one linear pass instead of N escaped-substring matches.
    -- @pm is plain phrase match (the escaping makes each keyword literal), so
    -- the AC's case-insensitive substring membership is semantically identical.
    if ac_pm_enabled then
        local h = ac_get("P:" .. condition_value, function()
            local kws = {}
            for w in string_gmatch(condition_value, "%S+") do kws[#kws + 1] = w end
            return kws
        end)
        if h then
            if ka_ac.match_any(h, valute_to_match_on) then
                return true, { ["matched_on"] = variable_name,
                               ["matched_value"] = string.sub(valute_to_match_on, 1, 100) }
            end
            return false, nil
        end
    end
    -- split condition_value_resolved by whitespace
    local condition_values = {}
    for w in string_gmatch(condition_value, "%S+") do
        table_insert(condition_values, w)
    end
    for _,cv in pairs(condition_values) do
        -- prepend % to special characters in condition_value_resolved
        local safe_condition_value = string_gsub(cv, "([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1")
        --debug("Trying to match: "..v:lower().." with "..safe_condition_value:lower())
        if string_match(valute_to_match_on:lower(), safe_condition_value:lower()) then
            local matched_table = {
                ["matched_on"] = variable_name,
                ["matched_value"] = string.sub(valute_to_match_on, 1, 100)
            }
            return true, matched_table
        end
    end
end
-- Lowercased-data-file cache. @pmFromFile is case-insensitive, so we
-- compare a lowercased subject against lowercased patterns. The pattern
-- side is STATIC (the .data file contents), so lowercasing it on every
-- match — for every entry, every value, every request — was burning
-- ~14% of request CPU (jit.p, 2026-05-26). Lowercase each file once and
-- memoise, keyed by the same condition_value the raw dfile uses.
_M._ka_dfiles_lower = {}
_M.__match_op_pmFromFile = function(variable_name, value_to_match_on, condition_value)
    local ka_dfiles = _M._ka_dfiles
    if ka_dfiles and ka_dfiles[condition_value] then
        -- AC fast path: one linear pass over the value instead of looping the
        -- whole keyword file with string.find per entry. Same case-insensitive
        -- plain-substring semantics (ka_ac lowercases ASCII, like :lower()).
        if ac_pm_enabled then
            local h = ac_get("F:" .. condition_value, function() return ka_dfiles[condition_value] end)
            if h then
                if ka_ac.match_any(h, value_to_match_on) then
                    return true, { ["matched_on"] = variable_name,
                                   ["matched_value"] = string.sub(value_to_match_on, 1, 100) }
                end
                return false, nil
            end
        end
        local lowered = _M._ka_dfiles_lower[condition_value]
        if not lowered then
            lowered = {}
            for i, dvalue in ipairs(ka_dfiles[condition_value]) do
                lowered[i] = dvalue:lower()
            end
            _M._ka_dfiles_lower[condition_value] = lowered
        end
        local subject = value_to_match_on:lower()
        for i = 1, #lowered do
            -- Plain substring search (no pattern interpretation). Entries in
            -- CRS .data files routinely contain Lua-pattern metacharacters —
            -- `.` (any char), `-` (lazy quantifier), `(`, `)`, `+`, `?`, `*`,
            -- `[`, `]`, `^`, `$`, `%`. Treating them as patterns widens the
            -- match (FP surface: `com.x` would match `comAx`) and risks
            -- catastrophic backtracking on long subjects. CRS's @pmFromFile
            -- is a phrase match, not a regex.
            if string_find(subject, lowered[i], 1, true) then
                local matched_table = {
                    ["matched_on"] = variable_name,
                    ["matched_value"] = string.sub(value_to_match_on, 1, 100)
                }
                return true, matched_table
            end
        end
    else
        debug("DFile not found: " .. condition_value)
    end
    return false, nil
end
_M.__match_op_eq = function(variable_name, value_to_match_on, condition_value)
    if value_to_match_on == condition_value then
        local matched_table = {
            ["matched_on"] = variable_name,
            ["matched_value"] = string.sub(value_to_match_on, 1, 100)
        }
        return true, matched_table
    end
    return false, nil
end
_M.__match_op_eq_negative = function(variable_name, value_to_match_on, condition_value)
    if value_to_match_on ~= condition_value then
        local matched_table = {
            ["matched_on"] = variable_name,
            ["matched_value"] = string.sub(value_to_match_on, 1, 100)
        }
        return true, matched_table
    end
    return false, nil
end
-- Numeric comparison operators. CRS uses these against `&ARGS`, length-based
-- variables, transformed numerics, etc. Non-numeric inputs fail closed
-- (no match) — a numeric op against a non-number is meaningless rather
-- than a soft-true.
_M.__match_op_lt = function(variable_name, value_to_match_on, condition_value)
    local lhs = tonumber(value_to_match_on)
    local rhs = tonumber(condition_value)
    if lhs and rhs and lhs < rhs then
        return true, {
            ["matched_on"] = variable_name,
            ["matched_value"] = tostring(value_to_match_on)
        }
    end
    return false, nil
end
_M.__match_op_gt = function(variable_name, value_to_match_on, condition_value)
    local lhs = tonumber(value_to_match_on)
    local rhs = tonumber(condition_value)
    if lhs and rhs and lhs > rhs then
        return true, {
            ["matched_on"] = variable_name,
            ["matched_value"] = tostring(value_to_match_on)
        }
    end
    return false, nil
end
_M.__match_op_ge = function(variable_name, value_to_match_on, condition_value)
    local lhs = tonumber(value_to_match_on)
    local rhs = tonumber(condition_value)
    if lhs and rhs and lhs >= rhs then
        return true, {
            ["matched_on"] = variable_name,
            ["matched_value"] = tostring(value_to_match_on)
        }
    end
    return false, nil
end
_M.__match_op_le = function(variable_name, value_to_match_on, condition_value)
    local lhs = tonumber(value_to_match_on)
    local rhs = tonumber(condition_value)
    if lhs and rhs and lhs <= rhs then
        return true, {
            ["matched_on"] = variable_name,
            ["matched_value"] = tostring(value_to_match_on)
        }
    end
    return false, nil
end
-- @contains — substring search, no regex. CRS uses this for cheap literal
-- checks (e.g. `host contains "://"`). Case-sensitive per ModSec spec;
-- callers that want case-insensitive precede with `t:lowercase`.
_M.__match_op_contains = function(variable_name, value_to_match_on, condition_value)
    if value_to_match_on and condition_value
       and string_find(tostring(value_to_match_on), tostring(condition_value), 1, true) then
        return true, {
            ["matched_on"] = variable_name,
            ["matched_value"] = string.sub(tostring(value_to_match_on), 1, 100)
        }
    end
    return false, nil
end
-- @ipMatch — match value (an IPv4 or IPv6 address) against a comma- or
-- space-separated list of CIDR / address entries. Uses resty.ipmatcher
-- (already a Karna dependency). The matcher is cached per condition value
-- in kong.ctx.plugin.ka_value_cache so we don't recompile the matcher on
-- every request.
_M.__match_op_ipmatch = function(variable_name, value_to_match_on, condition_value)
    if not value_to_match_on or not condition_value then
        return false, nil
    end
    local cache_key = "__ipmatch__" .. condition_value
    local matcher = kong.ctx.plugin
                    and kong.ctx.plugin.ka_value_cache
                    and kong.ctx.plugin.ka_value_cache[cache_key]
    if not matcher then
        local entries = {}
        for entry in string_gmatch(condition_value, "[^%s,]+") do
            entries[#entries + 1] = entry
        end
        if #entries == 0 then return false, nil end
        local ok, m = pcall(ipmatcher.new, entries)
        if not ok or not m then return false, nil end
        matcher = m
        if kong.ctx.plugin and kong.ctx.plugin.ka_value_cache then
            kong.ctx.plugin.ka_value_cache[cache_key] = matcher
        end
    end
    local ip = tostring(value_to_match_on)
    -- An address never contains NUL. resty.ipmatcher hands the string to
    -- inet_pton() through the FFI, which stops at the first NUL, so
    -- `10.0.0.1\0x` (from `%00` in an argument) would be read as 10.0.0.1:
    -- an allow-list (`!@ipMatch`) bypass. Such a value is not an address,
    -- so it matches nothing (and the negated form fires).
    if string_find(ip, "\0", 1, true) then
        return false, nil
    end
    local ok, hit = pcall(matcher.match, matcher, ip)
    if ok and hit then
        return true, {
            ["matched_on"] = variable_name,
            ["matched_value"] = tostring(value_to_match_on)
        }
    end
    return false, nil
end
-- @validateByteRange "lo-hi[,lo-hi,...]" — match if ANY byte in the
-- input falls OUTSIDE the allowed ranges. CRS uses this to flag
-- requests carrying bytes outside printable ASCII / specific control
-- sets. Per ModSec spec: matches when the input contains at least one
-- byte that is NOT inside any of the given ranges.
_M.__match_op_validateByteRange = function(variable_name, value_to_match_on, condition_value)
    if not value_to_match_on or not condition_value then
        return false, nil
    end
    local s = tostring(value_to_match_on)
    if s == "" then return false, nil end
    local ranges = {}
    for lo, hi in string_gmatch(condition_value, "(%d+)%-(%d+)") do
        ranges[#ranges + 1] = { tonumber(lo), tonumber(hi) }
    end
    if #ranges == 0 then return false, nil end
    for i = 1, #s do
        local b = s:byte(i)
        local in_range = false
        for _, r in ipairs(ranges) do
            if b >= r[1] and b <= r[2] then in_range = true; break end
        end
        if not in_range then
            return true, {
                ["matched_on"] = variable_name,
                ["matched_value"] = string.sub(s, 1, 100)
            }
        end
    end
    return false, nil
end
-- @validateUrlEncoding — match when the input contains an INVALID
-- percent-encoding (`%` not followed by two hex digits, or `%`
-- followed by a non-hex char, or a truncated `%H` at end of string).
_M.__match_op_validateUrlEncoding = function(variable_name, value_to_match_on, _condition_value)
    if not value_to_match_on then return false, nil end
    local s = tostring(value_to_match_on)
    local i, n = 1, #s
    while i <= n do
        local c = s:byte(i)
        if c == 0x25 then -- '%'
            local h1 = s:byte(i + 1)
            local h2 = s:byte(i + 2)
            local function ishex(b)
                return b and ((b >= 0x30 and b <= 0x39)
                           or (b >= 0x41 and b <= 0x46)
                           or (b >= 0x61 and b <= 0x66))
            end
            if not (ishex(h1) and ishex(h2)) then
                return true, {
                    ["matched_on"] = variable_name,
                    ["matched_value"] = string.sub(s, 1, 100)
                }
            end
            i = i + 3
        else
            i = i + 1
        end
    end
    return false, nil
end
-- @validateUtf8Encoding — match when the input is NOT valid UTF-8.
-- Detects: lone continuation bytes, truncated multi-byte sequences,
-- overlong encodings, codepoints in the surrogate range D800-DFFF,
-- codepoints above U+10FFFF. Per ModSec spec — used to reject
-- payloads using UTF-8 weaknesses as an evasion technique.
_M.__match_op_validateUtf8Encoding = function(variable_name, value_to_match_on, _condition_value)
    if not value_to_match_on then return false, nil end
    local s = tostring(value_to_match_on)
    local i, n = 1, #s
    while i <= n do
        local b = s:byte(i)
        local need, cp_min, cp
        if b < 0x80 then
            i = i + 1
        else
            if b < 0xC2 then
                return true, { ["matched_on"] = variable_name,
                               ["matched_value"] = string.sub(s, 1, 100) }
            elseif b < 0xE0 then need = 1; cp_min = 0x80;     cp = b % 0x20
            elseif b < 0xF0 then need = 2; cp_min = 0x800;    cp = b % 0x10
            elseif b < 0xF5 then need = 3; cp_min = 0x10000;  cp = b % 0x08
            else
                return true, { ["matched_on"] = variable_name,
                               ["matched_value"] = string.sub(s, 1, 100) }
            end
            if i + need > n then
                return true, { ["matched_on"] = variable_name,
                               ["matched_value"] = string.sub(s, 1, 100) }
            end
            for k = 1, need do
                local cb = s:byte(i + k)
                if cb < 0x80 or cb > 0xBF then
                    return true, { ["matched_on"] = variable_name,
                                   ["matched_value"] = string.sub(s, 1, 100) }
                end
                cp = cp * 0x40 + (cb - 0x80)
            end
            if cp < cp_min or cp > 0x10FFFF or (cp >= 0xD800 and cp <= 0xDFFF) then
                return true, { ["matched_on"] = variable_name,
                               ["matched_value"] = string.sub(s, 1, 100) }
            end
            i = i + need + 1
        end
    end
    return false, nil
end
-- @unconditionalMatch — always true. Used in CRS as the predicate of
-- a chain that's gated entirely by its other conditions (e.g. setvar
-- side-effects). Rare but real.
_M.__match_op_unconditionalmatch = function(variable_name, value_to_match_on, _condition_value)
    return true, {
        ["matched_on"] = variable_name or "unconditional",
        ["matched_value"] = tostring(value_to_match_on or "")
    }
end

-- Negated counterparts for every binary operator that the dispatch
-- knows about. Pattern: call the positive form; if it returned a match,
-- the negation is false; if the positive returned no-match AND the
-- input is set (not nil), the negation matches. Nil input never
-- flips to "matched" — a missing value can't satisfy `!@op condition`
-- in any sensible reading.
local function _negate(variable_name, value_to_match_on, positive_match)
    if value_to_match_on == nil then return false, nil end
    if positive_match then return false, nil end
    return true, {
        ["matched_on"] = variable_name,
        ["matched_value"] = string.sub(tostring(value_to_match_on), 1, 100)
    }
end

-- "Is this the variable-is-absent form?" — needed before the `!op` → `negated`
-- normalization in __match_rule_conditions runs, by the Redis resolver and the
-- absence check. Single definition in ka_compile (required above).
local is_negated_isset = ka_compile.is_negated_isset

_M.__match_op_beginswith_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_beginswith(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_contains_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_contains(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_pm_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_pm(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_pmFromFile_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_pmFromFile(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_lt_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_lt(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_gt_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_gt(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_ge_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_ge(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_le_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_le(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_ipmatch_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_ipmatch(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_libinjection_sqli_negative = function(variable_name, value_to_match_on)
    local m, _ = _M.__match_op_libinjection_sqli(variable_name, value_to_match_on)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_libinjection_xss_negative = function(variable_name, value_to_match_on)
    local m, _ = _M.__match_op_libinjection_xss(variable_name, value_to_match_on)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_validateByteRange_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_validateByteRange(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_validateUrlEncoding_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_validateUrlEncoding(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_validateUtf8Encoding_negative = function(variable_name, value_to_match_on, condition_value)
    local m, _ = _M.__match_op_validateUtf8Encoding(variable_name, value_to_match_on, condition_value)
    return _negate(variable_name, value_to_match_on, m)
end
_M.__match_op_endswith = function(variable_name, value_to_match_on, condition_value)
    if value_to_match_on and condition_value then
        local escaped = string_gsub(condition_value, "([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1")
        if string_match(value_to_match_on, escaped .. "$") then
            return true, {
                ["matched_on"] = variable_name,
                ["matched_value"] = string.sub(value_to_match_on, 1, 100)
            }
        end
    end
    return false, nil
end
_M.__match_op_endswith_negative = function(variable_name, value_to_match_on, condition_value)
    if value_to_match_on and condition_value then
        local escaped = string_gsub(condition_value, "([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1")
        if not string_match(value_to_match_on, escaped .. "$") then
            return true, {
                ["matched_on"] = variable_name,
                ["matched_value"] = string.sub(value_to_match_on, 1, 100)
            }
        end
    end
    return false, nil
end

-- ── Lua rule prefilter ───────────────────────────────────────────────
-- Extract a SOUND set of required literals from a positive @rx pattern: a
-- value can match the regex only if AT LEAST ONE returned literal is present
-- (case-folded). The rule loop string.find-gates the regex with these,
-- skipping the (expensive) ngx.re.match when none are present.
--
-- Recursive structure (each step returns a gate-set or nil = "can't gate"):
--   * ALTERNATION  a|b|c  : match ⇒ some branch matches ⇒ that branch's
--       literal present. Need a gate-set for EVERY branch (else a branch
--       could match with no gate literal → unsound); the result is their
--       union. Any branch with no gate-set → nil.
--   * CONCATENATION of atoms : match ⇒ every REQUIRED atom matches. Pick
--       the single most-selective required atom's gate-set (sufficient and
--       cheapest). Optional atoms (trailing ? * {0,..}) contribute nothing.
--   * GROUP  (?:…)/(…)/(?i:…)/(?<name>…)  required → recurse into it.
--   * ASSERTION  (?=…)/(?!…)/(?<=…)/(?<!…) and bare flags (?i) → nothing
--       (negative lookahead literals are ANTI-required — extracting them
--       would be the worst kind of unsound skip).
--   * char-class […], dot, anchors, \escapes → no literal.
--   * \xHH / \x{..} consumed WHOLE (a naive 2-char skip leaks the hex
--       digits as bogus literal text — that wrongly skipped 920540).
-- When in doubt (macro %{…}, unbalanced, unknown construct, too-deep
-- nesting) → nil ⇒ regex always runs (fail-open). The CRS regression suite
-- is the soundness backstop: diff it before/after any change here.
local PF_MINLEN  = 3   -- shortest literal worth gating on
local PF_MAXSET  = 4   -- max literals in a gate-set; beyond this the
                       -- per-value string.find cost approaches the regex it
                       -- would save, so we don't gate (return nil)
local PF_MAXDEPTH = 12 -- recursion guard against pathological nesting

-- split top-level alternation (respect (), [], escapes)
local function pf_split_alt(p)
    local out, buf, depth, in_cls, i, n = {}, {}, 0, false, 1, #p
    while i <= n do
        local c = string.sub(p, i, i)
        if c == "\\" and i < n then buf[#buf+1] = string.sub(p, i, i+1); i = i + 2
        elseif in_cls then buf[#buf+1] = c; if c == "]" then in_cls = false end; i = i + 1
        elseif c == "[" then in_cls = true; buf[#buf+1] = c; i = i + 1
        elseif c == "(" then depth = depth + 1; buf[#buf+1] = c; i = i + 1
        elseif c == ")" then depth = depth - 1; buf[#buf+1] = c; i = i + 1
        elseif c == "|" and depth == 0 then out[#out+1] = table.concat(buf); buf = {}; i = i + 1
        else buf[#buf+1] = c; i = i + 1 end
    end
    out[#out+1] = table.concat(buf)
    return out
end

-- index of the ')' matching the '(' at position i (nil if unbalanced)
local function pf_match_paren(p, i)
    local depth, in_cls, n = 0, false, #p
    while i <= n do
        local c = string.sub(p, i, i)
        if c == "\\" and i < n then i = i + 2
        elseif in_cls then if c == "]" then in_cls = false end; i = i + 1
        elseif c == "[" then in_cls = true; i = i + 1
        elseif c == "(" then depth = depth + 1; i = i + 1
        elseif c == ")" then depth = depth - 1; if depth == 0 then return i end; i = i + 1
        else i = i + 1 end
    end
    return nil
end

-- read a quantifier at position j → (next_index, is_optional)
local function pf_quant(br, j)
    local c = string.sub(br, j, j)
    if c == "?" or c == "*" then return j + 1, true end
    if c == "+" then return j + 1, false end
    if c == "{" then
        local close = string.find(br, "}", j, true)
        if not close then return j, false end
        local lo = string.match(string.sub(br, j + 1, close - 1), "^(%d*)")
        return close + 1, (lo == "" or lo == "0")
    end
    return j, false
end

-- parse one branch (no top-level |) into atoms, or nil if unparseable
local function pf_parse_atoms(br)
    local atoms, i, n, lit = {}, 1, #br, {}
    local function flush()
        if #lit > 0 then atoms[#atoms+1] = { kind = "lit", payload = table.concat(lit), optional = false }; lit = {} end
    end
    while i <= n do
        local c = string.sub(br, i, i)
        if c == "\\" and i < n then
            flush()
            local nc = string.sub(br, i + 1, i + 1)
            local endi
            if nc == "x" and string.sub(br, i + 2, i + 2) == "{" then
                local cl = string.find(br, "}", i + 2, true); endi = cl and cl + 1 or n + 1
            elseif nc == "x" then
                local k = i + 2; while (k - (i + 2)) < 2 and string.match(string.sub(br, k, k), "%x") do k = k + 1 end; endi = k
            else endi = i + 2 end
            i = (pf_quant(br, endi))
        elseif c == "[" then
            flush()
            local j = i + 1
            if string.sub(br, j, j) == "^" then j = j + 1 end
            if string.sub(br, j, j) == "]" then j = j + 1 end
            while j <= n and string.sub(br, j, j) ~= "]" do
                if string.sub(br, j, j) == "\\" then j = j + 2 else j = j + 1 end
            end
            if j > n then return nil end
            i = (pf_quant(br, j + 1))
            atoms[#atoms+1] = { kind = "class" }
        elseif c == "(" then
            flush()
            local close = pf_match_paren(br, i); if not close then return nil end
            local inner = string.sub(br, i + 1, close - 1)
            local q, opt = pf_quant(br, close + 1)
            local kind = "group"
            if string.sub(inner, 1, 1) == "?" then
                local p2 = string.sub(inner, 2, 2)
                if p2 == "=" or p2 == "!" then kind = "noop"
                elseif p2 == "<" then
                    local p3 = string.sub(inner, 3, 3)
                    if p3 == "=" or p3 == "!" then kind = "noop"
                    else local r = string.match(inner, "^%?<[^>]*>(.*)$"); if r then inner = r else kind = "noop" end end
                elseif p2 == ":" then inner = string.sub(inner, 3)
                elseif p2 == "P" then local r = string.match(inner, "^%?P<[^>]*>(.*)$"); if r then inner = r else kind = "noop" end
                else
                    local flags, rest = string.match(inner, "^%?([a-zA-Z]*)(.*)$")
                    if rest and string.sub(rest, 1, 1) == ":" then inner = string.sub(rest, 2)
                    else kind = "noop" end
                end
            end
            if kind == "noop" then atoms[#atoms+1] = { kind = "noop" }
            else atoms[#atoms+1] = { kind = "group", payload = inner, optional = opt } end
            i = q
        elseif c == "." then flush(); i = (pf_quant(br, i + 1)); atoms[#atoms+1] = { kind = "any" }
        elseif c == "^" or c == "$" then flush(); i = i + 1
        elseif string.match(c, "%w") then
            local nx = string.sub(br, i + 1, i + 1)
            if nx == "?" or nx == "*" then flush(); i = i + 2
            elseif nx == "{" then
                local close = string.find(br, "}", i + 1, true)
                if close then flush(); i = close + 1 else lit[#lit+1] = c; i = i + 1 end
            else lit[#lit+1] = c; i = i + 1 end
        else flush(); i = i + 1 end
    end
    flush()
    return atoms
end

local function pf_selectivity(set)
    local mn = math.huge
    for k = 1, #set do if #set[k] < mn then mn = #set[k] end end
    return mn, #set
end
-- prefer the more selective gate-set: larger minimum-literal-length, then fewer literals
local function pf_pick(a, b)
    if not a then return b end
    if not b then return a end
    local am, ac = pf_selectivity(a)
    local bm, bc = pf_selectivity(b)
    if am ~= bm then return (am > bm) and a or b end
    return (ac <= bc) and a or b
end

local pf_required        -- forward declaration (mutual recursion)
local function pf_branch_lits(br, depth)
    local atoms = pf_parse_atoms(br)
    if not atoms then return nil end
    local best = nil
    for k = 1, #atoms do
        local atom = atoms[k]
        if not atom.optional then
            local set = nil
            if atom.kind == "lit" and #atom.payload >= PF_MINLEN then
                set = { string.lower(atom.payload) }
            elseif atom.kind == "group" then
                set = pf_required(atom.payload, depth + 1)
            end
            if set then best = pf_pick(best, set) end
        end
    end
    return best
end
pf_required = function(pattern, depth)
    if depth > PF_MAXDEPTH then return nil end
    if not pattern or pattern == "" then return nil end
    local branches = pf_split_alt(pattern)
    if #branches > 1 then
        local seen, union = {}, {}
        for _, b in ipairs(branches) do
            local rb = pf_branch_lits(b, depth)
            if not rb then return nil end  -- a branch with no gate literal ⇒ unsound to gate
            for _, l in ipairs(rb) do
                if not seen[l] then seen[l] = true; union[#union+1] = l end
                if #union > PF_MAXSET then return nil end  -- too many literals to gate cheaply
            end
        end
        return (#union > 0) and union or nil
    end
    return pf_branch_lits(branches[1], depth)
end

local function pf_extract_literals(pattern)
    if not pattern or pattern == "" then return nil end
    if string_find(pattern, "%{", 1, true) then return nil end  -- ModSec macro: varies per request
    local set = pf_required(pattern, 1)
    if set and #set > PF_MAXSET then return nil end
    return set
end

-- Public match entry point. Three responsibilities:
--   1) Honour the rule_control "rule removed" directive set earlier in
--      this request (CRS exclusion plugins, ctl:ruleRemoveById, the
--      `coreruleset_fix` overrides). Hits before any matching work.
--   2) Prefer the per-rule compiled closure when ka_compile has attached
--      one at init_worker / dynamic-rule load time (workstream #2).
--   3) Fall through to the table-walk in `__match_rule_conditions_impl`
--      for rules whose shape the compiler can't yet handle. The two
--      paths coexist permanently; the compiler is allowed to refuse.
_M.__match_rule_conditions = function(self, rule, plugin_conf)
    if self:__rule_control_rule_removed(rule) then
        return false, nil
    end
    if rule._compiled then
        return rule._compiled(self, plugin_conf)
    end
    return self:__match_rule_conditions_impl(rule, plugin_conf)
end

-- The original table-walk match path. Kept verbatim — every variable,
-- transform, operator, capture, and chain semantic invariant lives
-- here. Stages 2-5 of the closure compiler progressively specialise
-- subsets of this dispatch by emitting inline source per rule that
-- bypasses the runtime dispatch tables but still calls the same
-- per-step helpers via upvalues. This function therefore stays the
-- canonical reference: when behaviour diverges between a compiled
-- closure and this body, the closure is wrong.
-- ========================================================================
-- Redis inspection (read-only) — variables `redis.<key>` + operators
-- `redis_sismember` / `redis_hexists`. The variable names the Redis
-- key/dataset; the operator is the test and picks the command. Off unless
-- plugin_conf.redis_inspect_enabled.
-- ========================================================================

-- Resolve request-context macros in a string: %{remote_addr},
-- %{request.method|host|scheme|path}, %{connection.id} and %{time.*}. Used for the
-- condition.value needle (e.g. an IP looked up in a banned set), inside the
-- Redis key resolver, and as the first pass of replace_variable_in_string.
-- Everything here is read straight off the request / the plugin ctx, so it
-- resolves in every phase — which is the whole point: a key built from these
-- macros is the same string on the write side and on the read side.
_M.__resolve_reqctx_only = function(self, s)
    if not s or s == "" then return s end
    if not string_find(s, "%{", 1, true) then return s end  -- plain find: the literal "%{"
    -- time.* first: the values below may carry client bytes (the path), which
    -- must not be scanned for these macros. An unknown time.* stays literal.
    if string_find(s, "%{time.", 1, true) then
        local ctx = kong.ctx.plugin
        s = string_gsub(s, "%%{(time%.[%w_]+)}", function(name) return ka_time.value(ctx, name) end)
    end
    s = string_gsub(s, "%%{remote_addr}",      function() return ngx.var.remote_addr or "" end)
    s = string_gsub(s, "%%{request%.method}",  function() return kong.request.get_method() or "" end)
    s = string_gsub(s, "%%{request%.host}",    function() return kong.request.get_host() or "" end)
    s = string_gsub(s, "%%{request%.scheme}",  function() return kong.request.get_scheme() or "" end)
    s = string_gsub(s, "%%{request%.path}",    function() return kong.request.get_path() or "" end)
    -- connection.id is pinned into the plugin ctx by ka_tls.populate at the top
    -- of the access phase, so it is available to rules in every phase. Left
    -- LITERAL when absent (connection ids disabled / init failed) rather than
    -- substituted empty: an empty segment would fold every client into one
    -- shared counter key, which is the failure mode this resolver exists to
    -- prevent.
    if string_find(s, "%%{connection%.id}") then
        local cid = kong.ctx.plugin and kong.ctx.plugin.connection_id
        if cid then s = string_gsub(s, "%%{connection%.id}", function() return cid end) end
    end
    return s
end

-- Resolve macros allowed inside a Redis key: request context (above), request
-- headers, and the per-client macros below, so a key can be derived from the
-- client IP, a header like x-consumer-id or one cookie (e.g.
-- `ban:%{remote_addr}`, `acl:%{request_headers.x-consumer-id}`,
-- `cart:%{sha256:request_cookies.sid}:t`) or one request argument
-- (`line:%{sha256:request.body.urlencode.value:line_id}`).
--
-- Returns the resolved string and an `absent` flag. The flag is set when one
-- of the macros resolved by `__resolve_client_key_macros` had no value for
-- this request; callers then skip the write, or treat the read as unknown.
--
-- `%{request_headers.X}` keeps its historical behaviour: a missing header
-- resolves to "" and does not set the flag. Existing rules may rely on it, so
-- it is left as it is. The hashed form `%{sha256:request_headers.X}` is new and
-- follows the absent rule.
_M.__resolve_redis_key_macros = function(self, s)
    if not s or s == "" then return s, false end
    s = self:__resolve_reqctx_only(s)
    if string_find(s, "%%{request_headers%.", 1, false) then
        s = string_gsub(s, "%%{request_headers%.([%w%-_]+)}", function(h)
            return kong.request.get_header(h) or ""
        end)
    end
    return self:__resolve_client_key_macros(s)
end

-- Longest raw cookie / Set-Cookie value used in a key. A value is truncated to
-- this many bytes before it goes into a key; a hashed value is hashed whole,
-- since its digest is fixed-length anyway.
local KEY_MACRO_VALUE_CAP = 256
_M.KEY_MACRO_VALUE_CAP = KEY_MACRO_VALUE_CAP

local function trim(s)
    return (string_gsub(s, "^%s*(.-)%s*$", "%1"))
end

-- Value of the first request cookie called `name` (already lowercased), read
-- straight off the `Cookie` header so it resolves in `access`. Same split and
-- the same `name=value` pattern as `__get_values_request_cookie`, names
-- compared lowercase, value raw (no %HH decoding). An empty value counts as
-- absent: it would put every client into one shared key.
_M.__request_cookie_value = function(name)
    local raw = request_get_header("Cookie")
    if type(raw) == "table" then raw = table.concat(raw, "; ") end
    if type(raw) ~= "string" or raw == "" then return nil end
    for seg in string_gmatch(raw .. ";", "(.-);") do
        local k, v = string_match(seg, "([^=]+)=?(.*)")
        if k and string_lower(trim(k)) == name then
            v = trim(v)
            if v == "" then return nil end
            return v
        end
    end
    return nil
end

-- Phases where the response headers exist. Elsewhere (access) a
-- `response_set_cookie` macro is absent.
local RESPONSE_PHASES = { header_filter = true, body_filter = true, log = true }

-- Value of the response `Set-Cookie` whose cookie name is `name` (already
-- lowercased): the text between the first `=` and the first `;`, attributes
-- dropped. When several Set-Cookie headers carry the same name, the LAST one
-- wins, which is the one the browser keeps. An empty value (a deletion
-- cookie, `sid=; Max-Age=0`) counts as absent.
_M.__response_set_cookie_value = function(name)
    if not RESPONSE_PHASES[ngx.get_phase()] then return nil end
    local ok, headers = pcall(kong.response.get_headers)
    if not ok or type(headers) ~= "table" then return nil end
    local sc
    for k, v in pairs(headers) do
        if type(k) == "string" and string_lower(k) == "set-cookie" then sc = v; break end
    end
    if sc == nil then return nil end
    if type(sc) ~= "table" then sc = { sc } end
    local found
    for _, line in ipairs(sc) do
        if type(line) == "string" then
            local k, v = string_match(string_match(line, "^[^;]*"), "([^=]+)=?(.*)")
            if k and string_lower(trim(k)) == name then found = trim(v) end
        end
    end
    if found == nil or found == "" then return nil end
    return found
end

-- The two request-argument key macros. Each one names ONE source, the same
-- key the rule variable of that name reads, so there is never a choice
-- between a query and a body value:
--   %{request.query.value:<name>}           the query string only
--   %{request.body.urlencode.value:<name>}  the urlencoded body only
-- No ARGS-style macro on purpose: a key built from "whichever source has it"
-- lets a client move the argument and land on another key.
local KEY_MACRO_ARG_SOURCES = {
    { prefix = "request.query.value:",           query = true },
    { prefix = "request.body.urlencode.value:",  query = false },
}

-- Value of one request argument for a key macro, nil when it has none. Read
-- from the getters' per-request maps (the body is never read a second time),
-- with `try_b64 = false` like the rule-matching path. Exact key lookup: the
-- parsers store names lowercase, so the name is lowercased here too; a
-- repeated argument is stored as `<name>`, `<name>:2`, ... so the first
-- occurrence wins. A body that is not urlencoded, unreadable in this phase or
-- switched off by `ctl:requestBodyAccess=Off` has no such key: absent.
_M.__request_arg_value = function(name)
    for _, src in ipairs(KEY_MACRO_ARG_SOURCES) do
        if string_sub(name, 1, #src.prefix) == src.prefix then
            local arg_name = string_sub(name, #src.prefix + 1)
            if arg_name == "" then return nil end
            local values
            if src.query then
                values = _M.__get_values_request_query_value(false)
            else
                values = _M.__get_values_request_body(false)
            end
            if type(values) ~= "table" then return nil end
            local v = values[src.prefix .. string_lower(arg_name)]
            if v == nil then return nil end
            return tostring(v)
        end
    end
    return nil
end

local function is_arg_key_macro(name)
    for _, src in ipairs(KEY_MACRO_ARG_SOURCES) do
        if string_sub(name, 1, #src.prefix) == src.prefix then return true end
    end
    return false
end

-- SHA-256, lowercase hex. resty.sha256 + resty.string ship with OpenResty
-- (FFI over OpenSSL, no extra dependency); loaded on first use so the module
-- stays requirable from plain-Lua unit tests. Returns nil when unavailable:
-- the caller then treats the macro as absent rather than writing the value
-- in clear.
local resty_sha256, resty_string
_M._sha256_hex = function(s)
    if resty_sha256 == nil then
        local ok1, m1 = pcall(require, "resty.sha256")
        local ok2, m2 = pcall(require, "resty.string")
        if not ok1 or not ok2 then return nil end
        resty_sha256, resty_string = m1, m2
    end
    local h = resty_sha256:new()
    if not h then return nil end
    h:update(s)
    return resty_string.to_hex(h:final())
end

-- The value behind one key macro name, for the hash modifier: nil when the
-- request has no value for it (or the name is not a key macro).
_M.__key_macro_value = function(self, name)
    local v
    if name == "remote_addr" then
        v = ngx.var.remote_addr
    elseif name == "request.method" then
        v = kong.request.get_method()
    elseif name == "request.host" then
        v = kong.request.get_host()
    elseif name == "request.scheme" then
        v = kong.request.get_scheme()
    elseif name == "request.path" then
        v = kong.request.get_path()
    elseif name == "connection.id" then
        v = kong.ctx.plugin and kong.ctx.plugin.connection_id
    elseif string_sub(name, 1, 5) == "time." then
        v = ka_time.value(kong.ctx.plugin, name)
    else
        local h = string_match(name, "^request_headers%.([%w%-_]+)$")
        if h then
            v = kong.request.get_header(h)
            if type(v) == "table" then v = v[1] end
        else
            local c = string_match(name, "^request_cookies%.(.+)$")
            if c then
                v = _M.__request_cookie_value(string_lower(c))
            else
                c = string_match(name, "^response_set_cookie%.(.+)$")
                if c then
                    v = _M.__response_set_cookie_value(string_lower(c))
                elseif is_arg_key_macro(name) then
                    v = _M.__request_arg_value(name)
                end
            end
        end
    end
    if v == nil then return nil end
    v = tostring(v)
    if v == "" then return nil end
    return v
end

-- The per-client key macros: `%{request_cookies.<name>}`,
-- `%{response_set_cookie.<name>}`, `%{request.query.value:<name>}`,
-- `%{request.body.urlencode.value:<name>}` and the hash modifier
-- `%{sha256:<macro>}`
-- (any key macro, the older ones included). Run LAST, after the request
-- context and header passes, in one gsub, so a resolved cookie value is never
-- scanned for macros again. A macro with no value stays literal and sets the
-- returned `absent` flag: a key built around it would be shared by every
-- client that lacks the cookie (or the argument), so the caller must not use
-- it.
_M.__resolve_client_key_macros = function(self, s)
    if type(s) ~= "string" or not string_find(s, "%{", 1, true) then return s, false end
    if not string_find(s, "%{request_cookies.", 1, true)
       and not string_find(s, "%{response_set_cookie.", 1, true)
       and not string_find(s, "%{request.query.value:", 1, true)
       and not string_find(s, "%{request.body.urlencode.value:", 1, true)
       and not string_find(s, "%{sha256:", 1, true) then
        return s, false
    end
    local absent = false
    s = string_gsub(s, "%%{([^}]+)}", function(name)
        local inner = string_match(name, "^sha256:(.+)$")
        if inner then
            local v = self:__key_macro_value(inner)
            local hx = v and _M._sha256_hex(v)
            if not hx then
                absent = true
                debug("Karna: key macro has no value for this request: %{" .. name .. "}")
                return nil
            end
            return hx
        end
        if string_find(name, "^request_cookies%.") or string_find(name, "^response_set_cookie%.")
           or is_arg_key_macro(name) then
            local v = self:__key_macro_value(name)
            if not v then
                absent = true
                debug("Karna: key macro has no value for this request: %{" .. name .. "}")
                return nil
            end
            return string_sub(v, 1, KEY_MACRO_VALUE_CAP)
        end
        return nil  -- not ours: leave it for the other passes
    end)
    return s, absent
end

-- @redis_sismember: is the resolved `condition.value` (the member) a member
-- of the Redis SET named by the `redis.<key>` variable? `value_to_match_on`
-- is the resolved set key (the redis.* variable branch hands it over);
-- `condition_value` is the macro-resolved member. Mirrors @ipMatch (source in
-- the rule, needle in the value), but the "source" is the variable here.
local function __redis_membership(cmd, variable_name, key, member)
    local conf = kong.ctx.plugin and kong.ctx.plugin.karna_redis_conf
    if not conf or key == nil or member == nil then
        return nil, nil  -- inspection off / nothing to test
    end
    local res, rerr = utils:redis_inspect_read(conf, cmd, key, member)
    if rerr then
        return nil, conf.on_error      -- caller maps on_error → match/no-match
    end
    return (res == 1), nil
end

_M.__match_op_redis_sismember = function(variable_name, value_to_match_on, condition_value)
    local hit, on_err = __redis_membership("sismember", variable_name, value_to_match_on, condition_value)
    if hit == nil then
        if on_err == "fail_closed" then
            return true, { matched_on = variable_name, matched_value = string.sub(tostring(condition_value), 1, 100) }
        end
        return false, nil
    end
    if hit then
        return true, { matched_on = variable_name, matched_value = string.sub(tostring(condition_value), 1, 100) }
    end
    return false, nil
end

_M.__match_op_redis_sismember_negative = function(variable_name, value_to_match_on, condition_value)
    local hit, on_err = __redis_membership("sismember", variable_name, value_to_match_on, condition_value)
    if hit == nil then
        if on_err == "fail_closed" then
            return true, { matched_on = variable_name, matched_value = string.sub(tostring(condition_value), 1, 100) }
        end
        return false, nil
    end
    if not hit then  -- NOT a member → negation matches (e.g. allowlist set)
        return true, { matched_on = variable_name, matched_value = string.sub(tostring(condition_value), 1, 100) }
    end
    return false, nil
end

_M.__match_op_redis_hexists = function(variable_name, value_to_match_on, condition_value)
    local hit, on_err = __redis_membership("hexists", variable_name, value_to_match_on, condition_value)
    if hit == nil then
        if on_err == "fail_closed" then
            return true, { matched_on = variable_name, matched_value = string.sub(tostring(condition_value), 1, 100) }
        end
        return false, nil
    end
    if hit then
        return true, { matched_on = variable_name, matched_value = string.sub(tostring(condition_value), 1, 100) }
    end
    return false, nil
end

_M.__match_op_redis_hexists_negative = function(variable_name, value_to_match_on, condition_value)
    local hit, on_err = __redis_membership("hexists", variable_name, value_to_match_on, condition_value)
    if hit == nil then
        if on_err == "fail_closed" then
            return true, { matched_on = variable_name, matched_value = string.sub(tostring(condition_value), 1, 100) }
        end
        return false, nil
    end
    if not hit then
        return true, { matched_on = variable_name, matched_value = string.sub(tostring(condition_value), 1, 100) }
    end
    return false, nil
end

_M.__match_rule_conditions_impl = function(self, rule, plugin_conf)
    --kong.log.debug("\n\n")
    --kong.log.debug("Matching rule " .. tostring(rule.id) .. " for phase " .. rule.phase)

    -- __apply_transformation = function(self, tfunc, value)
    local rule_conditions = #rule.conditions
    local matched_conditions = 0
    local matches = {}
    local rx_matched_values_cross_conditions = {}

    -- Pattern / exact-name target removal. The rule-control evaluator
    -- (ctl: remove_target_rule_by_pattern / _by_name / remove_target_tag_by_pattern)
    -- tags the affected rule's rule_control with `remove_target_pattern`
    -- (Lua pattern matched against the resolved values key) and/or
    -- `remove_target_name` (exact key match). Collect them once here;
    -- the per-variable value loop below strips matching keys from each
    -- `values` table, alongside the runtime ctl:ruleRemoveTargetById
    -- (ids_targets) and remove_target_from_all_rules filtering.
    local rc_remove_patterns, rc_remove_names
    if rule.rule_control then
        for _, rc in pairs(rule.rule_control) do
            if rc.remove_target_pattern then
                rc_remove_patterns = rc_remove_patterns or {}
                rc_remove_patterns[#rc_remove_patterns + 1] = rc.remove_target_pattern
            end
            if rc.remove_target_name then
                rc_remove_names = rc_remove_names or {}
                rc_remove_names[#rc_remove_names + 1] = rc.remove_target_name
            end
        end
    end

    -- Per-request `ctl:ruleRemoveTargetByTag=<tag>;<target>` for a tag OTHER than
    -- OWASP_CRS. The applier (handler.lua:apply_rule_controls /
    -- __apply_rule_controls_inline) files those under
    -- `rule_controls.tags[<tag>].target`; this is the only reader. Before this,
    -- the reader was an unreferenced stub with a TODO, so every non-OWASP_CRS
    -- tag exclusion was silently a no-op.
    --
    -- OWASP_CRS keeps its own fast path (`remove_target_from_all_rules`): every
    -- CRS rule carries that tag, so routing it here would mean walking the tag
    -- list of ~300 rules to reach the same answer a flat list already gives —
    -- and it stays "all rules", custom ones included, which is the documented
    -- historical behaviour.
    --
    -- Gated on `_has_tag_targets` so the normal request pays one boolean test:
    -- this block runs per rule per request, and the tag walk is only worth
    -- entering once some exclusion has actually registered a tag target.
    local rc_tag_names
    local _rc = kong.ctx and kong.ctx.plugin and kong.ctx.plugin.rule_controls
    if _rc and _rc._has_tag_targets and rule.tags then
        for _, rule_tag in pairs(rule.tags) do
            local entry = _rc.tags[rule_tag]
            if entry and entry.action == "remove_target" and entry.target then
                for _, t in pairs(entry.target) do
                    rc_tag_names = rc_tag_names or {}
                    rc_tag_names[#rc_tag_names + 1] = t
                end
            end
        end
    end


    --[[
        ██╗██╗██╗    ██╗ █████╗ ██████╗ ███╗   ██╗██╗███╗   ██╗ ██████╗ ██╗██╗
        ██║██║██║    ██║██╔══██╗██╔══██╗████╗  ██║██║████╗  ██║██╔════╝ ██║██║
        ██║██║██║ █╗ ██║███████║██████╔╝██╔██╗ ██║██║██╔██╗ ██║██║  ███╗██║██║
        ╚═╝╚═╝██║███╗██║██╔══██║██╔══██╗██║╚██╗██║██║██║╚██╗██║██║   ██║╚═╝╚═╝
        ██╗██╗╚███╔███╔╝██║  ██║██║  ██║██║ ╚████║██║██║ ╚████║╚██████╔╝██╗██╗
        ╚═╝╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝╚═╝

        Do NOT mutate the "rule" / "condition" / "variable" tables FROM
        THE REQUEST PHASE — they are shared across all workers and all
        requests, so a per-request write here corrupts every subsequent
        request's view of that rule. Specifically: never cache per-request
        values on a condition or variable table inside this match path.

        Init-worker memoization is explicitly allowed and is used today:
          - `condition._ka_pf_lits` (literal prefilter, ka_engine:2525-2528)
          - `rule._compiled`        (closure JIT, ka_compile.lua)
          - `rule._compiled_logged` (one-shot private_debug guard)
        Those fields are set once at init_worker (or once at lazy
        dynamic-rule load), never inside the access phase.
    ]]--
    for i,condition in pairs(rule.conditions) do
        -- Track whether this condition has matched at all. The match
        -- check used to live in the per-(variable, value) leaf and
        -- incremented `matched_conditions` for every value-level hit,
        -- which over-counted chains whose first condition listed
        -- several variables (e.g. 932180 with FILES + 3 X-Filename
        -- header variants): a single attack input matched on TWO
        -- variables of cond1 → matched_conditions=2 = #rule.conditions
        -- → rule fired without ever entering cond2's FP-suppression
        -- check. Track a per-condition flag and only count once.
        local condition_already_counted = false
        local var_idx = 0
        for _, variable in pairs(condition.variables) do
            var_idx = var_idx + 1

            if private_debug_enabled then
                kong.log.debug("----> (rule " .. tostring(rule.id) .. ") Evaluating condition " .. tostring(i) .. "/" .. tostring(rule_conditions) .. " on variable: " .. tostring(variable) .. " with operator: " .. tostring(condition.op) .. " and value: " .. tostring(condition.value))
            end

            local values, err = nil

            -- Set by the Redis resolver when the shared state could not be read
            -- (unreachable Redis, or the feature switched off). Distinguishes
            -- "unknown" from "absent" for `!isSet` — see `resolved_absent` below.
            local _ka_redis_unknown = false

            -- `ka_variable_cache` read — copy-on-read variant. The
            -- previous implementation cached the `values` table by
            -- reference, which got silently corrupted: downstream
            -- mutations (the rule-control removal block below) write into
            -- `values` in place, so the NEXT rule that read from the
            -- cache for the same variable got a partial map missing
            -- the entries the previous rule had stripped.
            -- Fix: the cache holds the pristine resolved map and a rule
            -- only ever deletes from a table it owns. `values_private`
            -- says whether `values` is such a table: true after the copy
            -- below, false while `values` is the cached table itself
            -- (CSE fast path) or a table a getter returned by reference —
            -- the ARGS / query / body getters hand out their own
            -- per-request cache entry on a first resolution, which the
            -- old `will_mutate` pre-check never covered. The removal
            -- block copies before its first deletion when this is still
            -- false, so the O(n) copy is paid only by rules that actually
            -- have a target to remove (jit.p: ~16% of request CPU on
            -- scenario 02 when every rule re-copied the same ARGS map),
            -- and a removal can no longer bleed into another rule's view
            -- of the same variable through EITHER cache. The fast path
            -- stays behind `engine_fast_path` so it can be A/B-toggled;
            -- off, every cache read copies as before.
            local values_private = false
            if kong.ctx.plugin and kong.ctx.plugin.ka_variable_cache
               and kong.ctx.plugin.ka_variable_cache[variable] ~= nil then
                local cached = kong.ctx.plugin.ka_variable_cache[variable]
                if type(cached) == "table" then
                    if plugin_conf.engine_fast_path then
                        values = cached
                    else
                        local copy = {}
                        for k, v in pairs(cached) do copy[k] = v end
                        values = copy
                        values_private = true
                    end
                else
                    values = cached
                end
            end

            if private_debug_enabled then
                kong.log.inspect(rx_matched_values_cross_conditions)
            end

            if not values then
                -- Stage 3 fast path: precompiled per-variable resolver.
                -- compile_variable_resolver maps the variable string to
                -- a closure that calls the right helper directly with
                -- pattern-derived bits (arg names, header names, tx-var
                -- names) pre-extracted as upvalues. Skips the
                -- pattern-matching chain below. Returns nil for shapes
                -- the compiler doesn't whitelist (matched.value,
                -- group:N, count:*, complex multipart/xml/json/mcp);
                -- the engine then falls through to the dispatcher.
                local _used_resolver = false
                if condition._resolvers and condition._resolvers[var_idx] then
                    values, err = condition._resolvers[var_idx](self, rule)
                    _used_resolver = true
                end

                if not _used_resolver then
                -- if condition operator is not isSet or !isSet

                -- ModSec `TX:<name>` variable lookup → resolve from
                -- kong.ctx.plugin.tx_variables (populated by setvar actions
                -- during rule evaluation OR by handler:access from
                -- plugin_conf — see "CRS-setup-style knobs" in schema.lua).
                -- Seclang emits TX:NAME as `tx:<lowercase_name>`.
                if string_find(variable, "^tx:") then
                    local tx_name = variable:sub(4)
                    if kong.ctx.plugin.tx_variables
                       and kong.ctx.plugin.tx_variables[tx_name] ~= nil then
                        values = { [variable] = tostring(kong.ctx.plugin.tx_variables[tx_name]) }
                    end
                end

                -- ModSec `&VAR` count operator: prefix `count:` (set by seclang)
                -- evaluates to the number of values VAR resolves to. CRS
                -- uses this for "header missing" / "header present" patterns
                -- with numeric ops (`&X @eq 0`, `&X @gt 0`). Resolve the
                -- underlying variable recursively and return a scalar count.
                if string_find(variable, "^count:") then
                    local inner = variable:sub(7)
                    local probe = nil
                    if inner == "request.arg.value" then
                        probe = self:__get_values_request_args(false, rule.rule_control)
                    elseif inner == "request.arg.name" then
                        probe = self:__get_values_request_args(false, rule.rule_control)
                    elseif inner == "request.header.value" then
                        probe = self.__get_values_request_headers_all()
                    elseif string_find(inner, "^request%.header%.value:") then
                        probe = self.__get_values_request_header(inner)
                    elseif inner == "request.cookie.value" then
                        probe = self.__get_values_request_cookie(false)
                    elseif inner == "request.cookie.name"
                           or string_find(inner, "^request%.cookie%.value:")
                           or string_find(inner, "^request%.cookie%.name:") then
                        probe = self.__get_values_request_cookie_selector(inner)
                    elseif inner == "request.body" then
                        local rb = self.__get_values_request_body_scalars()
                        probe = rb and rb["request.body"] and rb or nil
                    elseif string_find(inner, "^request%.body%.multipart") then
                        probe = self.__get_values_request_body(false)
                        if probe then
                            local filtered = {}
                            for k, v in pairs(probe) do
                                if k == inner or string_find(k, "^" .. inner:gsub("[%-%.%%%+%*%?%[%]%(%)%^%$]", "%%%1") .. ":") then
                                    filtered[k] = v
                                end
                            end
                            probe = next(filtered) and filtered or nil
                        end
                    end
                    local count = 0
                    if type(probe) == "table" then
                        for _ in pairs(probe) do count = count + 1 end
                    end
                    values = { [variable] = tostring(count) }
                end

                if variable == "request.arg.value" then
                    values, err = self:__get_values_request_args(false, rule.rule_control)
                elseif variable == "request.arg.name" then
                    -- ModSec ARGS_NAMES → every arg key name (query + body
                    -- form-data + body multipart). Reuse the args getter
                    -- but filter keys to the `*.name:*` entries; we want
                    -- to match the NAMES, not the values.
                    local all_values, all_err = self:__get_values_request_args(false, rule.rule_control)
                    if all_values then
                        values = {}
                        for k, v in pairs(all_values) do
                            if string_find(k, "%.name:", 1, false) then
                                values[k] = v
                            end
                        end
                    end
                    err = all_err
                elseif string_find(variable, "^request%.arg%.value%:") then
                    local arg_name = escape_lua_pattern(string_match(variable, "^request%.arg%.value%:(.*)"))
                    local all_values, all_err = self:__get_values_request_args(false, rule.rule_control)
                    if all_values then
                        values = {}
                        for k, v in pairs(all_values) do
                            -- `:<name>:<n>` = an indexed duplicate of the same
                            -- argument (`a=1&a=2`): without it the second value
                            -- was invisible to a rule written for that name.
                            if string_find(k, "%." .. arg_name .. "$") or string_find(k, ":" .. arg_name .. "$")
                               or string_find(k, ":" .. arg_name .. ":%d+$") then
                                values[k] = v
                            end
                        end
                    end
                    err = all_err
                end

                -- ARGS_GET → request.query.value / request.query.name.
                -- ARGS_GET is the QUERY-STRING-ONLY arg set (vs ARGS which
                -- merges query + body). CRS rules like 921160 target
                -- ARGS_GET specifically to detect CRLF injection in
                -- query-arg names without inspecting POST bodies.
                -- The header_filter-phase inspection_table doesn't help
                -- here (access-phase rules need values NOW), so resolve
                -- directly from the urlencoded body_parser, which already
                -- URL-decodes keys+values and exposes CRLF bytes for
                -- detection regexes.
                if variable == "request.query.value" then
                    local qvals = _M.__get_values_request_query_value(false)
                    if qvals then
                        values = {}
                        for k, v in pairs(qvals) do
                            if string_find(k, "%.value:", 1, false) then
                                values[k] = v
                            end
                        end
                        if next(values) == nil then values = nil end
                    end
                elseif variable == "request.query.name" then
                    local qvals = _M.__get_values_request_query_value(false)
                    if qvals then
                        values = {}
                        for k, v in pairs(qvals) do
                            if string_find(k, "%.name:", 1, false) then
                                values[k] = v
                            end
                        end
                        if next(values) == nil then values = nil end
                    end
                elseif string_find(variable, "^request%.query%.value%:") then
                    local arg_name = escape_lua_pattern(string_match(variable, "^request%.query%.value%:(.*)"))
                    local qvals = _M.__get_values_request_query_value(false)
                    if qvals then
                        values = {}
                        for k, v in pairs(qvals) do
                            if string_find(k, ":" .. arg_name .. "$")
                               or string_find(k, ":" .. arg_name .. ":%d+$") then
                                values[k] = v
                            end
                        end
                        if next(values) == nil then values = nil end
                    end
                end

                if variable == "request.raw_path" then
                    values, err = self.__get_values_request_raw_path()
                end

                -- request.path — the NORMALIZED path, i.e. nginx's $uri, as
                -- opposed to request.raw_path (the path exactly as it came off
                -- the wire). Measured difference, not a guess:
                --   /x/../y   path=/x/y resolved to /y   raw_path=/x/../y
                --   /a%2Fb    path=/a%2Fb (nginx never    raw_path=/a%2Fb
                --             decodes an encoded slash)
                --   /%41      path=/A (decoded)           raw_path=/%41
                -- Neither is an alias of the other, and the choice matters:
                -- match raw_path to catch encoding/traversal evasion, path
                -- when you want the same view the upstream routes on.
                -- request.path was already published in the access-phase
                -- inspection_table (and as the %{request.path} macro) but had
                -- no branch here, so a rule targeting it resolved nothing and
                -- silently never matched.
                if variable == "request.path" then
                    if get_phase() ~= "init_worker" then
                        values = { ["request.path"] = tostring(request_get_path()) }
                    end
                end

                if variable == "request.path_with_query" then
                    if get_phase() ~= "init_worker" then
                        values = { ["request.path_with_query"] = tostring(request_get_path_with_query()) }
                    end
                end

                if variable == "request.method" then
                    if get_phase() ~= "init_worker" then
                        values = { ["request.method"] = tostring(request_get_method()) }
                    end
                end

                -- request.http_version — ModSec REQUEST_PROTOCOL. Emitted
                -- in the canonical "HTTP/X.Y" shape so it matches CRS's
                -- crs-setup.conf-derived allow-list (HTTP/1.0 HTTP/1.1 …).
                -- nginx normalises unknown HTTP versions to 1.1 BEFORE
                -- Karna sees them, so genuinely-rare versions reach Karna
                -- only when nginx is permissive about them (e.g. HTTP/4.0
                -- → 1.1, HTTP/0.9 → returned as 400 by nginx).
                if variable == "request.http_version" then
                    if get_phase() ~= "init_worker" then
                        local v = request_get_http_version()
                        if v then
                            values = { ["request.http_version"] = "HTTP/" .. tostring(v) }
                        end
                    end
                end

                -- request.line — full HTTP request line ("METHOD /uri HTTP/x.y").
                -- ModSec REQUEST_LINE. Used by CRS rules looking for invalid
                -- method tokens, version smuggling, etc.
                if variable == "request.line" then
                    if get_phase() ~= "init_worker" then
                        local line = ngx.var.request
                        if line then
                            values = { ["request.line"] = tostring(line) }
                        end
                    end
                end

                if variable == "request.basename" then
                    values, err = self.__get_values_basename()
                end

                if variable == "request.raw_query" then
                    values, err = self.__get_values_request_raw_query()
                end

                if variable == "request.remote_addr" then
                    values, err = self.__get_values_remote_addr()
                elseif variable == "request.forwarded_addr" then
                    values, err = self.__get_values_forwarded_addr()
                end

                if variable == "request.header.value" then
                    values, err = self.__get_values_request_headers_all()
                elseif string_find(variable, "^request%.header%.value:") then
                    values, err = self.__get_values_request_header(variable)
                end

                if variable == "request.cookie.value" then
                    values, err = self.__get_values_request_cookie(false)
                elseif variable == "request.cookie.name"
                       or string_find(variable, "^request%.cookie%.value:")
                       or string_find(variable, "^request%.cookie%.name:") then
                    values, err = self.__get_values_request_cookie_selector(variable)
                end

                -- response.* — resolve response signals in conditions
                -- (response.status / response.header.value[:name] /
                -- response.header.name[:name] / response.set_cookie.*).
                -- get_inspection_table() flattens these into the
                -- inspection_table during header_filter (see :4462+), so
                -- read them back from there. Three shapes, mirroring the
                -- request.* selectors: the exact key (response.status), a
                -- :<name> selector (response.header.value:host), and the
                -- collection form (response.header.value → every :<name>
                -- key under it). Access-phase rules run before the response
                -- exists, so the inspection_table holds no response.* key
                -- then and this resolves to nothing (a silent no-match) —
                -- response conditions only bite in header_filter.
                if string_find(variable, "^response%.") then
                    local pat
                    if string_find(variable, ":", 1, true) then
                        pat = "^" .. variable:gsub("([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1") .. "$"
                    elseif variable == "response.status" then
                        pat = "^response%.status$"
                    else
                        pat = "^" .. variable:gsub("([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1") .. ":"
                    end
                    local rows = self:__get_value_from_inspection_table(pat)
                    if rows and #rows > 0 then
                        values = {}
                        for _, row in pairs(rows) do
                            for k, v in pairs(row) do values[k] = v end
                        end
                        if next(values) == nil then values = nil end
                    end
                end

                -- request.body.multipart.name / .filename (no selector)
                -- → ModSec FILES_NAMES / (alongside FILES). Collect every
                -- multipart part's `name=` (or `filename=`) so the
                -- @rx/@within etc. operators can scan each part. The
                -- per-part variants (`.name:<part>`) hit the exact-match
                -- branch below.
                --
                -- request.body.multipart.file_head (no selector) → the first
                -- bytes of every uploaded file, duplicates included, so a rule
                -- can check magic bytes without knowing the field names.
                if variable == "request.body.multipart.name"
                   or variable == "request.body.multipart.filename"
                   or variable == "request.body.multipart.file_head" then
                    local body_values = self.__get_values_request_body(false)
                    -- A non-multipart body carries no multipart.* keys, so this
                    -- full-body pairs() scan would find nothing — skip it
                    -- (behaviour-identical to the empty result) unless the body
                    -- was actually routed as multipart. See request_has_multipart.
                    if body_values and request_has_multipart() then
                        local key_marker = (variable == "request.body.multipart.name") and "%.name:"
                            or (variable == "request.body.multipart.filename") and "%.filename:"
                            or "%.file_head:"
                        local collected = {}
                        for k, v in pairs(body_values) do
                            if string_find(k, "^request%.body%.multipart" .. key_marker) then
                                collected[k] = v
                            end
                        end
                        if next(collected) then values = collected end
                    end
                end

                -- Intentionally NOT multipart-gated: this is an O(1) direct
                -- lookup (body_values[variable]), not a full-body pairs() scan,
                -- so there is no per-arg cost to skip — and the memoised body
                -- getter is already resolved. Leave it open.
                if string_find(variable, "^request%.body%.multipart%.") then
                    local body_values = self.__get_values_request_body()
                    if body_values and body_values[variable] then
                        values = { [variable] = body_values[variable] }
                        -- A repeated part name is keyed `<name>:<n>` from the
                        -- second occurrence on: collect those too, or a rule
                        -- on `…value:a` / `…filename:a` never sees the second
                        -- `a`. A duplicate always comes with its first
                        -- occurrence, so the scan only runs when the plain key
                        -- exists (the O(1) miss above stays O(1)).
                        local dup_pattern = "^" .. escape_lua_pattern(variable) .. ":%d+$"
                        for k, v in pairs(body_values) do
                            if string_find(k, dup_pattern) then
                                values[k] = v
                            end
                        end
                    end
                end

                -- Karna-native multipart part header namespace. CRS rules that
                -- target ModSec's TX:/MULTIPART_HEADERS_*/ side-effect bag are
                -- bridged via replace_condition in coreruleset_fix.lua to point
                -- at one of these prefixes:
                --   request.body.multipart.part.header.value (every part header
                --     value, multi-value), or :<part>:<header> for a specific
                --     part/header
                --   request.body.multipart.part.content_type (shortcut for the
                --     common Content-Type case)
                if string_find(variable, "^request%.body%.multipart%.part%.") then
                    local body_values = self.__get_values_request_body(false)
                    -- Skip the full-body pairs() scan when no multipart body is
                    -- present (no part.* keys exist otherwise).
                    if body_values and request_has_multipart() then
                        local escaped = variable:gsub(
                            "([%-%.%%%+%*%?%[%]%(%)%^%$])", "%%%1"
                        )
                        local collected
                        for k, v in pairs(body_values) do
                            if k == variable
                               or string_find(k, "^" .. escaped .. ":")
                               or string_find(k, "^" .. escaped .. "%.") then
                                collected = collected or {}
                                collected[k] = tostring(v)
                            end
                        end
                        if collected then values = collected end
                    end
                end

                -- ModSec FILES → every multipart upload filename. Karna emits
                -- one .filename:<part_name> entry per uploaded part inside the
                -- structured body getter; this branch collects them as
                -- multi-value so a rule like CRS 933110 (matches `.php*`
                -- extensions in upload filenames) sees every filename at once.
                if variable == "request.file" then
                    local body_values = self.__get_values_request_body(false)
                    -- NOT multipart-gated: unlike the two branches above
                    -- (anchored to ^request.body.multipart, whose keys exist
                    -- ONLY for a multipart body), this scan matches an UNANCHORED
                    -- `%.filename:` / `%.filename%.`, which also picks up
                    -- JSON/urlencoded keys like request.body.json.value:a.filename.b.
                    -- Those exist on non-multipart bodies, so gating on
                    -- request_has_multipart() would skip a scan that can match —
                    -- and it wasn't a profiled hotspot anyway. Left ungated.
                    if body_values then
                        local picked = {}
                        for k, v in pairs(body_values) do
                            if string_find(k, "%.filename:", 1, false)
                               or string_find(k, "%.filename%.", 1, false) then
                                picked[k] = v
                            end
                        end
                        if next(picked) ~= nil then values = picked end
                    end
                end

                -- Scalar body variables. CRS rules routinely target
                -- REQUEST_BODY (the raw body as a single string) with
                -- @pmFromFile / @rx / libinjection_* to catch attacks
                -- regardless of body shape — urlencoded, JSON, XML, plain
                -- text, anything. The scalars getter is separate from
                -- __get_values_request_body so the ARGS namespace doesn't
                -- accidentally pick up the raw body.
                if variable == "request.body"
                   or variable == "request.body.length"
                   or variable == "request.body.processor" then
                    local scalars = self.__get_values_request_body_scalars()
                    if scalars and scalars[variable] ~= nil then
                        values = { [variable] = tostring(scalars[variable]) }
                    end
                end

                -- Flattened body structures (XML / JSON / urlencode). The body
                -- parsers in ka_body_parser produce entries keyed like
                -- `request.body.xml.value.1`, `request.body.xml.attr.value.2`,
                -- `request.body.json.value:foo`, `request.body.urlencode.value:bar`.
                -- A rule that targets the whole namespace (e.g. CRS XML:/*
                -- mapped to request.body.xml.value) wants every key whose
                -- name starts with the namespace prefix.
                if string_find(variable, "^request%.body%.xml%.")
                   or string_find(variable, "^request%.body%.json%.")
                   or string_find(variable, "^request%.body%.urlencode%.") then
                    local body_values = self.__get_values_request_body(false)
                    if body_values then
                        local escaped = variable:gsub("([%-%.%%%+%*%?%[%]%(%)%^%$])", "%%%1")
                        local collected
                        for k, v in pairs(body_values) do
                            if k == variable
                               or string_find(k, "^" .. escaped .. "[%.:]") then
                                collected = collected or {}
                                collected[k] = tostring(v)
                            end
                        end
                        if collected then values = collected end
                    end
                end

                -- MATCHED_VARS (ModSec) → matched.value in Karna. Used by
                -- chained rules to re-inspect the value(s) that matched in
                -- the preceding condition. We pull from the `matches` array
                -- of this rule evaluation (populated when a condition fires),
                -- exposing each match as `matched.value:<n>`. Without this
                -- branch chained rules like 944120 (chain) → 944120/2 never
                -- have a value to match against and the chain falls open
                -- (no rule fire), even when the upstream condition matched.
                if variable == "matched.value" then
                    if #matches > 0 then
                        values = {}
                        for n, m in ipairs(matches) do
                            if m and (m.matched_value_full ~= nil or m.matched_value ~= nil) then
                                -- prefer the untruncated value when the
                                -- operator stored it; fall back to the
                                -- 100-char log view for ops that don't
                                -- expose a full version yet.
                                values["matched.value:" .. n] = tostring(m.matched_value_full or m.matched_value)
                            end
                        end
                    end
                end

                -- TX variable with regex pattern (e.g. group_rx:rfi_parameter_.*)
                if string_find(variable, "^group_rx%:") then
                    local pattern = string_match(variable, "^group_rx%:(.*)")
                    if pattern and kong.ctx.plugin.tx_variables then
                        values = {}
                        for tx_name, tx_value in pairs(kong.ctx.plugin.tx_variables) do
                            if ngx_re_match(tx_name, pattern, "jo") then
                                values["tx." .. tx_name] = tx_value
                            end
                        end
                    end
                end

                if string.find(variable, "^group%:[0-9]+$") then
                    values = {[variable] = rx_matched_values_cross_conditions[variable]}
                end

                -- MCP variables: resolved straight from kong.ctx.plugin.mcp,
                -- which is populated in access phase by ka_mcp.parse_request().
                -- Supports any path under mcp.* via dotted lookup; the inspection
                -- table additionally has flattened mcp.params.<json-path> entries.
                if string_find(variable, "^mcp%.") then
                    local mcp = kong.ctx.plugin.mcp
                    if mcp then
                        local v
                        local short = variable:sub(5)
                        -- mcp.event.* — per-SSE-event variables, only set
                        -- while ka_mcp.body_filter is iterating events.
                        if short:sub(1,6) == "event." then
                            local ev = mcp.event
                            if ev then
                                local subpath = short:sub(7)
                                if subpath == "type" then v = ev.type
                                elseif subpath == "id"   then v = ev.id
                                elseif subpath == "data" then v = ev.data
                                elseif subpath == "retry" then v = ev.retry
                                elseif subpath == "jsonrpc_method" then
                                    v = ev.data_decoded and ev.data_decoded.method
                                elseif subpath == "jsonrpc_kind" then
                                    if ev.data_decoded then
                                        local ok, kind = ka_mcp._validate_jsonrpc(ev.data_decoded)
                                        if ok then v = kind end
                                    end
                                elseif subpath:sub(1,5) == "data." then
                                    v = ka_mcp._lookup_path(ev.data_decoded, subpath:sub(6))
                                end
                            end
                        -- Try direct top-level fields first.
                        elseif short == "transport"        then v = mcp.transport
                        elseif short == "protocol_version" then v = mcp.protocol_version
                        elseif short == "session_id"   then v = mcp.session_id
                        elseif short == "origin"       then v = mcp.origin
                        elseif short == "message_kind" then v = mcp.message_kind
                        elseif short == "method"       then v = mcp.method
                        elseif short == "id"           then v = mcp.id
                        elseif short == "is_streaming" then v = mcp.is_streaming
                        elseif short == "tool.name"    then v = mcp.tool and mcp.tool.name
                        elseif short == "resource.uri" then v = mcp.resource and mcp.resource.uri
                        elseif short == "prompt.name"  then v = mcp.prompt and mcp.prompt.name
                        elseif short == "client.name"     then v = mcp.client and mcp.client.name
                        elseif short == "client.version"  then v = mcp.client and mcp.client.version
                        elseif short == "server.name"     then v = mcp.server and mcp.server.name
                        elseif short == "server.version"  then v = mcp.server and mcp.server.version
                        elseif short == "error.code"      then v = mcp.error and mcp.error.code
                        elseif short == "error.message"   then v = mcp.error and mcp.error.message
                        else
                            -- Fall back to dotted-path lookup on params and tool.arguments.
                            v = ka_mcp._lookup_path(mcp, short)
                        end
                        if type(v) == "boolean" then v = v and "true" or "false" end
                        -- Always emit at least one entry so context-aware operators
                        -- like mcp_jsonrpc_valid still run when the request was
                        -- detected as MCP but the specific field is missing
                        -- (e.g. malformed envelope leaves mcp.method nil).
                        values = { [variable] = tostring(v or "") }
                    end
                end

                -- TLS telemetry + connection id (ka_tls): `tls.<field>` and
                -- `connection.id`, read from kong.ctx.plugin.tls /
                -- .connection_id populated at the top of access by
                -- ka_tls.populate. Plain scalars, booleans as "true"/"false",
                -- client lists as the colon-separated strings nginx renders.
                -- On a non-TLS request only tls.enabled ("false") and
                -- tls.capture_status ("not_tls") resolve; every other tls.*
                -- yields no entry (no match, isSet false). Read-only.
                if variable == "connection.id" or string_find(variable, "^tls%.") then
                    local tls_v = ka_tls.resolve_variable(variable)
                    if tls_v ~= nil then
                        values = { [variable] = tls_v }
                    end
                end

                -- time.*: the instant pinned at the start of the request, in
                -- the service's `time_zone` (ka_time). Strings.
                if ka_time.VARIABLES[variable] then
                    local time_v = ka_time.value(kong.ctx.plugin, variable)
                    if time_v ~= nil then
                        values = { [variable] = time_v }
                    end
                end

                -- Redis inspection: the variable IS a Redis key/dataset
                -- (`redis.<key>`, macros allowed in the key). The OPERATOR
                -- picks the command: isSet→EXISTS, eq/rx/gt/...→GET, and the
                -- membership ops (redis_sismember/redis_hexists) do the test
                -- themselves (they get the resolved key as their value). Off
                -- unless redis_inspect_enabled. NOT cached in ka_variable_cache
                -- (the resolved value is command-dependent — see the write guard).
                if string_find(variable, "^redis%.") then
                    if plugin_conf.redis_inspect_enabled then
                        local rconf = get_redis_conf(plugin_conf)
                        local key, key_absent = self:__resolve_redis_key_macros(variable:sub(7))  -- after "redis."
                        local rop = condition.op or ""
                        if rop:sub(1, 1) == "!" then rop = rop:sub(2) end
                        if key_absent then
                            -- A per-client macro in the key (a cookie, a
                            -- Set-Cookie value) has no value for this request.
                            -- The write side skipped the same key, so there is
                            -- nothing to look up, and the request is not
                            -- "absent from the set" either: it is unknown.
                            -- Neither `isSet` nor `!isSet` may match, whatever
                            -- `redis_on_error` says (Redis was never asked).
                            values = {}
                            _ka_redis_unknown = true
                        elseif rop == "redis_sismember" or rop == "redis_hexists" then
                            -- the operator runs the redis command; hand it the key
                            values = { [variable] = key }
                        elseif rop == "isSet" then
                            local res, rerr = utils:redis_inspect_read(rconf, "exists", key)
                            if rerr then
                                -- Three states, not two. Mapping an unreadable
                                -- Redis onto present/absent was safe while only
                                -- the positive `isSet` existed (a ban check:
                                -- fail_closed → pretend the ban is there → deny).
                                -- It inverts under negation: an allowlist rule
                                -- (`!isSet` on redis.allow:<ip>) would deny on
                                -- `skip`/`fail_open` — turning a Redis outage into
                                -- a total outage — and allow on `fail_closed`,
                                -- the opposite of both settings. So flag the read
                                -- as unknown and let the operator decide per
                                -- `on_error`, in terms of the rule's decision
                                -- rather than the key's presence.
                                local negated_form = is_negated_isset(condition)
                                if rconf.on_error == "fail_closed" then
                                    -- Make the condition MATCH, whichever way it
                                    -- is written. The negated form matches on
                                    -- absence, so hand it absence and let the
                                    -- absence path stay armed.
                                    values = negated_form and {} or { [variable] = "1" }
                                    _ka_redis_unknown = false
                                else
                                    -- skip / fail_open: the condition must NOT
                                    -- match. An empty map already blocks the
                                    -- positive form; the flag disarms the
                                    -- absence path for the negated one.
                                    values = {}
                                    _ka_redis_unknown = true
                                end
                            else
                                values = (res == 1) and { [variable] = "1" } or {}
                            end
                        else
                            -- value operators (eq/rx/contains/gt/...): GET then compare
                            local res, rerr = utils:redis_inspect_read(rconf, "get", key)
                            if rerr or res == nil or res == ngx.null then
                                values = {}   -- skip / absent → no match
                            else
                                values = { [variable] = tostring(res) }
                            end
                        end
                    else
                        -- Feature switched off: the key was never consulted, so
                        -- this is "unknown" for the same reason an unreachable
                        -- Redis is. Folding it into absence would make an
                        -- allowlist rule deny every request the moment someone
                        -- flips redis_inspect_enabled off — a config change far
                        -- away from the rule, with no signal tying the two.
                        values = nil
                        _ka_redis_unknown = true
                    end
                end
                end  -- close `if not _used_resolver` (stage 3)

                -- `ka_variable_cache` write — store the freshly
                -- resolved variable map. We write a SHALLOW COPY so
                -- subsequent mutations of the live `values` table
                -- (remove_target_from_all_rules, ids_targets[rule.id])
                -- don't bleed into the cached entry. Pairs with the
                -- copy-on-read above.
                if values and kong.ctx.plugin and kong.ctx.plugin.ka_variable_cache
                   and kong.ctx.plugin.ka_variable_cache[variable] == nil
                   and not string_find(variable, "^redis%.") then  -- redis reads are command-dependent, never cache by variable string
                    if type(values) == "table" then
                        local snapshot = {}
                        for k, v in pairs(values) do snapshot[k] = v end
                        kong.ctx.plugin.ka_variable_cache[variable] = snapshot
                    else
                        kong.ctx.plugin.ka_variable_cache[variable] = values
                    end
                end

            end

            --kong.log.inspect(values)

            -- "The variable resolved to nothing", captured BEFORE the rule-control
            -- removal block below. That block deletes ctl-excluded keys from
            -- `values` and then collapses an emptied table to `nil`, so after it
            -- runs "nothing to match on" is ambiguous: it means either the request
            -- genuinely carries no such variable, or an exclusion took the target
            -- away. Only the first is absence.
            --
            -- `!isSet` (the documented way to spell "variable is absent", see
            -- docs/rules.html) is the one operator that has to tell them apart:
            -- absence must fire it, an exclusion must keep skipping the condition
            -- exactly as it does for every other operator. Everything reaching
            -- here with no values — an unrecognised variable name, a response.*
            -- variable read in the access phase — counts as absence. Unknown
            -- names are reported at rule load instead (ka_compile
            -- .is_known_condition_variable), not here.
            --
            -- Redis is the exception, and it sets this flag itself: an unreachable
            -- Redis (or `redis_inspect_enabled = false`) is "unknown", not
            -- "absent", so folding it into absence would turn a Redis outage into
            -- a total outage and would invert the configured `redis_on_error`.
            local resolved_absent = (values == nil)
                                    or (type(values) == "table" and next(values) == nil)
            if _ka_redis_unknown then
                resolved_absent = false
            end

            if kong.ctx and kong.ctx.plugin then
                -- The ctl:* store is created by handler.lua:access, and access has
                -- early exits that return before it exists — the sibling-cache
                -- short-circuit, the reserved /.well-known/karna path, the
                -- profiling trigger, the ignore_from_local_ips skip. `header_filter`
                -- runs for those requests anyway, so a response-phase rule reached
                -- this block with `rule_controls` nil and the two sub-blocks below
                -- indexed a field of it: a hard error inside header_filter, which
                -- nginx cannot turn into a response because the headers were never
                -- flushed. The client saw the connection hang and die with no status
                -- line at all — on exactly one path, which reads like a protocol
                -- fault rather than a nil field.
                --
                -- Bound once and guarded here rather than initialised earlier in
                -- access: the store is created AFTER the always-on validation gates
                -- on purpose, so no ctl:* directive can switch them off, and that
                -- ordering is a security property worth more than the two lines it
                -- saves here. No store simply means no controls to apply.
                local _rc = kong.ctx.plugin.rule_controls

                -- Own the table before the first deletion (see `values_private`
                -- at the cache read above). One boolean expression per variable
                -- on a request with no exclusion; one shallow copy per rule that
                -- actually has a target to strip — by id, for all rules, by tag,
                -- or from a load-time name / pattern control.
                if type(values) == "table" and not values_private
                   and (rc_remove_patterns or rc_remove_names or rc_tag_names
                        or (_rc and (#_rc.remove_target_from_all_rules > 0
                                     or (_rc.ids_targets and _rc.ids_targets[rule.id] ~= nil)))) then
                    local copy = {}
                    for k, v in pairs(values) do copy[k] = v end
                    values = copy
                    values_private = true
                end

                if _rc and values and #_rc.remove_target_from_all_rules > 0 then
                    -- Drop every ctl-excluded target (ruleRemoveTargetByTag on
                    -- the OWASP_CRS tag → applies to all rules). Name-based +
                    -- namespace-gated match (see remove_ctl_target).
                    for _,remove_target in pairs(_rc.remove_target_from_all_rules) do
                        remove_ctl_target(values, remove_target, variable)
                    end
                    if next(values) == nil then values = nil end
                end

                -- Per-(rule_id, target) removal — CRS `ctl:ruleRemoveTargetById=<id>;<target>`
                -- populates rule_controls.ids_targets[<id>] = { target1, target2, ... }
                -- in handler.lua when a plugin rule fires. Drop those target
                -- entries from `values` so the current rule never sees them.
                if _rc and values and _rc.ids_targets
                   and _rc.ids_targets[rule.id] then
                    for _, t in pairs(_rc.ids_targets[rule.id]) do
                        remove_ctl_target(values, t, variable)
                    end
                    if next(values) == nil then values = nil end
                end

                -- Pattern / exact-name target removal (collected once at
                -- the top of this function from the rule's rule_control).
                if values and rc_remove_patterns then
                    for k in pairs(values) do
                        for _, p in pairs(rc_remove_patterns) do
                            if string_match(k, p) then
                                values[k] = nil
                                break
                            end
                        end
                    end
                end
                if values and rc_remove_names then
                    for _, nm in pairs(rc_remove_names) do
                        remove_ctl_target(values, nm, variable)
                    end
                end
                -- ctl:ruleRemoveTargetByTag on a non-OWASP_CRS tag, collected at
                -- the top of this function from rule_controls.tags for the tags
                -- THIS rule carries. Same name-based, namespace-gated removal
                -- the by-id and OWASP_CRS paths use, so an exclusion and a rule
                -- always look at exactly the same keys.
                if values and rc_tag_names then
                    for _, nm in pairs(rc_tag_names) do
                        remove_ctl_target(values, nm, variable)
                    end
                end
                if values and next(values) == nil then values = nil end
            end

            -- `!isSet` — the absence match. This is the one operator whose match
            -- IS "the variable resolved to nothing", so it cannot be evaluated
            -- inside the per-value loop below: that loop never runs when there
            -- are no values. Handled here, after the rule-control removal block
            -- has had its say (an excluded target is not an absent variable) and
            -- before the value machinery that has nothing to chew on.
            --
            -- Counting mirrors the positive path exactly: one increment per
            -- condition (never per variable — see condition_already_counted), so
            -- several variables in one condition read as "at least one absent".
            -- Then `break` moves on to the NEXT condition instead of jumping to
            -- the end, which is what makes `!isSet` usable as one link of a
            -- chain; the jump only happens once every condition is satisfied.
            if resolved_absent and is_negated_isset(condition) then
                matches[#matches+1] = {
                    matched_on = table.concat(condition.variables, ","),
                    matched_value = ""
                }
                if private_debug_enabled then
                    kong.log.debug("----> Rule " .. tostring(rule.id) .. " matched condition "
                                   .. tostring(i) .. " on ABSENT variable " .. tostring(variable))
                end
                if not condition_already_counted then
                    matched_conditions = matched_conditions + 1
                    condition_already_counted = true
                end
                if matched_conditions == #rule.conditions then
                    goto all_conditions_matched
                end
                break
            end

            -- Macro-presence flags, computed ONCE per condition and
            -- memoised on the (cached, shared) condition table. The
            -- four macro families below (%{group:N}, %{request_headers.X},
            -- %{tx.X}, %{ARGS.X}) are detected with Lua-pattern
            -- `string.find` — and `condition.value` is static, so
            -- running those finds inside the per-value inner loop was
            -- ~68% of total request CPU on benign traffic (jit.p,
            -- 2026-05-26). Memoising the booleans turns each per-value
            -- check into a single table lookup; the expensive
            -- substitution branches only run for the handful of rules
            -- that actually carry a macro. Writing the memo on the
            -- shared condition table is race-safe: the value is a pure
            -- function of condition.value, identical across workers.
            local mflags = condition._ka_macro_flags
            if mflags == nil then
                local cv = condition.value or ""
                mflags = {
                    grp  = string.find(cv, "%%%{group%:", 1, false) ~= nil,
                    hdr  = string.find(cv, "%%%{request_headers%.", 1, false) ~= nil,
                    tx   = string.find(cv, "%%{tx%.", 1, false) ~= nil,
                    args = string.find(cv, "%%{[Aa][Rr][Gg][Ss][%.:]", 1, false) ~= nil,
                    -- request-context macros (%{remote_addr}, %{request.*}) in the
                    -- needle — used by Redis membership rules (e.g. is the client IP
                    -- in a banned set). Resolved via __resolve_reqctx_only.
                    ctx  = (string.find(cv, "%%{remote_addr}", 1, true) ~= nil)
                           or (string.find(cv, "%%{request%.", 1, false) ~= nil)
                           or (string.find(cv, "%{time.", 1, true) ~= nil),
                }
                condition._ka_macro_flags = mflags
            end

            if values then
                local loop_counter = 0
                local rule_condition_has_matched, matched_table = false, nil
                for variable_name,orig_value in pairs(values) do
                    loop_counter = loop_counter + 1
                    local condition_value_resolved = condition.value
                    if mflags.ctx then
                        condition_value_resolved = self:__resolve_reqctx_only(condition_value_resolved)
                    end

                    -- apply transformation_functions
                    local value_to_match_on = orig_value
                    local multi_match_values = {}
                    -- Transform-cache hoist: resolve the per-request transform
                    -- cache once for this condition's whole value loop and
                    -- thread it down, instead of a kong.ctx.plugin ctx-__index
                    -- hit per transform step.
                    local txc = kong.ctx.plugin.ka_tx_cache
                    if txc == nil then txc = {}; kong.ctx.plugin.ka_tx_cache = txc end
                    if condition._tchain then
                        -- Stage 2 fast path: precompiled chain function
                        -- (ka_compile.compile_transform_chain) with each
                        -- transform step unrolled. Semantics verbatim
                        -- from the fallback loop below.
                        local mt
                        value_to_match_on, mt = condition._tchain(self, orig_value, condition.multi_match, txc)
                        if mt then multi_match_values = mt end
                    elseif condition.transform then
                        -- Fallback transform loop. Guarded against a nil
                        -- `transform` field: seclang always emits a table
                        -- (possibly empty), but hand-written JSON rules may
                        -- omit `transform` entirely, in which case this is a
                        -- no-op (value passes through untransformed) rather
                        -- than a pairs(nil) crash. _tchain stays unset for an
                        -- empty/nil transform list (see ka_compile), so this
                        -- branch is the only place that nil is observed.
                        for _,tfunc in pairs(condition.transform) do
                            if type(value_to_match_on) == "string" then
                                value_to_match_on = self:__apply_transformation(tfunc, value_to_match_on, txc)
                                if condition.multi_match then
                                    table_insert(multi_match_values, value_to_match_on)
                                end
                            else
                                if private_debug_enabled then
                                    kong.log.debug("Value is not a string, skipping transformation function " .. tostring(tfunc))
                                end
                            end
                        end
                    end

                    -- convert %{group:[0-9]+} on value_to_match_on to the value of corresponding rx_matched_values_cross_conditions
                    if mflags.grp and string.find(condition_value_resolved, "%%%{(group%:[0-9]+)%}") then
                        if private_debug_enabled then
                            kong.log.debug("--------> condition_value_resolved before replacement: " .. tostring(condition_value_resolved))
                        end

                        for rx_group in string.gmatch(condition_value_resolved, "%%%{(group%:[0-9]+)%}") do
                            if private_debug_enabled then
                                kong.log.debug("--------> rx_group in condition_value_resolved: " .. tostring(rx_group))
                            end
                            if rx_matched_values_cross_conditions[rx_group] then
                                condition_value_resolved = string.gsub(condition_value_resolved, "%%%{" .. rx_group .. "%}", rx_matched_values_cross_conditions[rx_group])
                                if private_debug_enabled then
                                    kong.log.debug("Replaced " .. tostring(rx_group) .. " in condition_value_resolved resulting in value: " .. tostring(condition_value_resolved))
                                end
                            end
                        end
                    end

                    -- resolve %{request_headers.<name>} macros in condition_value_resolved
                    if mflags.hdr then
                        for header_name in string.gmatch(condition_value_resolved, "%%%{request_headers%.([^}]+)%}") do
                            local header_value = request_get_header(header_name)
                            if header_value then
                                -- Escape Lua-pattern magic chars in the header name
                                -- (e.g. the `-` in x-api-key / content-type) so the
                                -- replacement actually matches, and use a function
                                -- replacement so a `%` in the header value is literal.
                                local esc = string_gsub(header_name, "[%(%)%.%%%+%-%*%?%[%]%^%$]", "%%%1")
                                condition_value_resolved = string.gsub(
                                    condition_value_resolved,
                                    "%%%{request_headers%." .. esc .. "%}",
                                    function() return header_value end
                                )
                            end
                        end
                    end

                    -- resolve %{tx.*} variables from plugin_conf
                    if plugin_conf and mflags.tx then
                        if string.find(condition_value_resolved, "%%{tx%.allowed_request_content_type_charset}") then
                            -- CRS convention: each charset entry is pipe-
                            -- wrapped (`|utf-8|`) and cond1's setvar wraps
                            -- the captured charset the same way
                            -- (`tx.content_type_charset=|%{tx.1}|`). The
                            -- @within match relies on both sides having
                            -- matching `|X|` shape. Karna's
                            -- plugin_conf.request_content_type_charset_allowed
                            -- stores bare names ("utf-8", …); wrap here.
                            local vals = ""
                            for _, cs in pairs(plugin_conf.request_content_type_charset_allowed) do
                                vals = vals .. " |" .. cs .. "|"
                            end
                            condition_value_resolved = string_gsub(condition_value_resolved, "%%{tx%.allowed_request_content_type_charset}", vals)
                        end
                        if string.find(condition_value_resolved, "%%{tx%.allowed_http_versions}") then
                            -- CRS canonical (crs-setup.conf 900430):
                            -- `HTTP/1.0 HTTP/1.1 HTTP/2 HTTP/2.0 HTTP/3 HTTP/3.0`.
                            -- Matches `request.http_version` which Karna
                            -- emits in the same "HTTP/X.Y" shape so
                            -- @within compares like-for-like.
                            condition_value_resolved = string_gsub(condition_value_resolved, "%%{tx%.allowed_http_versions}", "HTTP/1.0 HTTP/1.1 HTTP/2 HTTP/2.0 HTTP/3 HTTP/3.0")
                        end
                        if string.find(condition_value_resolved, "%%{tx%.restricted_extensions}") then
                            -- CRS convention: tx.restricted_extensions is a
                            -- space-separated list of entries shaped like
                            -- ".bak/" (leading dot, trailing slash — see CRS
                            -- crs-setup.conf 900-EXCLUSION-RULES-BEFORE-CRS).
                            -- Rules compare against `tx.extension=.%{tx.1}/`
                            -- (set in 920440 cond1) so both sides need the
                            -- `.X/` shape for @within to match. Karna's
                            -- plugin_conf.restricted_extensions stores bare
                            -- words ("bak", "asa", …) for user convenience;
                            -- we wrap each here.
                            local vals = ""
                            for _, ext in pairs(plugin_conf.restricted_extensions) do
                                vals = vals .. " ." .. ext .. "/"
                            end
                            condition_value_resolved = string_gsub(condition_value_resolved, "%%{tx%.restricted_extensions}", vals)
                        end
                        if string.find(condition_value_resolved, "%%{tx%.allowed_request_content_type}") then
                            -- Same pipe-wrap convention as the charset list
                            -- — cond1 of 920420 stores
                            -- `tx.content_type=|%{tx.0}|`, so the allow-list
                            -- side must wrap with `|X|` too for @within to
                            -- match.
                            local vals = ""
                            for _, ct in pairs(plugin_conf.request_content_type_allowed) do
                                vals = vals .. " |" .. ct .. "|"
                            end
                            condition_value_resolved = string_gsub(condition_value_resolved, "%%{tx%.allowed_request_content_type}", vals)
                        end
                        if string.find(condition_value_resolved, "%%{tx%.restricted_headers_basic}") then
                            local vals = ""
                            for _, h in pairs(plugin_conf.request_headers_denied) do
                                vals = vals .. " " .. h
                            end
                            condition_value_resolved = string_gsub(condition_value_resolved, "%%{tx%.restricted_headers_basic}", vals)
                        end
                        -- resolve dynamic TX variables from tx_variables store
                        condition_value_resolved = string_gsub(condition_value_resolved, "%%{tx%.([^}]+)}", function(tx_name)
                            if kong.ctx.plugin.tx_variables and kong.ctx.plugin.tx_variables[tx_name] then
                                return kong.ctx.plugin.tx_variables[tx_name]
                            end
                            return ""
                        end)
                    end

                    -- resolve `%{ARGS.<name>}` / `%{ARGS:<name>}`
                    -- macros against the request's arg map. Used by
                    -- 920650 chain cond2 (`REQUEST_METHOD !@streq
                    -- %{ARGS._method}`) — without this, the macro
                    -- stays literal and the streq compares "POST"
                    -- against "%{args._method}", producing a false
                    -- positive on every benign request that posts
                    -- a `_method` parameter (e.g. GitLab logout).
                    --
                    -- `__get_values_request_args` returns the merged
                    -- query + body args, but its keys carry the
                    -- source-namespace prefix (`request.query.value:foo`,
                    -- `request.body.urlencode.value:foo`, …) — there
                    -- is no flat `request.arg.value:` key in the
                    -- result. Match the desired arg name by suffix:
                    -- look for any key ending in `.value:<name>` or
                    -- `:<name>` and use the first match.
                    if mflags.args and string.find(condition_value_resolved, "%%{[Aa][Rr][Gg][Ss][%.:][^}]+}") then
                        local arg_values = _M.__get_values_request_args(self, nil, rule.rule_control)
                        condition_value_resolved = string_gsub(condition_value_resolved, "%%{[Aa][Rr][Gg][Ss][%.:]([^}]+)}", function(arg_name)
                            if not arg_values then return "" end
                            local target = arg_name:lower()
                            local val_suffix = ".value:" .. target
                            for k, v in pairs(arg_values) do
                                if string_find(k, val_suffix, 1, true) then
                                    local tail_pos = string.find(k, val_suffix, 1, true)
                                    if tail_pos and tail_pos + #val_suffix - 1 == #k then
                                        return tostring(v)
                                    end
                                end
                            end
                            return ""
                        end)
                    end

                    rule_condition_has_matched, matched_table = false, nil

                    -- build list of values to try matching on
                    -- with multi_match, try each intermediate transformation result
                    local values_to_try = { value_to_match_on }
                    if condition.multi_match and #multi_match_values > 0 then
                        values_to_try = multi_match_values
                    end

                    -- Normalize the operator: Karna's canonical form is
                    -- `{op = "<base>", negated = true|false}`. ModSecurity-
                    -- style legacy form `op = "!<base>"` is still accepted
                    -- (SecLang parsing, hand-written JSON local rules,
                    -- coreruleset_fix entries written before the rename) —
                    -- we strip the `!` and flip `negated` so the dispatch
                    -- below only has to think about one shape.
                    local op_base = condition.op or ""
                    local negated = condition.negated == true
                    if op_base:sub(1, 1) == "!" then
                        op_base = op_base:sub(2)
                        negated = true
                    end

                    for _,try_value in pairs(values_to_try) do
                        if private_debug_enabled then
                            kong.log.debug("----> try_value on " .. variable_name .. ": [" .. tostring(try_value) .. "] (len=" .. tostring(#tostring(try_value)) .. ")")
                        end
                        -- operators
                        if op_base == "isSet" and not negated then
                            rule_condition_has_matched, matched_table = self.__match_op_isset(values)
                        end
                        if op_base == "beginsWith" then
                            local fn = negated and self.__match_op_beginswith_negative or self.__match_op_beginswith
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "rx" then
                            -- Lua prefilter: a POSITIVE rx can match try_value
                            -- only if one of its required literals is present
                            -- (case-folded). A cheap string.find gate skips the
                            -- expensive ngx.re.match when they're absent. Literals
                            -- are extracted+memoised per condition; patterns we
                            -- can't soundly reduce (macros / no depth-0 literal /
                            -- negated) are never gated → fall through to the regex
                            -- (fail-open). We gate the SHARED lowercased value
                            -- (via the cached lowercase transform) so it's sound
                            -- for (?i) patterns and reused across rules.
                            local run_rx = true
                            if not negated then
                                local pf = condition._ka_pf_lits
                                if pf == nil then
                                    pf = pf_extract_literals(condition.value) or false
                                    condition._ka_pf_lits = pf
                                end
                                if pf then
                                    local lv = self:__apply_transformation("lowercase", try_value)
                                    local present = false
                                    for li = 1, #pf do
                                        if string_find(lv, pf[li], 1, true) then
                                            present = true; break
                                        end
                                    end
                                    run_rx = present
                                end
                            end
                            if run_rx then
                                local fn = negated and self.__match_op_rx_negative or self.__match_op_rx
                                rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved, condition._re2_re)
                                if not negated and rule_condition_has_matched and matched_table then
                                    for krx,vrx in pairs(matched_table) do
                                        local m = string.match(krx, "^matched%_group%_([0-9]+)$")
                                        if m then
                                            rx_matched_values_cross_conditions["group:" .. m] = vrx
                                        end
                                    end
                                end
                            else
                                rule_condition_has_matched, matched_table = false, nil
                            end
                        end
                        if op_base == "libinjection_xss" then
                            local fn = negated and self.__match_op_libinjection_xss_negative or self.__match_op_libinjection_xss
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value)
                        end
                        if op_base == "libinjection_sqli" then
                            local fn = negated and self.__match_op_libinjection_sqli_negative or self.__match_op_libinjection_sqli
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value)
                        end
                        -- Redis membership: try_value is the resolved Redis key
                        -- (handed over by the redis.* variable branch);
                        -- condition_value_resolved is the member/field needle.
                        if op_base == "redis_sismember" then
                            local fn = negated and self.__match_op_redis_sismember_negative or self.__match_op_redis_sismember
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "redis_hexists" then
                            local fn = negated and self.__match_op_redis_hexists_negative or self.__match_op_redis_hexists
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "pm" then
                            local fn = negated and self.__match_op_pm_negative or self.__match_op_pm
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "pmFromFile" then
                            local fn = negated and self.__match_op_pmFromFile_negative or self.__match_op_pmFromFile
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "eq" then
                            local fn = negated and self.__match_op_eq_negative or self.__match_op_eq
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "lt" then
                            local fn = negated and self.__match_op_lt_negative or self.__match_op_lt
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "gt" then
                            local fn = negated and self.__match_op_gt_negative or self.__match_op_gt
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "ge" then
                            local fn = negated and self.__match_op_ge_negative or self.__match_op_ge
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "le" then
                            local fn = negated and self.__match_op_le_negative or self.__match_op_le
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "contains" then
                            local fn = negated and self.__match_op_contains_negative or self.__match_op_contains
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "ipMatch" then
                            local fn = negated and self.__match_op_ipmatch_negative or self.__match_op_ipmatch
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "validateByteRange" then
                            local fn = negated and self.__match_op_validateByteRange_negative or self.__match_op_validateByteRange
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "validateUrlEncoding" then
                            local fn = negated and self.__match_op_validateUrlEncoding_negative or self.__match_op_validateUrlEncoding
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "validateUtf8Encoding" then
                            local fn = negated and self.__match_op_validateUtf8Encoding_negative or self.__match_op_validateUtf8Encoding
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "unconditionalMatch" then
                            rule_condition_has_matched, matched_table = self.__match_op_unconditionalmatch(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "endsWith" then
                            local fn = negated and self.__match_op_endswith_negative or self.__match_op_endswith
                            rule_condition_has_matched, matched_table = fn(variable_name, try_value, condition_value_resolved)
                        end
                        if op_base == "within" then
                            local within_values = {}
                            for w in string_gmatch(condition_value_resolved, "%S+") do
                                table_insert(within_values, w)
                            end
                            local found = false
                            for _, wv in pairs(within_values) do
                                local escaped = string_gsub(wv, "([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1")
                                if string_match(try_value, "^" .. escaped .. "$") then
                                    found = true
                                    break
                                end
                            end
                            if found ~= negated then
                                rule_condition_has_matched = true
                                matched_table = { matched_on = variable_name, matched_value = try_value }
                            end
                        end
                        if condition.op == "mcp_method_in" then
                            -- Glob match against a space-separated list of patterns.
                            -- Patterns: literal | "tools/*" | "notifications/**".
                            local patterns = {}
                            for w in string_gmatch(tostring(condition_value_resolved or ""), "%S+") do
                                table_insert(patterns, w)
                            end
                            if try_value and ka_mcp._method_matches(tostring(try_value), patterns) then
                                rule_condition_has_matched = true
                                matched_table = { matched_on = variable_name, matched_value = try_value }
                            end
                        end
                        if condition.op == "mcp_jsonrpc_valid" then
                            -- Match if the envelope is INVALID. No-op if no MCP context.
                            local mcp = kong.ctx.plugin.mcp
                            if mcp and mcp._raw then
                                local decoded = cjson_safe.decode(mcp._raw)
                                local ok = decoded and ka_mcp._validate_jsonrpc(decoded)
                                if not ok then
                                    rule_condition_has_matched = true
                                    matched_table = { matched_on = variable_name, matched_value = "invalid_envelope" }
                                end
                            end
                        end
                        -- /operators

                        if rule_condition_has_matched then
                            break
                        end
                    end

                    if rule_condition_has_matched then
                        matches[#matches+1] = matched_table
                        if private_debug_enabled then
                            kong.log.debug("----> Rule " .. tostring(rule.id) .. " matched on condition " .. tostring(i) .. " with value: " .. tostring(value_to_match_on))
                        end
                        if not condition_already_counted then
                            matched_conditions = matched_conditions + 1
                            condition_already_counted = true
                        end

                        -- execute setvar actions to populate TX variables for chained conditions
                        if rule.action and rule.action.setvar and kong.ctx.plugin.tx_variables then
                            for _, sv in pairs(rule.action.setvar) do
                                local resolved_name = sv.var_name
                                local resolved_value = sv.var_value
                                -- resolve %{MATCHED_VAR_NAME}
                                resolved_name = string_gsub(resolved_name, "%%{MATCHED_VAR_NAME}", variable_name)
                                -- resolve %{tx.N} (regex capture groups)
                                resolved_value = string_gsub(resolved_value, "%%{tx%.(%d+)}", function(n)
                                    return rx_matched_values_cross_conditions["group:" .. n] or ""
                                end)
                                -- resolve %{ARGS.<name>} / %{ARGS:<name>}.
                                -- CRS 922100 stitches the multipart
                                -- `_charset_` part's body into a tx
                                -- variable via this macro before the
                                -- chain's @within check runs; without
                                -- resolution the literal macro text
                                -- ends up in TX and the rule misfires.
                                if string.find(resolved_value, "%%{[Aa][Rr][Gg][Ss][%.:][^}]+}") then
                                    local arg_values = _M.__get_values_request_args(self, nil, rule.rule_control)
                                    resolved_value = string_gsub(resolved_value, "%%{[Aa][Rr][Gg][Ss][%.:]([^}]+)}", function(arg_name)
                                        if not arg_values then return "" end
                                        local target = arg_name:lower()
                                        local val_suffix = ".value:" .. target
                                        for k, v in pairs(arg_values) do
                                            local tail_pos = string.find(k, val_suffix, 1, true)
                                            if tail_pos and tail_pos + #val_suffix - 1 == #k then
                                                return tostring(v)
                                            end
                                        end
                                        return ""
                                    end)
                                end
                                -- resolve %{tx.<name>} dynamic lookups
                                -- (non-numeric) for setvar self-reference
                                -- patterns like
                                -- `tx.foo=foo,%{tx.foo}`.
                                if string.find(resolved_value, "%%{tx%.[%w_]+}") then
                                    resolved_value = string_gsub(resolved_value, "%%{tx%.([%w_]+)}", function(tx_name)
                                        return tostring(kong.ctx.plugin.tx_variables[tx_name] or "")
                                    end)
                                end
                                -- skip anomaly score variables
                                if not string_find(resolved_name, "anomaly_score") then
                                    kong.ctx.plugin.tx_variables[resolved_name] = resolved_value
                                    if private_debug_enabled then
                                        kong.log.debug("----> setvar: tx." .. resolved_name .. " = " .. resolved_value)
                                    end
                                end
                            end
                        end

                        if matched_conditions == #rule.conditions then
                            goto all_conditions_matched
                        end
                    end
                end

                -- (The `!isSet` absence match used to live here, guarded by
                -- `loop_counter == 0`. It was unreachable: the rule-control block
                -- collapses an emptied values table to nil, so `values` truthy
                -- always means at least one value and this loop always ran at
                -- least once. It also jumped straight to the end of the rule,
                -- which broke chains. Both are fixed at the absence check above.)
            else
                if private_debug_enabled then
                    kong.log.debug("No values found for variable " .. tostring(variable) .. " in condition " .. tostring(i) .. " of rule " .. tostring(rule.id))
                end
            end
        end
    end

    ::all_conditions_matched::

    if matched_conditions > 0 then
        if rule_conditions == matched_conditions then
            if private_debug_enabled then
                kong.log.debug("Rule " .. tostring(rule.id) .. " matched on all conditions: " .. tostring(matched_conditions) .. " / " .. tostring(rule_conditions))
            end
            return true, matches
        else
            if private_debug_enabled then
                kong.log.debug("Rule " .. tostring(rule.id) .. " matched on " .. tostring(matched_conditions) .. " / " .. tostring(rule_conditions) .. " conditions")
            end
            return false, matches
        end
    else
        if private_debug_enabled then
            kong.log.debug("Rule " .. tostring(rule.id) .. " matched on " .. tostring(matched_conditions) .. " / " .. tostring(rule_conditions) .. " conditions")
            kong.log.debug("\n")
        end
        return false, nil
    end
end


-- Pre-rule gate: surface request-body parser rejections (multipart hardening
-- in ka_multipart.lua returns `nil, err` on duplicate headers,
-- `filename*=` ext-params, unquoted CD params, bare LF/CR, missing closing
-- boundary, etc.). Without this gate, the parser would silently produce an
-- empty values table and the malformed payload would slip past every rule.
-- Eager parse means the cost is paid once; subsequent lazy body lookups
-- inside rule evaluation hit kong.ctx.plugin.body_values_cache.
_M.check_request_body_parser = function(self, plugin_conf)
    -- multipart hardening rejects malformed parts; the JSON parser rejects
    -- bodies that aren't well-formed JSON (lone NUL bytes, trailing junk after
    -- the object, duplicate keys — all parser-discrepancy evasion vectors). In
    -- both cases the declared structure could not be parsed, so the body was
    -- never flattened into ARGS and an attack hidden inside it would skip
    -- inspection. XML is the same: slaxml throws on genuinely broken structure
    -- (a raw `<` inside an attribute value, which conformant backends reject).
    -- "Deny what you can't inspect": when a body declared as multipart, JSON or
    -- XML fails to parse, block it (same as the always-on content-type and
    -- multipart gates).
    local body_type = utils:request_body_parser_type()
    if body_type ~= "multipart" and body_type ~= "json" and body_type ~= "xml" then
        return
    end
    local _values, err = self.__get_values_request_body(plugin_conf.try_bas64decode_if_possible)
    if not err then
        return
    end
    table_insert(kong.ctx.plugin.ka_matched_rules, {
        rule = {
            id = "request_body_parser_violation",
            log = true,
            logdata = "",
            message = "Request body parser rejected request (" .. body_type .. "): " .. tostring(err),
            phase = "access",
            tags = { "karna", "access", "paranoia-level/1", "body-parser/" .. body_type },
            response_status_override = 403
        },
        part = {
            {
                matched_on = "request.body." .. body_type,
                matched_value = tostring(err)
            }
        }
    })
    if plugin_conf.engine_blocking_mode then
        local body, headers = utils:build_block_response(plugin_conf, nil, nil,
            "Forbidden", { ["x-karna-rule-id"] = "request_body_parser_violation" })
        return kong.response.exit(403, body, headers)
    end
end

-- DoS guard: cap the number of request arguments evaluated by the rule
-- engine. Each argument (query param, urlencoded body field, multipart
-- part, or JSON key) expands into one or more values that EVERY rule is
-- matched against, so the rule-loop cost is ~ (rules × args). An attacker
-- who inflates the arg count can pin a worker: a ~140 KB multipart body
-- with 2000 tiny parts measured ~2 s of CPU (≈250× a benign request,
-- 2026-05-26) — and 98% of that was the rule scan, not the parse.
--
-- This gate runs as an always-on validation gate BEFORE the rule loop.
-- By this point the body is already parsed + cached (by
-- check_request_body_parser for multipart, or here on first call for
-- urlencoded/json), so counting is cheap; rejecting here skips the
-- expensive scan entirely. The cap is limit_arg_num, configurable on the
-- fly, or the per-path limit from limit_arg_num_overrides.
--
-- Under ctl:requestBodyAccess=Off from the pre-body controls pass
-- (handler.lua:access) the body getter resolves empty without parsing, so
-- only the query string is counted here and the body is never parsed for
-- that request. That is the ModSecurity phase-1 semantics: a body the
-- operator switched off is neither inspected nor counted.
--
-- Counting: one `.name:` key is emitted per argument (file or non-file
-- part, query param, urlencoded field, JSON key). The per-part header
-- sub-namespace (`request.body.multipart.part.header.name:`) is excluded
-- so headers don't inflate the count beyond the real argument total.
-- Returns true when over the limit so the access handler skips rule
-- evaluation even in detection (non-blocking) mode — evaluating rules on
-- a pathological request is the DoS, regardless of posture.
--
-- Per-path limit: `override` is the `limit_arg_num_overrides` entry that
-- matched this request (handler.lua resolves it through ka_arg_limits), or
-- nil. Its `limit` replaces limit_arg_num for this request and the block
-- message names its `path_rx`.
--
-- The count stops as soon as it passes the effective limit, and the query
-- string is counted first: a request whose query alone is over the limit
-- never has its urlencoded body parsed. The logged count is then limit + 1,
-- not the request's full argument total.
_M.check_request_arg_count = function(self, plugin_conf, override)
    local limit = plugin_conf.limit_arg_num
    if override then
        limit = override.limit
    end
    if not limit or limit <= 0 then
        return false
    end

    local try_b64 = plugin_conf.try_bas64decode_if_possible
    local arg_num = 0

    -- true once the count passes the limit
    local function count_names(values)
        if not values then return false end
        for k in pairs(values) do
            if string_find(k, ".name:", 1, true)
               and not string_find(k, ".header.name:", 1, true) then
                arg_num = arg_num + 1
                if arg_num > limit then return true end
            end
        end
        return false
    end

    if not count_names(self.__get_values_request_query_value(try_b64))
       and not count_names(self.__get_values_request_body(try_b64)) then
        return false
    end

    local detail = tostring(arg_num) .. " > " .. tostring(limit)
    if override then
        detail = detail .. ", override " .. override.path_rx
    end

    table_insert(kong.ctx.plugin.ka_matched_rules, {
        rule = {
            id = "limit_arg_num",
            log = true,
            logdata = "",
            message = "Request argument count limit reached (" .. detail .. ")",
            phase = "access",
            tags = { "karna", "access", "paranoia-level/1", "dos/arg-count" },
            response_status_override = 403
        },
        part = {
            {
                matched_on = "request.arg.count",
                matched_value = tostring(arg_num)
            }
        }
    })

    if plugin_conf.engine_blocking_mode then
        local body, headers = utils:build_block_response(plugin_conf, nil, nil,
            "Forbidden", { ["x-karna-rule-id"] = "limit_arg_num" })
        return kong.response.exit(403, body, headers)
    end

    -- detection mode: don't scan a pathological request (the scan is the
    -- DoS); signal the access handler to skip rule evaluation.
    return true
end

-- Size of the buffered request body and its first `head_len` bytes, without
-- copying the whole body into Lua: nginx keeps a large body in a temp file, and
-- only the file size and a short prefix are read here. A body already read
-- (ka_raw_body) is measured as is.
local function request_body_size_and_head(head_len)
    local ctx = kong.ctx and kong.ctx.plugin
    if ctx and ctx.ka_raw_body ~= nil then
        local b = ctx.ka_raw_body or ""
        return #b, b:sub(1, head_len)
    end
    ngx.req.read_body()
    local data = ngx.req.get_body_data()
    if data then
        return #data, data:sub(1, head_len)
    end
    local file = ngx_req_get_body_file()
    if file then
        local fh = io.open(file, "rb")
        if fh then
            local head = fh:read(head_len) or ""
            local size = fh:seek("end") or #head
            fh:close()
            return size, head
        end
    end
    return 0, ""
end

local BODY_SNIFF_BYTES = 4096

-- Request body size cap (request_body_limit, or the matching
-- request_body_limit_overrides entry passed as `override`). Inspection cost
-- grows with every byte inspected (~200 CRS patterns over several transform
-- chains), so the cap bounds the CPU one request can take, and a refused body
-- is never parsed or copied. ModSecurity's SecRequestBodyNoFilesLimit with
-- SecRequestBodyLimitAction Reject.
--
-- What counts:
--   * the bytes nginx buffered (request_body_size_and_head), so a chunked
--     body with no Content-Length is measured like any other;
--   * multipart: only the parts without a filename. File content is never
--     inspected (it is kept out of ARGS and out of the RE2 pre-pass), so a
--     large upload is not refused for its files. The body is parsed only
--     when its total size is over the limit;
--   * application/octet-stream over the limit: treated as a file, let through
--     and not inspected (ka_body_uninspected makes every body getter resolve
--     empty) unless its first bytes look like JSON, which Karna would fold
--     into ARGS (see __get_values_request_body, "text"): that body is
--     refused. A prefix of whitespace only is treated as JSON-like.
-- Under body_access_off (pre-body controls pass) the body is not inspected,
-- so it is not measured either.
--
-- Over the limit: 413 in blocking mode; in detection mode the violation is
-- logged and true is returned so the access handler skips rule evaluation,
-- like check_request_arg_count.
_M.check_request_body_limit = function(self, plugin_conf, override)
    local limit = plugin_conf.request_body_limit
    if override then
        limit = override.limit
    end
    if not limit or limit <= 0 then
        return false
    end
    if not request_has_body() or body_access_off() then
        return false
    end

    local size, head = request_body_size_and_head(BODY_SNIFF_BYTES)
    if size <= limit then
        return false
    end

    local counted = size
    local what = "request body"
    local body_type = utils:request_body_parser_type()
    if body_type == "multipart" then
        counted = 0
        what = "multipart non-file parts"
        local values = self.__get_values_request_body(plugin_conf.try_bas64decode_if_possible)
        for k, v in pairs(values or {}) do
            if string_find(k, "request.body.multipart.value:", 1, true) == 1
               and not string_find(k, "_ka_b64_decoded", 1, true) then
                counted = counted + #tostring(v)
            end
        end
        if counted <= limit then
            return false
        end
    else
        local ct = request_get_header("content-type")
        local base = ct and string_match(ct:lower(), "^%s*([^;%s]+)")
        if base == "application/octet-stream" then
            local first = string_match(head, "^%s*(%S)")
            if first ~= nil and first ~= "{" and first ~= "[" then
                kong.ctx.plugin.ka_body_uninspected = true
                return false
            end
        end
    end

    local detail = tostring(counted) .. " > " .. tostring(limit)
    if override then
        detail = detail .. ", override " .. override.path_rx
    end

    table_insert(kong.ctx.plugin.ka_matched_rules, {
        rule = {
            id = "request_body_limit",
            log = true,
            logdata = "",
            message = "Request body size limit reached (" .. what .. ", " .. detail .. ")",
            phase = "access",
            tags = { "karna", "access", "paranoia-level/1", "dos/body-size" },
            response_status_override = 413
        },
        part = {
            {
                matched_on = "request.body.length",
                matched_value = tostring(counted)
            }
        }
    })

    if plugin_conf.engine_blocking_mode then
        local body, headers = utils:build_block_response(plugin_conf, nil, nil,
            "Request Entity Too Large", { ["x-karna-rule-id"] = "request_body_limit" })
        return kong.response.exit(413, body, headers)
    end

    return true
end

_M.method_allowed = function (self, plugin_conf)
    local request_method = request_get_method()

    local request_method_allowed = false
    for _,method in pairs(plugin_conf.request_methods_allowed) do
        if method == request_method then
            request_method_allowed = true
        end
    end

    if not request_method_allowed then
        table_insert(kong.ctx.plugin.ka_matched_rules, {
            rule = {
                id = "method_allowed",
                log = true,
                logdata = "",
                message = "Request method not allowed",
                phase = "access",
                tags = { "karna", "access", "paranoia-level/1" },
                response_status_override = 405
            },
            part = {
                {
                    matched_on = "request.method",
                    matched_value = request_method
                }
            }
        })

        if plugin_conf.engine_blocking_mode then
            local body, headers = utils:build_block_response(plugin_conf, nil, nil,
                "Method Not Allowed", { ["x-karna-rule-id"] = "method_allowed" })
            return kong.response.exit(405, body, headers)
        end
    end
end




--[[
    RULE CONTROL FUNCTIONS
    rule_controls_table = {
        ids = {
            <ruleid> = {
                action = "remove"
            },
            <ruleidw> = {
                action = "remove_variables"
                variables = ["request.query.value:pippo"]
            },
        },
        tags = {
            <tag> = {
                action = "remove_target"
                target = ["request.query.value:pippo"]
            }
        },
        remove_target_from_all_rules = {
            "request.query.value:pippo",
            "request.query.value:pluto",
            "request.query.value:paperino"
        }
    }
]]--
_M.__rule_control_rule_removed = function(self, rule)
    if kong.ctx and kong.ctx.plugin then
        if kong.ctx.plugin.rule_controls then
            if kong.ctx.plugin.rule_controls.ids then
                if kong.ctx.plugin.rule_controls.ids[rule.id] then
                    if kong.ctx.plugin.rule_controls.ids[rule.id]["action"] then
                        if kong.ctx.plugin.rule_controls.ids[rule.id]["action"] == "remove" then
                            return true
                        end
                    end
                end
            end

            -- ctl:ruleRemoveByTag=<tag>. This function is on the hottest path
            -- there is — called once per rule per request, ~300 CRS rules deep —
            -- so the tag walk sits behind `_has_removed_tags`. With no tag
            -- control armed (the overwhelmingly common case) the cost is a single
            -- table lookup, not ~10 string compares per rule.
            local rc = kong.ctx.plugin.rule_controls
            if rc._has_removed_tags and rule.tags then
                for _, rule_tag in pairs(rule.tags) do
                    if rc.removed_tags[rule_tag] then
                        return true
                    end
                end
            end
        end
    end
    return false
end
-- (`__rule_control_remove_target` used to live here as an unreferenced stub with
-- a TODO. Per-request `ctl:ruleRemoveTargetByTag` on a non-OWASP_CRS tag is now
-- read inside __match_rule_conditions_impl, next to the by-id and
-- remove_target_from_all_rules filtering, so exclusion and rule share one
-- removal helper. See `rc_tag_names` there.)


-- OLD
_M.__evaluate_rule_control = function(self, rules, local_rules, plugin_conf)

    debug("__evaluate_rule_control: start")
    for rindex,rule in pairs(local_rules) do
        --inspect(rule)
        local evaluate_rule_control = false
        local rule_control_table = {}

        if rule.plugin_schema_field_name and rule.plugin_schema_field_value then
            --debug("__evaluate_rule_control: evaluating plugin schema field for rule: " .. rule.id)
            if plugin_conf then
                debug("__evaluate_rule_control: plugin_conf is not nil")
                --inspect(plugin_conf)
                --if plugin_conf[local_rules.plugin_schema_field_name] then
                    --debug("__evaluate_rule_control: plugin schema field found in plugin_conf")
                    if tostring(plugin_conf[rule.plugin_schema_field_name]) ~= rule.plugin_schema_field_value then
                        --debug("__evaluate_rule_control: plugin schema field value does not match")
                        --debug("__evaluate_rule_control: plugin_value:".. tostring(plugin_conf[local_rules.plugin_schema_field_name]) .. " expected_value:".. rule.plugin_schema_field_value)
                        goto continue
                    end
                --end
            end
        end

        if rule.rule_control then
            --debug("__evaluate_rule_control: evaluating rule control for rule: " .. rule.id)
            local rule_matched, matched_parts = self:__match_rule_conditions(rule)
            if rule_matched then
                --debug("__evaluate_rule_control: rule matched: " .. rule.id)
                evaluate_rule_control = true
                rule_control_table = rule.rule_control
            end
        end

        if rule.unconditional_match_rule_control then
            debug("__evaluate_rule_control: evaluating unconditional rule control for rule: " .. rule.id)
            evaluate_rule_control = true
            rule_control_table = rule.unconditional_match_rule_control
        end

        if evaluate_rule_control then
            --debug("__evaluate_rule_control: executing rule control for rule: " .. rule.id)
            for ruleci,rulec in pairs(rule_control_table) do
                --debug("__evaluate_rule_control: executing rule control item: " .. ruleci)

                -- change rule action
                if rulec.change_rule_action then
                    rules = self:__replace_rule_action(
                        rules,
                        rulec.change_rule_action.rule_id,
                        rulec.change_rule_action.action
                    )
                end

                -- change condition tfunc
                if rulec.change_condition_tfunc then
                    rules = self:__change_condition_tfunc(
                        rules,
                        rulec.change_condition_tfunc.rule_id,
                        rulec.change_condition_tfunc.condition_number,
                        rulec.change_condition_tfunc.new_tfunc
                    )
                end

                -- change condition value
                if rulec.change_condition_value then
                    rules = self:__change_condition_value(
                        rules,
                        rulec.change_condition_value.rule_id,
                        rulec.change_condition_value.condition_number,
                        rulec.change_condition_value.new_value
                    )
                end

                -- change condition variables
                if rulec.change_condition_variables then
                    rules = self:__change_condition_variables(
                        rules,
                        rulec.change_condition_variables.rule_id,
                        rulec.change_condition_variables.condition_number,
                        rulec.change_condition_variables.new_variables
                    )
                end

                -- replace condition
                if rulec.replace_condition then
                    rules = self:__replace_condition(
                        rules,
                        rulec.replace_condition.rule_id,
                        rulec.replace_condition.condition_number,
                        rulec.replace_condition.new_condition
                    )
                end

                -- remove condition
                if rulec.remove_condition then
                    rules = self:__remove_condition(
                        rules,
                        rulec.remove_condition.rule_id,
                        rulec.remove_condition.condition_number
                    )
                end

                -- add condition
                if rulec.add_condition then
                    rules = self:__add_condition(
                        rules,
                        rulec.add_condition.rule_id,
                        rulec.add_condition.condition
                    )
                end

                -- remove rule
                if rulec.remove_rule then
                    rules = self:__remove_rule(
                        rules,
                        rulec.remove_rule.rule_id
                    )
                end

                -- remove variable from rule conditions
                if rulec.remove_variable_from_rule_conditions then
                    debug("--------> Removing variable from rule conditions")
                    rules = self:__remove_variable_from_rule_conditions(
                        rules,
                        rulec.remove_variable_from_rule_conditions.rule_id,
                        rulec.remove_variable_from_rule_conditions.variable_name
                    )
                end

                -- remove rules by tag
                if rulec.remove_rules_by_tag then
                    rules = self:__remove_rules_by_tag(
                        rules,
                        rulec.remove_rules_by_tag.tag
                    )
                end

                -- remove target pattern by id
                if rulec.remove_target_rule_by_pattern then
                    rules = self:__remove_target_rule_by_pattern(
                        rules,
                        rulec.remove_target_rule_by_pattern.rule_id,
                        rulec.remove_target_rule_by_pattern.pattern
                    )
                end

                -- remove rule id by target name
                if rulec.remove_target_rule_by_name then
                    rules = self:__remove_target_rule_by_name(
                        rules,
                        rulec.remove_target_rule_by_name.rule_id,
                        rulec.remove_target_rule_by_name.name
                    )
                end

                -- remove target pattern by tag
                if rulec.remove_target_tag_by_pattern then
                    --debug("--------> Removing target tag by pattern")
                    rules = self:__remove_target_tag_by_pattern(
                        rules,
                        rulec.remove_target_tag_by_pattern.tag,
                        rulec.remove_target_tag_by_pattern.pattern
                    )
                end

                -- remove target rule by tag
                if rulec.remove_target_rule_by_tag then
                    rules = self:__remove_target_rule_by_tag(
                        rules,
                        rulec.remove_target_rule_by_tag.tag,
                        rulec.remove_target_rule_by_tag.name
                    )
                end

            end
        end

        ::continue::
    end

    return rules
end
_M.__replace_rule_action = function(self, rules, rule_id, new_action)
    --[[ 
        Replaces the action of a rule in the given rules table.
        @param  self        The current object.
        @param  rules       The table of rules.
        @param  rule_id     The ID of the rule to be replaced.
        @param  new_action  The new action to be set for the rule.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.id == rule_id then
            rule.action = new_action
        end
    end
    return rules
end
_M.__change_condition_tfunc = function(self, rules, rule_id, condition_number, new_tfunc)
    --[[ 
        Changes the transformation function of a condition in the given rules table.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  rule_id          The ID of the rule to be modified.
        @param  condition_number The number of the condition to be modified.
        @param  new_tfunc        The new transformation function to be set for the condition.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.id == rule_id then
            if rule.conditions[condition_number] then
                rule.conditions[condition_number].transform = new_tfunc
            end
        end
    end
    return rules
end
_M.__change_condition_value = function(self, rules, rule_id, condition_number, new_value)
    --[[ 
        Changes the value of a condition in the given rules table.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  rule_id          The ID of the rule to be modified.
        @param  condition_number The number of the condition to be modified.
        @param  new_value        The new value to be set for the condition.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.id == rule_id then
            rule.conditions[condition_number].value = new_value
        end
    end
    return rules
end
_M.__change_condition_variables = function(self, rules, rule_id, condition_number, new_variables)
    --[[ 
        Changes the variables of a condition in the given rules table.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  rule_id          The ID of the rule to be modified.
        @param  condition_number The number of the condition to be modified.
        @param  new_variables    The new variables to be set for the condition.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.id == rule_id then
            rule.conditions[condition_number].variables = new_variables
        end
    end
    return rules
end
_M.__replace_condition = function(self, rules, rule_id, condition_number, new_condition)
    --[[ 
        Replaces a condition in the given rules table.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  rule_id          The ID of the rule to be modified.
        @param  condition_number The number of the condition to be replaced.
        @param  new_condition    The new condition to be set for the rule.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.id == rule_id then
            rule.conditions[condition_number] = new_condition
        end
    end
    return rules
end
_M.__remove_condition = function(self, rules, rule_id, condition_number)
    --[[ 
        Removes a condition from the given rules table.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  rule_id          The ID of the rule to be modified.
        @param  condition_number The number of the condition to be removed.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.id == rule_id then
            table_remove(rule.conditions, condition_number)
        end
    end
    return rules
end
_M.__add_condition = function(self, rules, rule_id, condition)
    --[[ 
        Adds a condition to the given rules table.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  rule_id          The ID of the rule to be modified.
        @param  condition        The condition to be added to the rule.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.id == rule_id then
            table_insert(rule.conditions, condition)
        end
    end
    return rules
end
_M.__remove_rule = function(self, rules, rule_id)
    --[[ 
        Removes a rule from the given rules table.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  rule_id          The ID of the rule to be removed.
        @return The updated rules table.
    ]]--
    for rulenum,rule in pairs(rules) do
        if rule.id == rule_id then
            rules[rulenum] = nil
        end
    end
    return rules
end
_M.__remove_variable_from_rule_conditions = function(self, rules, rule_id, variable_name)
    --[[ 
        Removes a variable from the conditions of a rule in the given rules table.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  rule_id          The ID of the rule to be modified.
        @param  variable_name    The name of the variable to be removed from the rule.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.id == rule_id then
            for conditionnum,condition in pairs(rule.conditions) do
                --inspect(condition.variables)
                for varnum,variable in pairs(condition.variables) do
                    if variable == variable_name then
                        rule.conditions[conditionnum].variables[varnum] = nil
                    end
                end
            end
        end
    end
    return rules
end
_M.__remove_rules_by_tag = function(self, rules, tag)
    --[[
        Removes rules from the given rules table that have the specified tag.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  tag              The tag to be used to remove rules.
        @return The updated rules table.
    ]]--
    for table_index,rule in pairs(rules) do
        if rule.tags then
            for _,rule_tag in pairs(rule.tags) do
                if rule_tag == tag then
                    rules[table_index] = nil
                end
            end
        end
    end
    return rules
end
_M.__remove_target_rule_by_pattern = function(self, rules, rule_id, pattern)
    --[[
        Removes a target rule from the given rules table by pattern.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  rule_id          The ID of the rule to be modified.
        @param  pattern          The pattern to be used to remove the target rule.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.id == rule_id then
            if not rule.rule_control then
                rule.rule_control = {}
            end

            rule.rule_control[#rule.rule_control+1] = {
                remove_target_pattern = pattern
            }
        end
    end
    return rules
end
_M.__remove_target_rule_by_name = function(self, rules, rule_id, name)
    --[[
        Removes a target rule from the given rules table by name.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  rule_id          The ID of the rule to be modified.
        @param  name             The name to be used to remove the target rule.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.id == rule_id then
            if not rule.rule_control then
                rule.rule_control = {}
            end

            rule.rule_control[#rule.rule_control+1] = {
                remove_target_name = name
            }
        end
    end
    return rules
end
_M.__remove_target_tag_by_pattern = function(self, rules, tag, pattern)
    --[[ 
        Removes a target tag from the given rules table by pattern.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  tag              The tag to be used to remove the target tag.
        @param  pattern          The pattern to be used to remove the target tag.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.tags then
            for _,rule_tag in pairs(rule.tags) do
                if rule_tag == tag then
                    if not rule.rule_control then
                        rule.rule_control = {}
                    end

                    rule.rule_control[#rule.rule_control+1] = {
                        remove_target_pattern = pattern
                    }
                end
            end
        end
    end
    return rules
end
_M.__remove_target_rule_by_tag = function(self, rules, tag, variable_name)
    --[[
        Removes a target rule from the given rules table by tag.
        @param  self             The current object.
        @param  rules            The table of rules.
        @param  tag              The tag to be used to remove the target rule.
        @param  variable_name    The name of the variable to be removed from the rule.
        @return The updated rules table.
    ]]--
    for _,rule in pairs(rules) do
        if rule.tags then
            for _,rule_tag in pairs(rule.tags) do
                if rule_tag == tag then
                    if not rule.rule_control then
                        rule.rule_control = {}
                    end

                    rule.rule_control[#rule.rule_control+1] = {
                        remove_target_name = variable_name
                    }
                end
            end
        end
    end
    return rules
end
-- / RULE CONTROL FUNCTIONS



-- INSPECTION TABLE FUNCTIONS
--
-- Populates kong.ctx.plugin.inspection_table with a flat list of
-- `{[name] = value}` entries that downstream consumers
-- (`__get_value_from_inspection_table`, `replace_variable_in_string`)
-- read to resolve `%{var}` macros. Idempotent: once populated for a
-- request, subsequent calls return early so we don't duplicate rows.
-- Called once from access (to support macros in rate_limit keys /
-- response override bodies) and once from header_filter (response-
-- side rule context).
_M.get_inspection_table = function(self, plugin_conf)
    if kong.ctx.plugin.inspection_table then return end
    kong.ctx.plugin.inspection_table = {}

    --[[if plugin_conf then
        for k,v in pairs(plugin_conf) do
            if type(v) == "table" then
                for kk,vv in pairs(v) do
                    table_insert(kong.ctx.plugin.inspection_table, { ["plugin." .. k .. "." .. kk] = tostring(vv) })
                end
            else
                table_insert(kong.ctx.plugin.inspection_table, { ["var:" .. k:lower()] = tostring(v) })
            end
        end
    end]]--

    table_insert(kong.ctx.plugin.inspection_table, {["remote_addr"] = tostring(ngx.var.remote_addr)})
    -- Canonical `request.*` spellings of the two client-IP rule variables, so a
    -- `%{request.remote_addr}` / `%{request.forwarded_addr}` macro in
    -- set_log_fields / set_variable / a Redis key resolves to exactly what a
    -- condition on the same variable saw. `remote_addr` above stays for the
    -- historical macro spelling.
    table_insert(kong.ctx.plugin.inspection_table, {["request.remote_addr"] = tostring(ngx.var.remote_addr)})
    local _ok_fwd, _fwd = pcall(kong.client.get_forwarded_ip)
    if _ok_fwd and _fwd then
        table_insert(kong.ctx.plugin.inspection_table, {["request.forwarded_addr"] = tostring(_fwd)})
    end

    local phase = get_phase()

    -- set geographic information about source IP (if available)
    if kong.ctx.shared.geoip_country_code then
        table_insert(kong.ctx.plugin.inspection_table, { ["geoip.country_code"] = tostring(kong.ctx.shared.geoip_country_code) })
    end
    if kong.ctx.shared.geoip_country_name then
        table_insert(kong.ctx.plugin.inspection_table, { ["geoip.country_name"] = tostring(kong.ctx.shared.geoip_country_name) })
    end
    if kong.ctx.shared.geoip_continent_code then
        table_insert(kong.ctx.plugin.inspection_table, { ["geoip.continent_code"] = tostring(kong.ctx.shared.geoip_continent_code) })
    end
    if kong.ctx.shared.geoip_continent_name then
        table_insert(kong.ctx.plugin.inspection_table, { ["geoip.continent_name"] = tostring(kong.ctx.shared.geoip_continent_name) })
    end

    -- set ASN information about source IP (if available)
    if kong.ctx.shared.asn_id then
        table_insert(kong.ctx.plugin.inspection_table, { ["asn.id"] = tostring(kong.ctx.shared.asn_id) })
    end
    if kong.ctx.shared.asn_org then
        table_insert(kong.ctx.plugin.inspection_table, { ["asn.org"] = tostring(kong.ctx.shared.asn_org) })
    end

    -- MCP variables (mcp.transport, mcp.method, mcp.tool.name, mcp.params.*, ...).
    -- Populated only when ka_mcp.detect+parse_request ran in the access phase
    -- (i.e. plugin_conf.mcp_enabled was true and the request matched).
    if plugin_conf and plugin_conf.mcp_enabled and kong.ctx.plugin.mcp then
        ka_mcp.populate_inspection_table(kong.ctx.plugin.inspection_table)
    end

    -- TLS telemetry + connection id macros (%{connection.id}, %{tls.sni},
    -- %{tls.client_ciphers}, ...) — e.g. as a rate_limit key. Populated in
    -- access by ka_tls.populate; pure over the ctx, pcall'd anyway.
    pcall(ka_tls.populate_inspection_table, kong.ctx.plugin.inspection_table)

    if phase == "access" then
        local request_raw_path = request_get_raw_path()

        local common_vars = {
            { ["request.method"] = tostring(request_get_method()) },
            { ["request.scheme"] = tostring(request_get_scheme()) },
            { ["request.host"] = tostring(request_get_host()) },
            { ["request.port"] = tostring(request_get_port()) },
            { ["request.forwarded_scheme"] = tostring(request_get_forwarded_scheme()) },
            { ["request.forwarded_host"] = tostring(request_get_forwarded_host()) },
            { ["request.forwarded_port"] = tostring(request_get_forwarded_port()) },
            { ["request.forwarded_path"] = tostring(request_get_forwarded_path()) },
            { ["request.forwarded_prefix"] = tostring(request_get_forwarded_prefix()) },
            { ["request.http_version"] = tostring(request_get_http_version()) },
            { ["request.path"] = tostring(request_get_path()) },
            { ["request.path_with_query"] = tostring(request_get_path_with_query()) },
            { ["request.raw_query"] = tostring(request_raw_path) },
        }

        table_insert(common_vars, { ["request.raw_path"] = tostring(request_raw_path) })

        if plugin_conf.try_bas64decode_if_possible then
            debug("----------------------------------------------------> RAW PATH BASE64 DECODE ATTEMPT: "..request_raw_path)
            -- check if request_raw_path contains string that matches a base64 string
            -- global match and global replace them

            -- remove the first characters if /+
            request_raw_path = string_gsub(request_raw_path, "^/+", "")

            local iterator, err = ngx.re.gmatch(request_raw_path, "([a-zA-Z0-9+/=]{5,})", "s")
            if not iterator then
                debug("Error matching base64: "..err)
            else
                while true do
                    local m, err = iterator()
                    if err then
                        debug("Error matching base64: "..err)
                        break
                    end

                    if not m then
                        break
                    end

                    --request_raw_path = string_gsub(request_raw_path, m[0], <base64decoded>)
                    -- use pcall to catch errors
                    debug("----------------------------------------------------> RAW PATH BASE64 DECODE ATTEMPT: "..m[0])
                    m[0] = string_gsub(m[0], "+", "-")
                    m[0] = string_gsub(m[0], "/", "_")
                    local status, decoded = pcall(b64.decode_base64url, m[0])
                    if status then
                        local decoded_string = tostring(decoded)
                        debug("----------------------------------------------------> RAW PATH BASE64 DECODED: "..decoded_string)
                        -- replace special character with lua pattern escape
                        decoded_string = string_gsub(decoded_string, "([%^%$%(%)%%%.%[%]%*%+%-%?%{%}])", "%%%1")
                        request_raw_path = string_gsub(request_raw_path, m[0], decoded_string)
                        table_insert(common_vars, { ["request.raw_path"] = tostring(request_raw_path) })
                    end
                end
            end
        end

        -- add { ["request.raw_path"] = tostring(request_get_raw_path()) } to common vars
        

        for k,v in pairs(common_vars) do
            table_insert(kong.ctx.plugin.inspection_table, v)
        end

        -- kong.ctx.plugin.rule_variables
        for k,v in pairs(kong.ctx.plugin.rule_variables) do
            table_insert(kong.ctx.plugin.inspection_table, { ["var:"..k] = tostring(v) })
        end

        -- set request line
        local request_line = request_get_method().." "..request_get_path_with_query().." HTTP/"..request_get_http_version()
        table_insert(kong.ctx.plugin.inspection_table, { ["request.line"] = tostring(request_line) })

        -- set basename
        -- get the last part of the raw path without /
        local basename = string_match(request_raw_path, "([^/]+)$")
        if basename then
            table_insert(kong.ctx.plugin.inspection_table, { ["request.basename"] = tostring(basename) })
        else
            table_insert(kong.ctx.plugin.inspection_table, { ["request.basename"] = "" })
        end

        if request_get_raw_query() then
            local query_string = request_get_raw_query()
            local qs_flattened = self:__qs_parser(query_string, plugin_conf.try_bas64decode_if_possible)
            for _,v in pairs(qs_flattened) do
                table_insert(kong.ctx.plugin.inspection_table, v)
            end
        end

        for k,v in pairs(request_get_headers()) do
            local header_name_lowercase = k:lower()
            table_insert(kong.ctx.plugin.inspection_table, { ["request.header.value:"..header_name_lowercase] = v })
            table_insert(kong.ctx.plugin.inspection_table, { ["request.header.name:"..header_name_lowercase] = k })

            -- request.header_no_fp.value:<name>
            -- .*(?:[Uu]ser\\-[Aa]gent|[Rr]eferer|[Aa]ccept.*|[Cc]ontent.*|[Ss]ec\\-|[Aa]uthorization).*
            if
                not string_match(k, "^user%-agent") and
                not string_match(k, "^referer") and
                not string_match(k, "^accept") and
                not string_match(k, "^content") and
                not string_match(k, "^sec%-") and
                not string_match(k, "^authorization")
            then
                table_insert(kong.ctx.plugin.inspection_table, { ["request.header_no_fp.value:"..header_name_lowercase] = v })
            end

            if plugin_conf.try_bas64decode_if_possible then
                debug("                 HEADERS: Trying to base64 decode: "..v)
                if header_name_lowercase ~= "content-type" and header_name_lowercase ~= "content-length" then
                    v = string_gsub(v, "+", "-")
                    v = string_gsub(v, "/", "_")

                    -- replace %3D with =
                    v = string_gsub(v, "%%3[dD]", "=")

                    -- use pcall to catch errors
                    local status, decoded = pcall(b64.decode_base64url, v)
                    if status and decoded then
                        debug("                 HEADERS: Base64 decoded: "..decoded)
                        table_insert(kong.ctx.plugin.inspection_table, { ["request.header.value:"..header_name_lowercase..'_ka_b64_decoded'] = decoded })
                    end
                end
            end
        end

        -- check if request header referer is set
        local referer = request_get_headers()["referer"]
        if referer then
            local parsed_url_referer = utils:url_parser(referer)
            if parsed_url_referer then
                for k,v in pairs(parsed_url_referer) do
                    table_insert(kong.ctx.plugin.inspection_table, {["request.header.referer."..k:lower()] = v})
                end

                if parsed_url_referer.query then
                    local qs_flattened = body_parser:urlencoded("request.header.referer.query", parsed_url_referer.query, plugin_conf.try_bas64decode_if_possible)
                    for k,v in pairs(qs_flattened) do
                        table_insert(kong.ctx.plugin.inspection_table, v)
                    end
                end
            end
        end

        -- Cookies, through the SAME resolver the rule path uses.
        --
        -- This used to call `body_parser:cookie(...)`, which ka_body_parser has
        -- never exported (`urlencoded` / `json` / `multipart` / `xml` plus the
        -- response-body helpers are the whole surface) — an
        -- `attempt to call method 'cookie' (a nil value)`, i.e. a 500, for the
        -- first caller to reach it. Unreachable today: the only caller of
        -- get_inspection_table is handler.lua:header_filter, so `phase` here is
        -- never "access". It was a landmine for whoever wires an access-phase
        -- caller, not a live bug. Routing it through
        -- `__get_values_request_cookie` removes the landmine and keeps the
        -- inspection table's cookie rows identical to the cookie variables the
        -- rules resolve, instead of growing a second cookie parser to drift.
        --
        -- DOT call, never a colon: the request getters are self-less, and a
        -- colon here would pass the engine table as `try_b64` (the 1.5.6 bug).
        local cookie_values = _M.__get_values_request_cookie(plugin_conf.try_bas64decode_if_possible == true)
        for k,v in pairs(cookie_values or {}) do
            table_insert(kong.ctx.plugin.inspection_table, { [k] = v })
        end

        -- get request body (read once per request, see get_raw_request_body;
        -- covers the on-disk temp file for large / large chunked bodies)
        local request_body = get_raw_request_body()

        -- parse request body
        if request_body and request_body ~= "" then
            debug("-> Setting request body to true")
            --inspect(request_body)
            kong.ctx.plugin.request_has_body = true
            table_insert(kong.ctx.plugin.inspection_table, { ["request.body"] = tostring(request_body) })
            table_insert(kong.ctx.plugin.inspection_table, { ["request.body.length"] = tonumber(string_len(request_body)) })

            -- get request body type
            local request_body_type = utils:request_body_parser_type()

            if request_body_type == "json" then
                if pcall(cjson.decode,request_body) then
                    table_insert(kong.ctx.plugin.inspection_table, { ["request.body.processor"] = tostring(request_body_type):upper() })
                    local json_flattened = body_parser:json("request.body.json", request_body, plugin_conf.try_bas64decode_if_possible)
                    for _,v in pairs(json_flattened) do
                        table_insert(kong.ctx.plugin.inspection_table, v)
                    end
                end
            end

            if request_body_type == "xml" then
                table_insert(kong.ctx.plugin.inspection_table, { ["request.body.processor"] = tostring(request_body_type):upper() })
                local xml_flattened = body_parser:xml("request.body.xml", request_body)
                for _,v in pairs(xml_flattened) do
                    table_insert(kong.ctx.plugin.inspection_table, v)
                end
            end

            if request_body_type == "urlencoded" then
                table_insert(kong.ctx.plugin.inspection_table, { ["request.body.processor"] = tostring(request_body_type):upper() })
                local urlencoded_flattened = body_parser:urlencoded("request.body.urlencode", request_body, plugin_conf.try_bas64decode_if_possible)
                inspect(urlencoded_flattened)
                for _,v in pairs(urlencoded_flattened) do
                    table_insert(kong.ctx.plugin.inspection_table, v)
                end
            end

            if request_body_type == "multipart" then
                table_insert(kong.ctx.plugin.inspection_table, { ["request.body.processor"] = tostring(request_body_type):upper() })
                local multipart_flattened = body_parser:multipart("request.body.multipart", request_body, plugin_conf.try_bas64decode_if_possible)
                for _,v in pairs(multipart_flattened) do
                    table_insert(kong.ctx.plugin.inspection_table, v)
                end

                -- gmatch on ^Content-\S+: ([^\r\n]+) and set request.body.multipart.header.<name> = <value>
                local n = 1
                local iterator, err = ngx.re.gmatch(request_body, "^(content\\-\\S+): ([^\\r\\n]+)", "im")
                if not iterator then
                    debug("error: "..err)
                end
                while true do
                    local header = iterator()
                    if not header then
                        break
                    end
                    table_insert(kong.ctx.plugin.inspection_table, { ["request.body.multipart.header.value:."..header[1]:lower()] = header[2] })
                    table_insert(kong.ctx.plugin.inspection_table, { ["request.body.multipart.header.name:."..header[1]:lower()] = header[1] })
                    table_insert(kong.ctx.plugin.inspection_table, { ["request.body.multipart.header.raw."..n] = header[1]..": "..header[2] })
                    n = n + 1
                end
            end
        end
    end

    if phase == "header_filter" then
        -- response status code
        local response_status = response_get_status()
        table_insert(kong.ctx.plugin.inspection_table, { ["response.status"] = tostring(response_status) })

        local response_headers = response_get_headers()
        local set_cookie_values = {}
        for k,v in pairs(response_headers) do
            if type(v) == "table" then
                for kk,vv in pairs(v) do
                    --debug("response header: "..k.." = "..vv)
                    table_insert(kong.ctx.plugin.inspection_table, { ["response.header.value:"..k:lower()] = vv })
                    table_insert(kong.ctx.plugin.inspection_table, { ["response.header.name:"..k:lower()] = k })
                    if k:lower() == "set-cookie" then
                        table_insert(set_cookie_values, vv)
                    end
                end
            else
                --debug("response header: "..k.." = "..v)
                table_insert(kong.ctx.plugin.inspection_table, { ["response.header.value:"..k:lower()] = v })
                table_insert(kong.ctx.plugin.inspection_table, { ["response.header.name:"..k:lower()] = k })
                if k:lower() == "set-cookie" then
                    table_insert(set_cookie_values, v)
                end
            end
        end

        --inspect(set_cookie_values)

        for _,cookie in pairs(set_cookie_values) do
            local cookie_flattened = body_parser:urlencoded("response.set_cookie", cookie, plugin_conf.try_bas64decode_if_possible)
            for k,v in pairs(cookie_flattened) do
                local value_is_json = false

                -- A Set-Cookie value can flatten to a plain string (e.g.
                -- `PHPSESSID=abc; path=/`) rather than a table. Guard pairs()
                -- so a cookie-setting upstream (WordPress, PHP sessions, …)
                -- cannot crash header_filter. The string value is still pushed
                -- into the inspection table below, so detection is unchanged.
                if type(v) == "table" then
                    for ckeyn,cval in pairs(v) do
                        if pcall(cjson.decode,cval) then
                            value_is_json = true
                            local cookie_json_flat = body_parser:json("response.set_cookie", cval, plugin_conf.try_bas64decode_if_possible)
                            for kk,vv in pairs(cookie_json_flat) do
                                table_insert(kong.ctx.plugin.inspection_table, vv)
                            end
                        end
                    end
                end
                if not value_is_json then
                    table_insert(kong.ctx.plugin.inspection_table, v)
                end
            end
        end

        --inspect(kong.ctx.plugin.inspection_table)
    end

    if plugin_conf.inspection_table_convert then
        if #plugin_conf.inspection_table_convert > 0 then
            for k,v in pairs(plugin_conf.inspection_table_convert) do
                -- v should contains a json like: {"pattern": "request%.body%.urlencode%.value%:a", "type": "json", "prefix": "request.foo.json"}
                local convert = cjson.decode(v)
                if convert then
                    if convert.pattern and convert.type and convert.prefix then
                        self:convert_inspection_table_value(convert.pattern, convert.type, convert.prefix)
                    end
                end
            end
        end
    end

end

_M.__get_value_from_inspection_table = function(self, pattern, filter_out_pattern)
    local return_table = {}
    if not filter_out_pattern then
        filter_out_pattern = "^$"
    end
    -- `inspection_table` is populated by `get_inspection_table()`, which
    -- runs in `header_filter`. Access-phase callers reach this before the
    -- table exists — return an empty result rather than crashing on
    -- `pairs(nil)`, and the macro stays literal in the caller's string.
    --
    -- Leaving it literal is a last resort, not a working fallback. It used
    -- to be described as one ("a literal %{remote_addr} still gives one
    -- counter per client, uniform across clients"), which is wrong twice
    -- over: the literal is ONE key shared by every client, and the reader
    -- of that key — the `redis.<key>` variable, which resolves macros
    -- through `__resolve_redis_key_macros` in every phase — looks up the
    -- RESOLVED name, so write and read diverge and the feature silently
    -- does nothing. That is why `replace_variable_in_string` now resolves
    -- the request-context macros itself before consulting this table:
    -- reaching this function with a phase-independent macro is no longer
    -- possible. What can still fall through here is a macro naming a true
    -- inspection-table variable (`%{request.header.value:host}`,
    -- `%{response.status}`) in a phase where the table is not built —
    -- unresolvable by construction, so literal it stays.
    if not kong.ctx.plugin or not kong.ctx.plugin.inspection_table then
        return return_table
    end
    for _,v in pairs(kong.ctx.plugin.inspection_table) do
        -- Entries are normally single-key {key=value} tables, but the
        -- Set-Cookie flattening (get_inspection_table :4543) can push a
        -- bare string value with no key. Those carry nothing to match a
        -- named pattern against, so skip them — pairs() on a string here
        -- would crash header_filter for any caller (macro resolution or
        -- the response.* condition resolver).
        if type(v) == "table" then
            for key,_ in pairs(v) do
                if string_match(key, pattern) then
                    if not string_match(key, filter_out_pattern) then
                        table_insert(return_table, v)
                    end
                end
            end
        end
    end
    return return_table
end

_M.__object_exists_in_rule_inspection_table = function (self, key, value)
    for k,v in pairs(kong.ctx.plugin.rule_inspection_table) do
        if v[key] == value then
            return true
        end
    end
    return false
end

_M.__add_value_to_rule_inspection_table = function(self, tfunc_table, value_table, multi_match_enabled)
    local result_table = {}

    for key_name,value in pairs(value_table) do
        local result_value_table = {}

        -- if value is not a table, convert it to a table
        if type(value) ~= "table" then
            table_insert(result_value_table, value)
        else
            result_value_table = value
        end

        --[[if multi_match_enabled then
            local can_append_on_rule_inspection_table = true
            for k,v in pairs(kong.ctx.plugin.rule_inspection_table) do
                debug("-----------------___> check if v contains key: "..key_name .." --> "..tostring(v[key_name]))
                if v[key_name] then
                    if v[key_name] == result_value then
                        can_append_on_rule_inspection_table = false
                    end
                end
            end
            if can_append_on_rule_inspection_table then
                table_insert(kong.ctx.plugin.rule_inspection_table, {[key_name] = result_value})
            end
        end]]--

        for _,result_value in pairs(result_value_table) do
            if tfunc_table then
                for _,tfunc in pairs(tfunc_table) do
                    --inspect(result_value)
                    --debug("Applying transformation function: "..tfunc.." to value: "..result_value)
                    result_value = self:__apply_transformation(tfunc, result_value)
                    if multi_match_enabled then
                        local obj_already_exists = false
                        for k,v in pairs(kong.ctx.plugin.rule_inspection_table) do
                            if v[key_name] == result_value then
                                obj_already_exists = true
                            end
                        end
                        if not obj_already_exists then
                            -- debug("++++++++++ Adding to rule_inspection_table: "..key_name.." -> "..result_value)
                            table_insert(kong.ctx.plugin.rule_inspection_table, {[key_name] = result_value})
                            table_insert(result_table, {[key_name] = result_value})
                        end
                    end
                    -- debug("Result value: "..result_value)
                end
            end

            if not multi_match_enabled then
                if not self:__object_exists_in_rule_inspection_table(key_name, result_value) then
                    -- debug("++++++++++ Adding to rule_inspection_table: "..key_name.." -> "..result_value)
                    table_insert(kong.ctx.plugin.rule_inspection_table, {[key_name] = result_value})
                    table_insert(result_table, {[key_name] = result_value})
                end
            end
        end
    end
    return result_table
end

_M.convert_inspection_table_value = function(self, name_pattern, new_type, new_prefix)
    for k,v in pairs(kong.ctx.plugin.inspection_table) do
        for key, value in pairs(v) do
            if string_match(key, name_pattern) then
                -- remove this element from table
                table.remove(kong.ctx.plugin.inspection_table, k)

                if new_type == "json" then
                    if pcall(cjson.decode,value) then
                        local new_value = body_parser:json(new_prefix, value)
                        for kk,vv in pairs(new_value) do
                            table_insert(kong.ctx.plugin.inspection_table, vv)
                        end
                    end
                end
            end
        end
    end
end
-- / INSPECTION TABLE FUNCTIONS






_M.__qs_parser = function (self, raw_query_string, try_base64decode_if_possible)
    local values = {}

    if raw_query_string then
        debug("KEY=VALUE Start parsing: " .. raw_query_string)
        for keyval in string_gmatch(raw_query_string, "([^&]+)") do
            debug("         ` key-value: " .. keyval)
            local key,value = string_match(keyval, "([^=]+)=?(.*)")
            if key and value then
                -- ModSec ARGS_GET semantics: split on raw `&`/`=` first
                -- (so an `%3D` inside a value doesn't accidentally split
                -- the keyval), then URL-decode key and value
                -- independently. Detection rules with `t:none` (e.g.
                -- 921160's CRLF-in-arg-name check) expect to see the
                -- decoded bytes — without this an attacker can hide
                -- `\r\n` inside `%0d%0a` and slip past every
                -- name-targeted check.
                if string_find(key, "[%%+]", 1, false) then
                    key = ngx.unescape_uri(key)
                end
                if string_find(value, "[%%+]", 1, false) then
                    value = ngx.unescape_uri(value)
                end
                debug("         ` key: " .. key)
                debug("         ` value: " .. value)
                table_insert(values, {
                    ["request.query.name:"..key:lower()] = key
                })
                table_insert(values, {
                    ["request.query.value:"..key:lower()] = value
                })

                if try_base64decode_if_possible then
                    value = string_gsub(value, "+", "-")
                    value = string_gsub(value, "/", "_")

                    -- replace %3d with =
                    value = string_gsub(value, "%%3d", "=")

                    -- use pcall to catch errors
                    local status, decoded = pcall(b64.decode_base64url, value)
                    if status then
                        table_insert(values, {
                            ["request.query.value:"..key:lower().."_ka_b64_decoded"] = tostring(decoded)
                        })
                    end
                end
            else
                -- key-only token (no `=`). Same decode contract as
                -- the keyed branch above.
                if string_find(keyval, "[%%+]", 1, false) then
                    keyval = ngx.unescape_uri(keyval)
                end
                debug("         ` key2: " .. keyval)
                table_insert(values, {
                    ["request.query.name:"..keyval:lower()] = keyval
                })

                if try_base64decode_if_possible then
                    keyval = string_gsub(keyval, "+", "-")
                    keyval = string_gsub(keyval, "/", "_")

                    -- replace %3d with =
                    keyval = string_gsub(keyval, "%%3d", "=")

                    -- use pcall to catch errors
                    local status, decoded = pcall(b64.decode_base64url, keyval)
                    if status then
                        table_insert(values, {
                            ["request.query.value:"..keyval:lower().."_ka_b64_decoded"] = tostring(decoded)
                        })
                        debug("         ` BASE64 DECODED on key2: " .. keyval)
                        debug("         ` BASE64 DECODED value2: " .. tostring(decoded))
                    end
                end
            end
        end
        -- if len raw_querystring > 0 and character = not in raw_query_string
        if string_len(raw_query_string) > 0 and not string_match(raw_query_string, "=") then
            table_insert(values, {
                ["request.query.name:"..raw_query_string:lower()] = raw_query_string
            })
            table_insert(values, {
                ["request.query.value:"..raw_query_string:lower()] = ""
            })
            
            if try_base64decode_if_possible then
                raw_query_string = string_gsub(raw_query_string, "+", "-")
                raw_query_string = string_gsub(raw_query_string, "/", "_")

                -- replace %3d with =
                raw_query_string = string_gsub(raw_query_string, "%%3d", "=")

                -- use pcall to catch errors
                local status, decoded = pcall(b64.decode_base64url, raw_query_string)
                if status then
                    table_insert(values, {
                        ["request.query.value:"..raw_query_string:lower().."_ka_b64_decoded"] = decoded
                    })
                end
            end
        end
    end -- end if body

    return values
end

_M.__apply_transformation = function(self, tfunc, value, txc)
    -- Cache key: `tfunc \1 value` used directly as a Lua table key.
    -- Per-(tfunc, value) memo in a NESTED table: ka_tx_cache[tfunc][value].
    -- The previous flat key `tfunc.."\1"..value` rebuilt an O(len) string on
    -- EVERY call (cache hits included). jit.p (2026-05-31) put that single
    -- concat at ~40% of request CPU on big-arg traffic (scn03 big-urlencoded)
    -- and ~20% on scn02 — the #1 hotspot. Nesting lets LuaJIT hash the existing
    -- `value` string directly (no new key string), and tfunc-as-outer-key
    -- removes the separator-collision concern entirely. Kept separate from
    -- ka_value_cache (which memoises @pm matchers under flat keys) so the two
    -- never alias. kong.ctx.plugin is per-request, so lazy-init yields a fresh
    -- cache each request.
    -- `txc` (transform-cache hoist): callers in a tight per-value loop (the RE2
    -- pre-pass, the precompiled transform chain) pass the already-resolved
    -- ka_tx_cache table so this function skips the per-call kong.ctx.plugin
    -- ctx-__index lookup. Same table either way — when nil we resolve it here.
    if txc == nil then
        txc = kong.ctx.plugin.ka_tx_cache
        if txc == nil then txc = {}; kong.ctx.plugin.ka_tx_cache = txc end
    end
    local sub = txc[tfunc]
    if sub == nil then sub = {}; txc[tfunc] = sub end
    local cached = sub[value]
    if cached ~= nil then
        return cached
    end

    -- kong.log.debug("Applying transformation: "..tfunc.." on value: "..tostring(value))

    local result_string = value

    if tfunc == "hexSequenceDecode" then
        -- decode %HH sequences
        result_string = string_gsub(result_string, "%%(%x%x)", function(hex)
            return string_char(tonumber(hex, 16))
        end)
        --kong.log.debug("Hex Sequence Decode applied on value: "..tostring(value).." -> "..tostring(result_string))
    end

    if tfunc == "urlDecodeUni" or tfunc == "urlDecode" then
        local string_can_be_decoded = true
        -- check first if value contains characters: %, +, 0x
        if not string_match(value, "%%") and not string_match(value, "%+") and not string_match(value, "＜") and not string_match(value, "＞") then
            string_can_be_decoded = false
        end

        if string_can_be_decoded then
            -- convert all + to space
            result_string = string_gsub(result_string, "+", " ")

            -- for loop 3 times
            -- if %uHHHH is in the string
            -- **************************** uhmm this is not clear... need a refactor
            for i=1,3 do
                if string_match(result_string, "%%u%x%x%x%x") then
                    result_string = string_gsub(result_string, "%%u(%x%x%x%x)", function(hex)
                        return utils:utf8FromHex(hex)
                    end)
                end
            end

            -- for loop 3 times
            for i=1,3 do
                if string_match(result_string, "%%%x%x") then
                    result_string = ngx.unescape_uri(result_string)
                end
            end

            -- 0xHH decoding disabled: not part of ModSecurity urlDecodeUni standard
            -- see: ModSecurity url_decode_uni.cc — only decodes %HH, %uHHHH, and + as space
            --[[
            for i=1,3 do
                if string_match(result_string, "0x%x%x") then
                    result_string = string_gsub(result_string, "0x(%x%x)", function(hex)
                        return string_char(tonumber(hex, 16))
                    end)
                end
            end
            ]]--

            -- replace ＜ with < in result_string
            result_string = string_gsub(result_string, "＜", "<")
            -- replace ＞ with > in result_string
            result_string = string_gsub(result_string, "＞", ">")

            -- remove all null byte from result_string
            --result_string = string_gsub(result_string, "%z", "")
        end

        --kong.log.debug("URL Decode applied on value: "..tostring(value).." -> "..tostring(result_string))
    end

    if tfunc == "replaceComments" then
        -- ModSec `replaceComments` REPLACES each comment block with a
        -- single space (not strips it). The distinction matters: with
        -- a strip, `RePLAcE/*test*/INTO` becomes `RePLAcEINTO` and
        -- SQLi-keyword regexes that look for word boundaries miss it
        -- (CRS 942350 test 5). With a space, it becomes
        -- `RePLAcE INTO` and matches as intended.
        result_string = string_gsub(result_string, "/%*.-%*/", " ")
        result_string = string_gsub(result_string, "//.-\n", " ")
    end

    -- removeCommentsChar
    -- Removes common comments chars (/*, */, --, #).
    if tfunc == "removeCommentsChar" then
        -- remove all comments
        result_string = string_gsub(result_string, "/%*", "")
        result_string = string_gsub(result_string, "%*/", "")
        result_string = string_gsub(result_string, "//", "")
        result_string = string_gsub(result_string, "#", "")
    end

    if tfunc == "removeWhitespace" then
        -- remove all whitespaces
        result_string = string_gsub(result_string, "%s+", "")
    end

    -- compressWhitespace
    -- Replaces any sequence of whitespace characters (including tab,
    -- newline, CR) with a single space. Distinct from removeWhitespace
    -- which strips whitespace entirely. CRS uses this for normalising
    -- command-line / SQL payloads where the attacker pads with
    -- whitespace to evade pattern matching.
    if tfunc == "compressWhitespace" then
        result_string = string_gsub(result_string, "%s+", " ")
    end

    -- Removes multiple slashes, directory self-references, and directory back-references (except when at the beginning of the input) from input string.
    -- Accept both the British (`normalisePath`) and American
    -- (`normalizePath`) spelling — CRS uses the latter.
    if tfunc == "normalisePath" or tfunc == "normalizePath" then

        -- remove directory self-references
        result_string = string_gsub(result_string, "/%./", "/")

        -- remove directory back-references
        result_string = string_gsub(result_string, "/%.%./", "/")

        -- remove multiple slashes
        result_string = string_gsub(result_string, "/+", "/")
    end

    -- normalizePathWin
    -- Same as normalizePath but also collapses Windows-style `\` path
    -- separators into `/` before applying the rest of the rules. CRS
    -- uses this on rules that target IIS / Windows backends.
    if tfunc == "normalizePathWin" then
        result_string = string_gsub(result_string, "\\", "/")
        result_string = string_gsub(result_string, "/%./", "/")
        result_string = string_gsub(result_string, "/%.%./", "/")
        result_string = string_gsub(result_string, "/+", "/")
    end

    if tfunc == "lowercase" then
        result_string = string_lower(result_string)
    end

    if tfunc == "cmdLine" then
        --[[
            deleting all backslashes [\]
            deleting all double quotes ["]
            deleting all single quotes [']
            deleting all carets [^]
            deleting spaces before a slash /
            deleting spaces before an open parentesis [(]
            replacing all commas [,] and semicolon [;] into a space
            replacing all multiple spaces (including tab, newline, etc.) into one space
            transform all characters to lowercase
        ]]--
        result_string = string_gsub(result_string, "[\\\"'^]", "")
        result_string = string_gsub(result_string, "%s+/", "/")
        result_string = string_gsub(result_string, "%s+[(]", "(")
        result_string = string_gsub(result_string, "[,;]", " ")
        result_string = string_gsub(result_string, "%s+", " ")
        result_string = string_lower(result_string)

    end

    if tfunc == "escapeSeqDecode" then
        -- Decodes ANSI C escape sequences: \a, \b, \f, \n, \r, \t, \v, \\, \?, \', \", \xHH (hexadecimal), \0OOO (octal). Invalid encodings are left in the output.
        result_string = string_gsub(result_string, "\\a", "\a")
        result_string = string_gsub(result_string, "\\b", "\b")
        result_string = string_gsub(result_string, "\\f", "\f")
        result_string = string_gsub(result_string, "\\n", "\n")
        result_string = string_gsub(result_string, "\\r", "\r")
        result_string = string_gsub(result_string, "\\t", "\t")
        result_string = string_gsub(result_string, "\\v", "\v")
        result_string = string_gsub(result_string, "\\\\", "\\")
        --result_string = string_gsub(result_string, "\\?", "?")
        result_string = string_gsub(result_string, "\\'", "'")
        result_string = string_gsub(result_string, '\\"', '"')
        result_string = string_gsub(result_string, "\\x(%x%x)", function(hex)
            return string_char(tonumber(hex, 16))
        end)
        result_string = string_gsub(result_string, "\\0(%d%d%d)", function(octal)
            return string_char(tonumber(octal, 8))
        end)
    end

    -- htmlEntityDecode
    --[[
        Decodes the characters encoded as HTML entities. The following variants are supported:
        HH and HH; (where H is any hexadecimal number)
        DDD and DDD; (where D is any decimal number)
        &quotand"
        &nbspand 
        &ltand<
        &gtand>
    ]]--
    if tfunc == "htmlEntityDecode" then
        result_string = string_gsub(result_string, "&#x(%x%x);", function(hex)
            return string_char(tonumber(hex, 16))
        end)

        --[[
        -- convert &#%d%d; to char
        new_value = string_gsub(new_value, "&#(%d%d);", function(dec)
            return string_char(tonumber(dec, 10))
        end)

        -- convert &#%d%d%d; to char
        new_value = string_gsub(new_value, "&#(%d%d%d);", function(dec)
            return string_char(tonumber(dec, 10))
        end)

        -- convert &#%d%d%d%d; to char
        new_value = string_gsub(new_value, "&#(%d%d%d%d);", function(dec)
            return string_char(tonumber(dec, 10))
        end)
        ]]--

        -- convert &#%d+; to char
        result_string = string_gsub(result_string, "&#(%d+);", function(dec)
            return string_char(tonumber(dec, 10))
        end)

        result_string = string_gsub(result_string, "&quot;", '"')
        result_string = string_gsub(result_string, "&nbsp;", " ")
        result_string = string_gsub(result_string, "&lt;", "<")
        result_string = string_gsub(result_string, "&gt;", ">")
        --kong.log.debug("HTML Entity Decode applied on value: "..tostring(value).." -> "..tostring(result_string))
    end

    -- utf8toUnicode
    --[[ 
        Converts all UTF-8 character sequences to Unicode (using '%uHHHH' format). 
        This help input normalization specially for non-english languages minimizing
        false-positives and false-negatives.
    ]]--
    -- utf8toUnicode
    -- Convert multi-byte UTF-8 sequences to `%uXXXX` form so the
    -- downstream operator (rx / pm / libinjection) sees the same
    -- canonical shape ModSecurity produces. Attackers use UTF-8
    -- encoding to hide attack keywords; without this transformation
    -- a pattern like `<script>` won't match payloads where each char
    -- is sent as a multi-byte UTF-8 form.
    -- ASCII bytes (< 0x80) pass through unchanged. Invalid byte
    -- sequences (lone continuation bytes etc.) are left as-is.
    -- The previous implementation called ngx.re.gsub with two args
    -- (no replacement callback) — it always returned nil and the
    -- transformation was a silent no-op.
    if tfunc == "utf8toUnicode" then
        -- Fast path: utf8toUnicode only rewrites multi-byte UTF-8
        -- sequences (lead bytes 0xC2-0xF4). A pure-ASCII value has
        -- none, so the ngx.re.gsub scan is guaranteed to be a no-op.
        -- Skipping it for ASCII saved the single biggest transform
        -- cost on benign traffic (jit.p, 2026-05-26: ngx.re.gsub was
        -- ~17% of request CPU, almost all on ASCII args that can't
        -- match). `string_find` with a byte-class pattern is far
        -- cheaper than compiling+running the alternation gsub.
        if string_find(result_string, "[\194-\244]") then
            local new_string, _, err = ngx.re.gsub(
                result_string,
                [=[[\xC2-\xDF][\x80-\xBF]|[\xE0-\xEF][\x80-\xBF]{2}|[\xF0-\xF4][\x80-\xBF]{3}]=],
                function(m)
                    return utils:hexFromUTF8(m[0])
                end,
                "sjo"
            )
            if new_string then
                result_string = new_string
            end
        end
    end

    --[[
        jsDecode
        Decodes JavaScript escape sequences. If a \uHHHH code is in the range of FF01-FF5E 
        (the full width ASCII codes), then the higher byte is used to detect and adjust the 
        lower byte. Otherwise, only the lower byte will be used and the higher byte zeroed 
        (leading to possible loss of information).
    ]]--
    if tfunc == "jsDecode" then
        -- Decode `\uHHHH` JS escape sequences. The original code called
        -- string_char on the full codepoint, which crashes in LuaJIT when
        -- the value exceeds 255 (any non-ASCII codepoint). Fullwidth
        -- ASCII (FF01-FF5E) gets normalised to its plain ASCII counterpart;
        -- other codepoints in the BMP get UTF-8-encoded; surrogate pairs
        -- (D800-DFFF) and invalid ranges pass through unchanged so the
        -- attacker can't crash the engine via a crafted escape.
        result_string = string_gsub(result_string, "\\u(%x%x%x%x)", function(unicode)
            local code = tonumber(unicode, 16)
            if code >= 0xFF01 and code <= 0xFF5E then
                return string_char(code - 0xFEE0)
            elseif code < 0x80 then
                return string_char(code)
            elseif code < 0x800 then
                return string_char(0xC0 + math.floor(code / 0x40))
                    .. string_char(0x80 + (code % 0x40))
            elseif code < 0xD800 or (code >= 0xE000 and code < 0x10000) then
                return string_char(0xE0 + math.floor(code / 0x1000))
                    .. string_char(0x80 + math.floor((code % 0x1000) / 0x40))
                    .. string_char(0x80 + (code % 0x40))
            else
                -- surrogate or out-of-BMP — leave as-is
                return "\\u" .. unicode
            end
        end)
    end

    --[[
        cssDecode
        Decodes characters encoded using the CSS 2.x escape rules syndata.html#characters.
        This function uses only up to two bytes in the decoding process, meaning that it is
        useful to uncover ASCII characters encoded using CSS encoding (that wouldn’t normally
        be encoded), or to counter evasion, which is a combination of a backslash and
        non-hexadecimal characters (e.g., ja\vascript is equivalent to javascript).
    ]]--
    if tfunc == "cssDecode" then
        -- The previous pattern `\\([0-9a-fA-F]{1,2})` used PCRE
        -- quantifier syntax `{1,2}` which Lua patterns don't support —
        -- the `{` was treated as a literal byte, so the regex never
        -- matched and the transformation was a silent no-op.
        -- CSS 2.x escape spec: `\HH...` (1-6 hex digits, optionally
        -- followed by a single whitespace). We honour up to 6 hex
        -- digits and consume one trailing whitespace if present.
        -- Codepoints > 0xFF are UTF-8-encoded (BMP only); attacks
        -- typically use 1-2 hex digit forms anyway. `\\<non-hex>`
        -- (e.g. `ja\vascript`) is also normalised — strip the
        -- backslash, keep the literal char.
        result_string = string_gsub(result_string, "\\(%x%x?%x?%x?%x?%x?)%s?", function(hex)
            local code = tonumber(hex, 16)
            if not code then return "\\" .. hex end
            if code < 0x80 then
                return string_char(code)
            elseif code < 0x800 then
                return string_char(0xC0 + math.floor(code / 0x40))
                    .. string_char(0x80 + (code % 0x40))
            elseif code < 0x10000 then
                return string_char(0xE0 + math.floor(code / 0x1000))
                    .. string_char(0x80 + math.floor((code % 0x1000) / 0x40))
                    .. string_char(0x80 + (code % 0x40))
            else
                return "\\" .. hex
            end
        end)
        -- CSS 2.x: `\<non-hex>` collapses to just <non-hex> (backslash is
        -- the escape introducer, the followed char is literal). We honour
        -- this — it reduces false positives in CRS XML rules where the
        -- engine previously matched on raw backslashes. Cost: 1 CRS test
        -- (941170/4) that explicitly relies on the historically-broken
        -- "no-op" cssDecode behaviour. Net gain on PL1 regression: +34.
        result_string = string_gsub(result_string, "\\([^%x\r\n])", "%1")
    end

    --[[
        removeNulls
        Removes all NUL bytes from input.
    ]]--
    if tfunc == "removeNulls" then
        result_string = string_gsub(value, "%z", "")
    end

    --[[
        length
        return the string length of the variable
    ]]--
    if tfunc == "length" then
        result_string = string_len(result_string)
    end

    --[[
        base64Decode (CRS uses both camelCase and lowercase spellings)
    ]]
    if tfunc == "base64Decode" or tfunc == "base64decode" then
        local b64encoded = ngx_decode_base64(result_string)
        if b64encoded then
            result_string = b64encoded
        end
    end

    -- sha1
    -- Returns the SHA-1 digest of the input as raw bytes (20 bytes).
    -- CRS uses this in chains that fingerprint specific known-bad
    -- payloads. `ngx.sha1_bin` returns the raw digest; pair with
    -- `t:hexEncode` if a rule wants the hex representation.
    if tfunc == "sha1" then
        if ngx.sha1_bin then
            result_string = ngx.sha1_bin(tostring(result_string))
        end
    end

    -- hexEncode
    -- Encodes each input byte as two lowercase hex digits. Often
    -- chained after `t:sha1` so the output of the digest is in a
    -- form regex / pm rules can match against.
    if tfunc == "hexEncode" then
        local out = {}
        local s = tostring(result_string)
        for i = 1, #s do
            out[#out + 1] = string.format("%02x", s:byte(i))
        end
        result_string = table.concat(out)
    end

    --[[
        validateUtf8Encoding
        Check whether the input is a valid UTF-8 string.

        The @validateUtf8Encoding operator detects the following problems:

        - Not enough bytes : UTF-8 supports two-, three-, four-, five-, and six-byte encodings. ModSecurity will locate cases when one or more bytes is/are missing from a character.
        - Invalid characters : The two most significant bits in most characters should be fixed to 0x80. Some attack techniques use different values as an evasion technique.
        - Overlong characters : ASCII characters are mapped directly into UTF-8, which means that an ASCII character is one UTF-8 character at the same time. However, in UTF-8 many ASCII characters can also be encoded with two, three, four, five, and six bytes. This is no longer legal in the newer versions of Unicode, but many older implementations still support it. The use of overlong UTF-8 characters is common for evasion.

        Notes:
        Most, but not all applications use UTF-8. If you are dealing with an application that does, validating that all request parameters are valid UTF-8 strings is a great way to prevent a number of evasion techniques that use the assorted UTF-8 weaknesses. False positives are likely if you use this operator in an application that does not use UTF-8.
        Many web servers will also allow UTF-8 in request URIs. If yours does, you can verify the request URI using @validateUtf8Encoding.
    ]]--
    if tfunc == "validateUtf8Encoding" then
        if not pcall(function() result_string = string_match(result_string, "^[\128-\191]*$") end) then
            result_string = value
        end
    end


    -- save to cache (nested: ka_tx_cache[tfunc][value])
    sub[value] = result_string

    return result_string
end

-- True when a matched part is the content of an uploaded file
-- (`request.body.multipart.file_head:` / `.file_content:`). Those bytes
-- cannot be sanitized: the only body-level fix is the raw strip, which would
-- rewrite every file in the body and still let the request through. The
-- handler turns `fix_matched_parts` into a block for such a match.
_M.__matches_upload_content = function(matched_parts)
    if type(matched_parts) ~= "table" then return false end
    for _, mp in pairs(matched_parts) do
        local on = type(mp) == "table" and mp.matched_on
        if type(on) == "string"
           and (string_find(on, "request.body.multipart.file_head:", 1, true) == 1
                or string_find(on, "request.body.multipart.file_content:", 1, true) == 1) then
            return true
        end
    end
    return false
end

_M.__fix_matching_parts = function(self, rule, matched_parts)
    -- Urlencoded body is parsed once and sanitized per-field across all
    -- matched parts, then written back with a single set_body (a per-part
    -- set_body would let the last write drop earlier field edits).
    local ue_body            -- parsed urlencoded form; nil = not tried, false = parse failed
    local ue_dirty = false
    local function _ue_clean(s)
        if type(s) ~= "string" then return s end
        s = string_gsub(s, "%%", "")
        s = string_gsub(s, "\\", "")
        return (string_gsub(s, rule.action.fix_matched_parts.remove_chars_pattern, ""))
    end

    -- JSON body: sanitise per-field, like urlencoded. Parse once, clean only
    -- the matched field's value in place, re-serialise at the end. The old code
    -- raw-stripped the whole JSON body, which deleted structural characters
    -- (every `"`, etc.) and handed the upstream malformed JSON, corrupting the
    -- other, legitimate fields and breaking the document (reported by BackBox
    -- AI, https://backbox.dev). json_body: nil = not tried, false = parse
    -- failed (fall back to the raw-strip).
    local json_body
    local json_dirty = false
    -- Walk the flattened key path (e.g. "user.name", "items.1.x") to the matched
    -- leaf and clean its string value. Returns true only on a clean per-field
    -- edit; false tells the caller to fall back to the raw-strip (a key that
    -- itself contains dots, or other ambiguous shapes, can't be resolved from
    -- the flattened path — the attack is still neutralised by the fallback).
    local function _json_clean_field(path)
        if type(json_body) ~= "table" then return false end
        local function clean_leaf(node, key)
            if type(node[key]) == "string" then node[key] = _ue_clean(node[key]); return true end
            return false
        end
        -- Whole path as a single top-level key first (handles a top-level key
        -- that itself contains dots).
        if json_body[path] ~= nil and clean_leaf(json_body, path) then return true end
        local segs = {}
        for s in string_gmatch(path, "[^.]+") do segs[#segs + 1] = s end
        if #segs == 0 then return false end
        local node = json_body
        for i = 1, #segs - 1 do
            local nxt = node[segs[i]]
            if nxt == nil then
                local nk = tonumber(segs[i])
                if nk ~= nil then nxt = node[nk] end
            end
            if type(nxt) ~= "table" then return false end
            node = nxt
        end
        local leaf = segs[#segs]
        if node[leaf] ~= nil then return clean_leaf(node, leaf) end
        local n = tonumber(leaf)
        if n ~= nil and node[n] ~= nil then return clean_leaf(node, n) end
        return false
    end
    local function _try_json_field(path)
        if json_body == nil then
            local raw = request_get_raw_body()
            json_body = (raw and cjson_safe.decode(raw)) or false
        end
        if _json_clean_field(path) then
            json_dirty = true
            return true
        end
        return false
    end

    for _,mp in pairs(matched_parts) do
        --inspect(mp)

        -- on path
        local m = string_match(mp.matched_on, '^request%.raw%_path$')
        if m then
            debug("Fixing matched part: request.raw_path")
            local raw_path = kong.request.get_raw_path()
            raw_path = string_gsub(raw_path, "%%", "")
            raw_path = string_gsub(raw_path, "\\", "")
            raw_path = string_gsub(raw_path, rule.action.fix_matched_parts.remove_chars_pattern, "")
            kong.service.request.set_path(raw_path)
        end

        -- on querystring
        local m = string_match(mp.matched_on, '^request%.query%.value%:(.+)$')
        if m then
            local qs = kong.request.get_query()
            for k,v in pairs(qs) do
                if k == m then
                    debug("Fixing matched part: request.query.value:"..m)
                    qs[k] = string_gsub(qs[k], "%%", "")
                    qs[k] = string_gsub(qs[k], "\\", "")
                    qs[k] = string_gsub(qs[k], rule.action.fix_matched_parts.remove_chars_pattern, "")
                end
            end
            kong.service.request.set_query(qs)
        end

        -- on request header values
        local m = string_match(mp.matched_on, '^request%.header%.value%:(.+)$')
        if m then
            local matched_header_value = request_get_header(m)
            if matched_header_value then
                debug("Fixing matched part: request.header.value:"..m)
                matched_header_value = string_gsub(matched_header_value, "%%", "")
                matched_header_value = string_gsub(matched_header_value, "\\", "")
                matched_header_value = string_gsub(matched_header_value, rule.action.fix_matched_parts.remove_chars_pattern, "")

                kong.service.request.set_header(m, matched_header_value)
            end
        end

        -- urlencoded body field: sanitize the matched field's VALUE and
        -- re-encode, so the form structure (key=value&key=value) survives.
        -- A raw-body strip would also eat the '=' / '&' separators when the
        -- pattern contains them, leaving the upstream with no fields at all.
        -- Match BOTH the `.value:<name>` and `.name:<name>` keys: a rule on
        -- `request.arg.value:user` resolves to every key ending in `:user`,
        -- which includes the name key, and pairs() order is non-deterministic,
        -- so matched_on can be either. Either way the target field is the same.
        local ub = string_match(mp.matched_on, '^request%.body%.urlencode%.[^:]+:(.+)$')
        local jb = string_match(mp.matched_on, '^request%.body%.json%.value%:(.+)$')
        if ub then
            if ue_body == nil then
                ue_body = kong.request.get_body("application/x-www-form-urlencoded") or false
            end
            if type(ue_body) == "table" and ue_body[ub] ~= nil then
                debug("Fixing matched part (per-field): " .. mp.matched_on)
                local v = ue_body[ub]
                if type(v) == "table" then
                    for i, vv in ipairs(v) do v[i] = _ue_clean(vv) end
                else
                    ue_body[ub] = _ue_clean(v)
                end
                ue_dirty = true
            end

        -- generic body (scalar request.body, or json / multipart / xml):
        -- raw-string strip on the whole body. Structured per-field
        -- sanitisation currently covers urlencoded only.
        -- JSON body field: clean only the matched field's value and re-serialise
        -- (below), so the rest of the document survives. Falls through to the
        -- raw-strip if the field can't be resolved from the flattened path.
        elseif jb and _try_json_field(jb) then
            debug("Fixing matched part (json per-field): " .. mp.matched_on)

        elseif string_match(mp.matched_on, '^request%.body') then
            local body = request_get_raw_body()
            -- body buffered to disk (large body, incl. large chunked): read it
            -- from the temp file so the sanitiser still sees it.
            if not body then
                local body_file = ngx_req_get_body_file()
                if body_file then
                    local file = io.open(body_file, "r")
                    if file then
                        body = file:read("*a")
                        file:close()
                    end
                end
            end
            if body then
                debug("Fixing matched part: request.body")
                body = string_gsub(body, "%%", "")
                body = string_gsub(body, "\\", "")
                body = string_gsub(body, rule.action.fix_matched_parts.remove_chars_pattern, "")
                kong.service.request.set_raw_body(body)
            end
        end
    end

    -- One set_body for all sanitized urlencoded fields (avoids the last
    -- write winning when several form fields matched).
    if ue_dirty and type(ue_body) == "table" then
        kong.service.request.set_body(ue_body, "application/x-www-form-urlencoded")
    end
    -- One re-serialise for all sanitized JSON fields, preserving structure.
    if json_dirty and type(json_body) == "table" then
        local encoded = cjson_safe.encode(json_body)
        if encoded then
            kong.service.request.set_raw_body(encoded)
        else
            debug("json re-encode failed after sanitise; body left unmodified")
        end
    end
end


_M.__set_log_field = function(self, field_name, field_value)
    if not kong.ctx.plugin.additional_log_fields then
        kong.ctx.plugin.additional_log_fields = {}
    end
    kong.ctx.plugin.additional_log_fields[field_name] = field_value
end

_M.resolve_variable = function(self, variable)
    local value = variable

    -- if variable matches %{\S+}
    local m = ngx_re_match(variable, "^%\\{([^}]+)\\}", "jo")
    if m then
        local var_name_raw = m[1]
        -- time.* is not an inspection-table row: the request's pinned instant.
        local time_v = ka_time.value(kong.ctx.plugin, var_name_raw)
        if time_v then return time_v end
        -- escape all characters to be escaped for string match
        local var_name = var_name_raw:gsub("([%-%.%+%[%]%(%)%$%^%%%?%*])", "%%%1")
        local value_list = self:__get_value_from_inspection_table(var_name)
        -- value_list[1] is nil when the macro names a variable absent from
        -- the inspection table; leave the original string rather than
        -- pairs(nil) crashing the log phase (resolve_variable runs at log
        -- time over set_log_fields macros). Fail-soft.
        if value_list and type(value_list[1]) == "table" then
            for k,v in pairs(value_list[1]) do
                value = v
            end
        end
    end

    return value
end

-- Apply a `set_variable` rule action. Writes the resolved value into either
-- `ctx_plugin` (type="plugin") or `ctx_shared` (type="shared"). Other / missing
-- type values are ignored — callers must pass an explicit scope. When `value`
-- is a string containing `%{var}` template placeholders, the placeholders are
-- replaced from the engine's inspection table before assignment. Non-string
-- values (numbers, booleans, tables) are written through unchanged.
--
-- ctx_plugin and ctx_shared are passed in explicitly so the helper stays
-- straightforward to unit test against plain Lua tables.
_M.apply_set_variable = function(self, sv, ctx_plugin, ctx_shared)
    if type(sv) ~= "table" then return false end
    if type(sv.name) ~= "string" or sv.name == "" then return false end
    if sv.value == nil then return false end

    local resolved_value = sv.value
    if type(resolved_value) == "string" and string_find(resolved_value, "%%{", 1, false) then
        resolved_value = self:replace_variable_in_string(resolved_value)
    end

    if sv.type == "plugin" then
        if type(ctx_plugin) ~= "table" then return false end
        ctx_plugin[sv.name] = resolved_value
        return true
    elseif sv.type == "shared" then
        if type(ctx_shared) ~= "table" then return false end
        ctx_shared[sv.name] = resolved_value
        return true
    end
    return false
end

-- Apply the non-terminal side-effect actions of a matched rule. These
-- never block the request; they mutate request-scoped state (log
-- fields, ctx variables) or bump a Redis counter, then evaluation
-- continues. Mirrors ModSec semantics where setvar / log actions fire
-- on every match. Called from loop_rules for BOTH terminal and
-- pass-action matches, so a blocking rule can still set a variable or
-- log field before it terminates the request.
_M.apply_action_side_effects = function(self, rule, plugin_conf, phase)
    local action = rule.action
    if type(action) ~= "table" then return end

    -- set_log_fields: stash {name = macro-string} into
    -- additional_log_fields. The macro is resolved at log time by
    -- handler.lua (engine:resolve_variable), once the request's
    -- inspection table is fully populated.
    if action.set_log_fields then
        for _, alf in pairs(action.set_log_fields) do
            if alf.name and alf.value then
                self:__set_log_field(alf.name, alf.value)
            end
        end
    end

    -- redis_incr_key: bump a named counter (key supports %{var}
    -- macros). In access we increment synchronously; in later phases
    -- (header_filter / body_filter / log) the cosocket API is not
    -- available inline, so defer to a 0-delay timer. Same connection
    -- settings (timeouts, database, keepalive pool) as the reads and
    -- the write actions below.
    if action.redis_incr_key
       and action.redis_incr_key.key
       and action.redis_incr_key.expire then
        local key_resolved, key_absent = self:replace_variable_in_string(action.redis_incr_key.key)
        local rconf = get_redis_conf(plugin_conf)
        if key_absent then
            debug("Karna: redis_incr_key skipped (rule " .. tostring(rule.id)
                  .. "), a key macro has no value: " .. tostring(action.redis_incr_key.key))
        elseif phase == "access" then
            utils:redis_incr_key(rconf, key_resolved, action.redis_incr_key.expire)
        else
            local ok, err = ngx.timer.at(0, utils.redis_incr_key_async, utils,
                                         rconf, key_resolved, action.redis_incr_key.expire)
            if not ok then
                kong.log.err("Karna: error scheduling redis_incr_key timer: ", err)
            end
        end
    end

    -- redis_set / redis_sadd / redis_del: write cluster-wide state (auto-ban,
    -- distributed denylist) as a side effect of a match. Fire-and-forget; sync
    -- in access, deferred via a 0-delay timer in later phases (the cosocket API
    -- is not available inline there). Keys/values/members support macros,
    -- including %{remote_addr} (via __resolve_redis_key_macros). Closes the
    -- auto-ban loop with the `redis.*` inspection reads.
    if (action.redis_set and action.redis_set.key)
       or (action.redis_sadd and action.redis_sadd.key and action.redis_sadd.member ~= nil)
       or (action.redis_del and action.redis_del.key) then
        local rconf = get_redis_conf(plugin_conf)
        local function do_write(op, key, arg, ttl, nx)
            if phase == "access" then
                utils:redis_write(rconf, op, key, arg, ttl, nx)
            else
                local ok, err = ngx.timer.at(0, utils.redis_write_async, utils, rconf, op, key, arg, ttl, nx)
                if not ok then
                    kong.log.err("Karna: error scheduling redis_" .. op .. " timer: ", err)
                end
            end
        end
        -- A per-client macro (cookie, Set-Cookie value) with no value for this
        -- request skips the write: the key, or the stored value, would hold the
        -- literal macro and be shared by every client without that cookie.
        local function skipped(op, template)
            debug("Karna: redis_" .. op .. " skipped (rule " .. tostring(rule.id)
                  .. "), a key macro has no value: " .. tostring(template))
        end
        if action.redis_set and action.redis_set.key then
            local key, absent_k = self:__resolve_redis_key_macros(tostring(action.redis_set.key))
            local val, absent_v = self:__resolve_redis_key_macros(tostring(action.redis_set.value ~= nil and action.redis_set.value or "1"))
            if absent_k or absent_v then
                skipped("set", action.redis_set.key)
            else
                do_write("set", key, val, action.redis_set.expire, action.redis_set.nx == true)
            end
        end
        if action.redis_sadd and action.redis_sadd.key and action.redis_sadd.member ~= nil then
            local key, absent_k = self:__resolve_redis_key_macros(tostring(action.redis_sadd.key))
            local member, absent_m = self:__resolve_redis_key_macros(tostring(action.redis_sadd.member))
            if absent_k or absent_m then
                skipped("sadd", action.redis_sadd.key)
            else
                do_write("sadd", key, member, action.redis_sadd.expire)
            end
        end
        if action.redis_del and action.redis_del.key then
            local key, absent_k = self:__resolve_redis_key_macros(tostring(action.redis_del.key))
            if absent_k then
                skipped("del", action.redis_del.key)
            else
                do_write("del", key, nil, nil)
            end
        end
    end

    -- set_variable: write a (macro-resolved) value into kong.ctx.plugin
    -- (type="plugin", Karna-private) or kong.ctx.shared (type="shared",
    -- sibling-plugin visible).
    if action.set_variable then
        self:apply_set_variable(action.set_variable, kong.ctx.plugin, kong.ctx.shared)
    end
end

-- Resolve the `%{var}` macros in a string. Two passes, in this order:
--
--   1. request context — `%{remote_addr}`, `%{request.method|host|scheme|path}`,
--      `%{time.*}`,
--      `%{request_headers.X}`, `%{request_cookies.X}`,
--      `%{response_set_cookie.X}`, `%{request.query.value:X}`,
--      `%{request.body.urlencode.value:X}` and `%{sha256:...}`, read straight off the
--      request / response through `__resolve_redis_key_macros`. These resolve
--      in EVERY phase (`response_set_cookie` only has a value from
--      `header_filter` on).
--   2. everything else — looked up in the inspection table, which only exists
--      from `header_filter` on (`get_inspection_table` populates it).
--
-- Pass 1 is not an optimisation, it is the fix for a silent-failure bug. The
-- inspection table is nil during `access`, so a `%{remote_addr}` in a
-- `redis_incr_key` key or a `set_variable` value used to stay LITERAL there.
-- The write side of a hand-rolled counter then created the key
-- `counter:%{remote_addr}` — one bucket shared by every client — while the
-- read side (`redis.<key>`, which resolves through
-- `__resolve_redis_key_macros`) looked up `counter:203.0.113.7`, a key nothing
-- ever created. The threshold could never be crossed, and nothing was logged.
-- The write paths and the read path now agree on a key for the same template
-- in every phase, for the whole request-context macro set.
--
-- Unresolved macros are left literal (fail-soft): a template naming an
-- inspection-table variable that is absent for this request, or resolved in a
-- phase where the table does not exist yet, keeps its `%{...}` text rather
-- than crashing the phase.
--
-- Second return value: true when a per-client key macro (cookie, Set-Cookie,
-- hash) had no value. `redis_incr_key` skips the increment on it.
_M.replace_variable_in_string = function(self, str)
    if type(str) ~= "string" then return str, false end

    -- Pass 1: request context, phase-independent.
    local new_str, absent = self:__resolve_redis_key_macros(str)

    -- Pass 2: the inspection table, for whatever pass 1 left behind.
    for variable in string_gmatch(new_str, "%%{([^}]+)}") do
        debug("replace_variable_in_string ---> replacing variable: "..variable)
        local var_name = variable:gsub("([%-%.%+%[%]%(%)%$%^%%%?%*])", "%%%1")
        local value_list = self:__get_value_from_inspection_table(var_name)
        if value_list and type(value_list[1]) == "table" then
            for k,v in pairs(value_list[1]) do
                debug("replace_variable_in_string ---> replacing variable: "..variable.." with value: "..v)
                -- `var_name` (escaped), not the raw name, so a magic character
                -- in a variable name matches itself. The replacement goes
                -- through a function because a value carrying a `%` is a valid
                -- header / argument byte but an "invalid use of '%' in
                -- replacement string" error to gsub — which would be a 500.
                new_str = string_gsub(new_str, "%%{"..var_name.."}", function() return v end)
            end
        end
    end

    return new_str, absent
end

_M.check_arg_len = function(self, plugin_conf)
    local arg_num_count = 0
    local res = {
        matched = false,
        message = "",
        matched_key = "",
        matched_value = "",
        configured_limit = 0
    }

    for _,v in pairs(kong.ctx.plugin.inspection_table) do
        for key, value in pairs(v) do
            if string_match(key, "^request%..*%.name%:.*") then
                arg_num_count = arg_num_count + 1
                if #key > plugin_conf.limit_arg_name_length then
                    res = {
                        matched = true,
                        message = "Argument name length limit reached",
                        matched_key = key,
                        matched_value = value,
                        configured_limit = plugin_conf.limit_arg_name_length
                    }
                    --return true, "Argument name length limit reached", key, value, plugin_conf.limit_arg_name_length
                end
            end
            if string_match(key, "^request%..*%.value%:.*") then
                if #value > plugin_conf.limit_arg_value_length then
                    res = {
                        matched = true,
                        message = "Argument value length limit reached",
                        matched_key = key,
                        matched_value = value,
                        configured_limit = plugin_conf.limit_arg_value_length
                    }
                    --return true, "Argument value length limit reached", key, value, plugin_conf.limit_arg_value_length
                end
            end
        end
    end

    if arg_num_count > plugin_conf.limit_arg_num then
        res = {
            matched = true,
            message = "Argument number limit reached",
            matched_key = "",
            matched_value = "",
            configured_limit = plugin_conf.limit_arg_num
        }
        --return true, "Argument number limit reached", "limit_arg_num", arg_num_count, plugin_conf.limit_arg_num
    end

    if res.matched then
        local response_status_override = 200
        if plugin_conf.engine_blocking_mode then
            response_status_override = 400
        end

        table_insert(kong.ctx.plugin.ka_matched_rules, {
            rule = {
                id = "check_arg_len",
                log = true,
                logdata = "Matched key: "..res.matched_key.." - configured limit: "..res.configured_limit,
                message = res.message,
                phase = "access",
                tags = { "karna", "access", "paranoia-level/1" },
                response_status_override = response_status_override
            },
            part = {
                {
                    matched_on = res.matched_key,
                    matched_value = tostring(#res.matched_value)
                }
            }
        })

        -- if blocking mode, then return 400
        if plugin_conf.engine_blocking_mode then
            local body, headers = utils:build_block_response(plugin_conf, nil, nil,
                "Request argument length limit reached", { ["x-karna-rule-id"] = "check_arg_len" })
            return kong.response.exit(400, body, headers)
        end
    end
end

_M.uri_path_check_violation = function(self, plugin_conf)
    local raw_path = request_get_raw_path()
    local matched = false

    -- check for illegal characters in URI path
    if plugin_conf.check_invalid_chars_in_path then
        local i,c = raw_path:gsub("%%[8-9A-B][0-9a-fA-F]", "")
        debug("--------> SCORE URI PATH CHECK invalid chars: "..tostring(c))

        local limit = plugin_conf.limit_invalid_chars_in_path or 1
        if c >= limit then
            matched = true
        else
            debug("--------> SCORE URI PATH CHECK invalid chars: found:"..tostring(c).." expected:"..tostring(limit))
        end
    end

    -- urldecode raw_path
    raw_path = ngx.unescape_uri(raw_path)

    if plugin_conf.try_bas64decode_if_possible then
        -- remove the first characters if they are /
        raw_path = string_gsub(raw_path, "^[/]*", "")

        -- replace %3d with =
        raw_path = string_gsub(raw_path, "%%3[dD]", "=")

        -- extract base64 string from raw_path using global match
        -- and then replace the decoded value to raw_path
        local base64_strings = {}
        for base64_string in string_gmatch(raw_path, "([A-Za-z0-9%+/=]+)") do
            table_insert(base64_strings, base64_string)
        end

        for _,base64_string in pairs(base64_strings) do
            base64_string = string_gsub(base64_string, "+", "-")
            base64_string = string_gsub(base64_string, "/", "_")
            -- USE pcall to catch errors
            local status, decoded = pcall(b64.decode_base64url, base64_string)
            if status then
                -- escape special characters to avoid invalid capture index error
                decoded = string_gsub(tostring(decoded), "([%-%.%+%[%]%(%)%$%^%%%?%*])", "%%%1")
                raw_path = string_gsub(raw_path, base64_string, decoded)
            end
        end
    end

    -- check if request_get_raw_path() contains characters:
    if plugin_conf.check_special_chars_in_path then
        local limit = plugin_conf.limit_special_chars_in_path or 3

        -- (, ), <, >, =, ;, &, {, }
        -- then count the characters found, and if > then 3 block request
        local chars = {"%(", "%)", "%<", "%>", "%=", "%;", "%&", "%{", "%}", "%*", "%'", '%"', "%%25", "%:"}
        --inspect(chars)
        --local i,c = raw_path:gsub("["..table.concat(chars).."]", " ")
        local c = 0
        for _,v in pairs(chars) do
            if string_match(raw_path, v) then
                c = c + 1
            end
        end
        debug("--------> SCORE URI PATH CHECK special chars: "..tostring(c))
        if c >= limit then
            matched = true
        end
    end

    if matched then
        -- table insert a new entry on kong.ctx.plugin.ka_matched_rules
        local response_status_override = 200
        if plugin_conf.engine_blocking_mode then
            response_status_override = 403
        end

        table_insert(kong.ctx.plugin.ka_matched_rules, {
            rule = {
                id = "uri_path_check_violation",
                log = true,
                logdata = "",
                message = "Request URI path contains illegal characters",
                phase = "access",
                tags = { "karna", "access", "paranoia-level/1" },
                response_status_override = response_status_override
            },
            part = {
                {
                    matched_on = "request.raw_path",
                    matched_value = raw_path
                }
            }
        })

        -- if blocking mode, then return 403
        if plugin_conf.engine_blocking_mode then
            local body, headers = utils:build_block_response(plugin_conf, nil, nil,
                "Request URI path contains illegal characters", { ["x-karna-rule-id"] = "uri_path_check_violation" })
            return kong.response.exit(403, body, headers)
        end
    end
end

-- Always-on header gate: `request_headers_denied` names, then repeated header
-- names. Runs AFTER the pre-body controls pass (handler.lua:access), because a
-- pre-body control rule can admit a repeated header (`allow_duplicate_header`);
-- that is the only rule control this gate reads.
--
-- `resolve_dup_override` is a function returning the matching
-- `request_headers_duplicate_allowed_overrides` entry (or nil). It is called
-- only when the request does carry a repeated header, so a request without one
-- pays nothing for the allow-lists.
--
-- A repeated header admitted by a source (see ka_dup_headers.allowed_by) is
-- recorded as a non-blocking entry (`allowed = true`, audit action "allowed")
-- naming the header and the source. The first repeated header no source admits
-- is blocked as before.
_M.check_request_headers_allowed = function(self, plugin_conf, resolve_dup_override)
    local matched = false
    local request_headers_lowercase_name = {}
    local duplicates

    local request_headers = request_get_headers()
    for k,v in pairs(request_headers) do
        local lk = k:lower()
        -- a repeated name is present too: before, only single-valued names
        -- were recorded, so a denied header sent twice skipped the deny list
        -- and fell to the duplicate check alone
        request_headers_lowercase_name[lk] = true
        if type(v) ~= "string" then
            duplicates = duplicates or {}
            duplicates[#duplicates + 1] = { lk, v }
        end
    end

    for _,header in pairs(plugin_conf.request_headers_denied) do
        if request_headers_lowercase_name[header] then
            matched = header
            break
        end
    end

    if matched then
        -- table insert a new entry on kong.ctx.plugin.ka_matched_rules
        local response_status_override = 200
        if plugin_conf.engine_blocking_mode then
            response_status_override = 403
        end

        table_insert(kong.ctx.plugin.ka_matched_rules, {
            rule = {
                id = "check_request_headers_allowed",
                log = true,
                logdata = "Request header name: " .. matched,
                message = "Request header not allowed",
                phase = "access",
                tags = { "karna", "access", "paranoia-level/1" },
                response_status_override = response_status_override
            },
            part = {
                {
                    matched_on = "request.header.name:"..matched,
                    matched_value = matched
                }
            }
        })

        -- if blocking mode, then return 403
        if plugin_conf.engine_blocking_mode then
            local body, headers = utils:build_block_response(plugin_conf, nil, nil,
                "Request headers not allowed", { ["x-karna-rule-id"] = "check_request_headers_allowed" })
            return kong.response.exit(403, body, headers)
        end
    end

    if not duplicates then
        return
    end

    local duplicated = false
    local conf_list = plugin_conf.request_headers_duplicate_allowed
    local rc = kong.ctx.plugin.rule_controls
    local rule_allow = rc and rc.duplicate_headers_allowed
    local override, override_resolved = nil, false

    for _, d in ipairs(duplicates) do
        local name, values = d[1], d[2]
        if not override_resolved and resolve_dup_override then
            override_resolved = true
            override = resolve_dup_override(plugin_conf)
        end
        local source = ka_dup_headers.allowed_by(name, values, conf_list, override, rule_allow)
        if source then
            table_insert(kong.ctx.plugin.ka_matched_rules, {
                allowed = true,
                rule = {
                    id = "check_request_headers_allowed",
                    log = true,
                    logdata = "Request header name: " .. name .. ", allowed by " .. source,
                    message = "Request header name duplicated, allowed by " .. source,
                    phase = "access",
                    tags = { "karna", "access", "karna/duplicate-header-allowed" },
                },
                part = {
                    {
                        matched_on = "request.header.name:" .. name,
                        matched_value = name
                    }
                }
            })
        elseif not duplicated then
            duplicated = name
        end
    end

    if duplicated then
        -- table insert a new entry on kong.ctx.plugin.ka_matched_rules
        local response_status_override = 200
        if plugin_conf.engine_blocking_mode then
            response_status_override = 403
        end

        table_insert(kong.ctx.plugin.ka_matched_rules, {
            rule = {
                id = "check_request_headers_allowed",
                log = true,
                logdata = "Request header name: " .. duplicated,
                message = "Request header name duplicated",
                phase = "access",
                tags = { "karna", "access", "paranoia-level/1" },
                response_status_override = response_status_override
            },
            part = {
                {
                    matched_on = "request.header.name:"..duplicated,
                    matched_value = duplicated
                }
            }
        })

        -- if blocking mode, then return 403
        if plugin_conf.engine_blocking_mode then
            local body, headers = utils:build_block_response(plugin_conf, nil, nil,
                "Request headers not allowed", { ["x-karna-rule-id"] = "check_request_headers_allowed" })
            return kong.response.exit(403, body, headers)
        end
    end
end

_M.check_request_content_type_charset = function(self, plugin_conf)
    local matched = false

    local request_content_type = request_get_header("content-type")
    if request_content_type then
        local content_type, charset = string_match(request_content_type, "(.-);%s*charset=(.+)")
        if content_type and charset then
            for _,c in pairs(plugin_conf.request_content_type_allowed) do
                if content_type:lower() == c then
                    matched = true
                end
            end

            if not matched then
                -- table insert a new entry on kong.ctx.plugin.ka_matched_rules
                local response_status_override = 200
                if plugin_conf.engine_blocking_mode then
                    response_status_override = 403
                end
        
                table_insert(kong.ctx.plugin.ka_matched_rules, {
                    rule = {
                        id = "check_request_content_type_charset",
                        log = true,
                        logdata = "",
                        message = "Request Content-Type charset not allowed",
                        phase = "access",
                        tags = { "karna", "access", "paranoia-level/1" },
                        response_status_override = response_status_override
                    },
                    part = {
                        {
                            matched_on = "request.header.value:content-type",
                            matched_value = request_content_type
                        }
                    }
                })
        
                -- if blocking mode, then return 403
                if plugin_conf.engine_blocking_mode then
                    local body, headers = utils:build_block_response(plugin_conf, nil, nil,
                        "Request Content-Type charset not allowed", { ["x-karna-rule-id"] = "check_request_content_type_charset" })
                    return kong.response.exit(403, body, headers)
                end
            end
        end
    end
end

-- Block body-bearing requests whose Content-Type Karna cannot structurally
-- parse. A body with no Content-Type, or one that maps to the raw "text"
-- fallback (text/plain, application/octet-stream, image/*, application/foo,
-- …), is never flattened into ARGS, so a structured attack smuggled inside it
-- would skip inspection — the same bypass class as the Content-Type
-- case-sensitivity and Transfer-Encoding: chunked issues. "Deny what you can't
-- inspect": require a body's base Content-Type (parameters stripped) to be in
-- request_content_type_allowed, else block. Gated by
-- request_content_type_enforce (default true); set it false to restore the
-- permissive behaviour. Bodyless requests (GET, empty body) are never blocked.
_M.check_request_content_type_enforce = function(self, plugin_conf)
    if plugin_conf.request_content_type_enforce == false then
        return
    end

    -- Only bodies are subject to this gate. request_has_body() keys off
    -- Content-Length OR Transfer-Encoding, so a chunked body with no
    -- Content-Length is still caught.
    if not request_has_body() then
        return
    end

    -- ctl:requestBodyAccess=Off from a pre-body rule control: the operator has
    -- decided this body is not inspected, so "uninspectable" is not a reason
    -- to block it. Same exemption the body-parser and argument-count gates get
    -- through the body getters (see the pre-body pass in handler.lua:access).
    if body_access_off() then
        return
    end

    local request_content_type = request_get_header("content-type")
    -- Base type only: strip parameters (";charset=…", ";boundary=…") and
    -- leading whitespace, lowercase. HTTP content-type is case-insensitive and
    -- multipart always carries a boundary parameter. [^;%s]+ stops at the
    -- first space or semicolon, so the base type comes out clean.
    local base
    if request_content_type then
        base = string_match(request_content_type:lower(), "^%s*([^;%s]+)")
    end

    local allowed = false
    if base then
        for _, c in pairs(plugin_conf.request_content_type_allowed) do
            if base == c then
                allowed = true
                break
            end
        end
    end

    if not allowed then
        local response_status_override = 200
        if plugin_conf.engine_blocking_mode then
            response_status_override = 403
        end

        table_insert(kong.ctx.plugin.ka_matched_rules, {
            rule = {
                id = "check_request_content_type_enforce",
                log = true,
                logdata = "",
                message = "Request body Content-Type not allowed (uninspectable body blocked)",
                phase = "access",
                tags = { "karna", "access", "paranoia-level/1" },
                response_status_override = response_status_override
            },
            part = {
                {
                    matched_on = "request.header.value:content-type",
                    matched_value = request_content_type or "(missing)"
                }
            }
        })

        if plugin_conf.engine_blocking_mode then
            local body, headers = utils:build_block_response(plugin_conf, nil, nil,
                "Request body Content-Type not allowed", { ["x-karna-rule-id"] = "check_request_content_type_enforce" })
            return kong.response.exit(403, body, headers)
        end
    end
end

return _M

