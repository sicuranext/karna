local plugin = {
  PRIORITY = 8300,
  VERSION = "1.10.0",
}

local ngx                 = ngx
local kong                = kong
local response_exit       = kong.response.exit
local response_set_header = kong.response.set_header

local engine            = require "kong.plugins.karna.ka_engine"
local body_parser       = require "kong.plugins.karna.ka_body_parser"
local utils             = require "kong.plugins.karna.ka_utils"
local seclang           = require "kong.plugins.karna.ka_seclang"
local ka_mcp            = require "kong.plugins.karna.ka_mcp"
local ka_compile        = require "kong.plugins.karna.ka_compile"
local ka_global_rules   = require "kong.plugins.karna.ka_global_rules"
local ka_re2_gate       = require "kong.plugins.karna.ka_re2_gate"
local ka_header_names   = require "kong.plugins.karna.ka_header_names"
local ka_tls            = require "kong.plugins.karna.ka_tls"
local ka_redact         = require "kong.plugins.karna.ka_redact"
local ka_arg_limits     = require "kong.plugins.karna.ka_arg_limits"
local ka_time           = require "kong.plugins.karna.ka_time"
local ka_version        = require "kong.plugins.karna.version"
local lrucache          = require "resty.lrucache"
local cjson             = require "cjson"
local ipmatcher         = require "resty.ipmatcher"

-- Keep the plugin VERSION constant and the build-stamped version module in
-- lockstep — version.lua is the single source of truth.
plugin.VERSION = ka_version.version

-- The CRS rule pack, loaded once per worker in init_worker and read on every
-- request. Plain module locals, NOT entries of the conf_cache LRU below: an LRU
-- entry can be evicted by pressure from the per-instance entries, and an
-- evicted pack would silently switch CRS evaluation off until the next worker
-- start (access reads `nil` and skips the rule loop).
local crs_rules, crs_rcontrol_rules, crs_dfiles

-- The per-config cache prefixes (see conf_cache_key below). Every getter that
-- writes to conf_cache uses one of these, and only these: conf_identity_new
-- deletes a superseded generation by walking this list.
local CONF_CACHE_PREFIXES = {
  "plugin_dyn_rules", "local_request_rules", "overrides", "arg_limits", "body_limits", "redact",
  "dup_headers",
}

-- conf_cache keeps ONE generation per plugin instance (conf_identity_new), so the
-- live set is instances x prefixes. The capacity is sized for that: room for
-- CONF_CACHE_INSTANCES live instances. Beyond it the LRU evicts, which costs a
-- recompile on the next request of the evicted instance, never a wrong answer.
-- The other entries it ever holds are orphans of instances Kong deleted, and
-- the capacity bounds those. No TTL: resty.lrucache only drops an expired
-- entry when it is read or pushed out, so a TTL frees nothing an orphan holds.
local CONF_CACHE_INSTANCES = 2000
local conf_cache = lrucache.new(CONF_CACHE_INSTANCES * #CONF_CACHE_PREFIXES)

local debug = kong.log.debug

-- Captured once at module load. When unset (production default) the
-- profiling trigger in the access phase is dead code.
local _KARNA_PROFILE_ENABLED = os.getenv("KARNA_PROFILE") ~= nil



-- Per-plugin_conf cache key for the compiled-config caches below
-- (get_plugin_dynamic_rules, get_local_request_rules, get_overrides_cached,
-- resolve_arg_limit_override, get_redact_spec_cached).
--
-- A table address (`tostring(plugin_conf)`) is NOT unique over time. Kong
-- hands us a new config table on every Admin API write and never tells us
-- the old one is gone, so an entry can outlive its table; once
-- the old table is garbage-collected, LuaJIT can hand the same address to
-- the config table of a DIFFERENT plugin instance, which then hits the
-- stale entry and evaluates another service's compiled rules_request /
-- custom_secrules / CRS plugin rules / overrides.
--
-- Kong's plugins iterator (get_plugin_config) stamps every new config
-- table with `__plugin_id` and `__seq__`, a shared-dict counter that is
-- fresh on every iterator rebuild. The key is `prefix:<__plugin_id>:<hash>`,
-- where the hash covers the whole configuration except `__seq__` (see
-- conf_hash): the plugin id keeps two instances apart, the hash
-- keeps two configurations of one instance apart, and neither depends on
-- where the table happens to live.
--
-- Returns nil when no safe identity is available (`__seq__` absent, or 0 =
-- Kong's own "shared-dict incr failed" sentinel, or a stale table, see
-- below). The caller must then build the value fresh and skip the cache —
-- never fall back to the address.

-- Live generation per `__plugin_id`: { seq = newest __seq__ seen, id =
-- "<__plugin_id>:<hash>", dead = true once a different configuration has
-- replaced it }.
local conf_cache_live = {}

-- Generation record per config table, or false for "do not cache". Weak
-- keys: an entry goes away with its table, and a table is a key by identity,
-- never by address string, so a new table that reuses a collected one's
-- address starts with no entry.
local conf_identity = setmetatable({}, { __mode = "k" })

-- Appends an injective encoding of `v` to `out`: every string is
-- length-prefixed, every table is delimited and its keys are sorted, so two
-- different configurations can never encode the same. Anything the encoding
-- cannot pin (a function, an exotic userdata) goes in as tostring(), which
-- at worst makes two equal configurations differ: one recompile more, never
-- a compiled set reused for a different configuration.
local function key_order(a, b)
  local ta, tb = type(a), type(b)
  if ta ~= tb then return ta < tb end
  if ta == "number" or ta == "string" then return a < b end
  return tostring(a) < tostring(b)
end

local function conf_encode(v, out, skip_seq)
  local t = type(v)
  if t == "string" then
    out[#out + 1] = "s" .. #v .. ":"
    out[#out + 1] = v
  elseif t == "number" then
    out[#out + 1] = string.format("n%.17g;", v)
  elseif t == "boolean" then
    out[#out + 1] = v and "T" or "F"
  elseif t == "table" then
    local keys = {}
    for k in pairs(v) do
      if not (skip_seq and k == "__seq__") then keys[#keys + 1] = k end
    end
    table.sort(keys, key_order)
    out[#out + 1] = "{"
    for i = 1, #keys do
      conf_encode(keys[i], out)
      conf_encode(v[keys[i]], out)
    end
    out[#out + 1] = "}"
  else
    out[#out + 1] = "u" .. tostring(v) .. ";"
  end
end

-- The CRS exclusion plugin directories a configuration names, validated.
-- Directory names are identifiers, not paths: traversal and shell
-- metacharacters are rejected even though the directory scanner also quotes
-- its input. Returns a list of { name, dir } and, for logging, the indexes
-- that were rejected.
local function crs_plugin_dirs(plugin_conf)
  local base_dir = plugin_conf.crs_plugins_path or "/opt/coreruleset-plugins/"
  if not base_dir:match("/$") then base_dir = base_dir .. "/" end
  local dirs, rejected = {}, {}
  for idx, plugin_name in ipairs(plugin_conf.crs_plugins_enabled or {}) do
    if type(plugin_name) == "string"
       and plugin_name:match("^[A-Za-z0-9][A-Za-z0-9._-]*$")
       and plugin_name ~= "." and plugin_name ~= ".." then
      dirs[#dirs + 1] = { name = plugin_name, dir = base_dir .. plugin_name .. "/plugins/" }
    else
      rejected[#rejected + 1] = idx
    end
  end
  return dirs, rejected
end

local sha256_hex_ok, resty_sha256, resty_str
local function sha256_hex(s)
  if sha256_hex_ok == nil then
    local ok1, m1 = pcall(require, "resty.sha256")
    local ok2, m2 = pcall(require, "resty.string")
    sha256_hex_ok = ok1 and ok2 and m1 ~= nil and m2 ~= nil
    resty_sha256, resty_str = m1, m2
  end
  if not sha256_hex_ok then return nil end
  local h = resty_sha256:new()
  h:update(s)
  return resty_str.to_hex(h:final())
end

-- Hash of everything a compiled set is built from: the whole configuration
-- except `__seq__`, plus the CRS exclusion plugin files on disk when the
-- configuration enables any (they are parsed into plugin_dyn_rules, and a
-- rebuild has always picked up an edit there). The whole configuration and
-- not a list of fields: the compile paths take `plugin_conf` itself
-- (ka_compile reads private_debug, ka_redact four fields, the getters their
-- own), so a hand-kept list would go stale the day one of them reads a new
-- field, and the service would keep its old rules without a word. A change
-- to a field no compile reads only costs that instance one recompile.
local function conf_hash(plugin_conf)
  local out = {}
  conf_encode(plugin_conf, out, true)
  local dirs = crs_plugin_dirs(plugin_conf)
  for i = 1, #dirs do
    out[#out + 1] = "D"
    conf_encode(dirs[i].dir, out)
    conf_encode(seclang.collect_plugin_conf_files(dirs[i].dir), out)
  end
  return sha256_hex(table.concat(out))
end

-- Computes a config table's identity, once per table per worker, and keeps
-- ONE generation per plugin instance alive.
--
-- Kong rebuilds its plugins iterator in every worker after ANY plugin write,
-- of any plugin on any service, and (with a database) re-reads every plugin
-- row while doing it, so every Karna instance gets a new config table with a
-- new `__seq__`. Most of the time its content did not change: then the hash
-- is the same, the key is the same and the compiled sets are reused, with no
-- recompile. When the content did change, the previous generation's entries
-- are deleted for every prefix here, before the new ones are built, so the
-- LRU never holds more than one generation per instance. Without this it
-- held one per rebuild, up to its capacity: worker memory growing in steps
-- with the number of reconfigurations rather than with traffic.
--
-- A table OLDER than the live generation (a request still in flight across
-- the rebuild) reuses the live entries when its content is the same, and is
-- otherwise built fresh and never cached, so it cannot bring a superseded
-- generation back. The same holds for a table that was live when its
-- generation was replaced: the record is marked dead. `__seq__` comes from a
-- shared-dict counter and only grows; a non-numeric one is never expected and
-- counts as newer.
--
-- If sha256 is unavailable the hash falls back to `s<__seq__>`: one
-- generation per rebuild, recompiled each time, still never two alive.
local function conf_identity_new(plugin_conf)
  local seq = plugin_conf.__seq__
  if not seq or seq == 0 then return false end
  local pid = tostring(plugin_conf.__plugin_id)
  local id = pid .. ":" .. (conf_hash(plugin_conf) or ("s" .. tostring(seq)))
  local live = conf_cache_live[pid]
  if live and type(live.seq) == "number" and type(seq) == "number" and seq < live.seq then
    return live.id == id and live
  end
  if live then
    if live.id == id then
      live.seq = seq
      return live
    end
    live.dead = true
    for i = 1, #CONF_CACHE_PREFIXES do
      conf_cache:delete(CONF_CACHE_PREFIXES[i] .. ":" .. live.id)
    end
  end
  local gen = { seq = seq, id = id }
  conf_cache_live[pid] = gen
  return gen
end

-- The per-request part: one weak-table lookup and one field read. A table
-- whose generation was replaced while it was still in use (a request in
-- flight across the change, its log phase) gets nil, so it builds fresh and
-- cannot write the deleted generation back.
local function conf_cache_key(prefix, plugin_conf)
  local gen = conf_identity[plugin_conf]
  if gen == nil then
    gen = conf_identity_new(plugin_conf)
    conf_identity[plugin_conf] = gen
  end
  if not gen or gen.dead then return nil end
  return prefix .. ":" .. gen.id
end

-- Namespace for the `rate_limit` Redis keys. Two Karna instances on two
-- different services can carry rules with the same id (a copied rule, a rule
-- shipped by the global pack) and the same `key` macro; without a namespace
-- they would share one counter, so traffic to one service would throttle
-- clients of the other.
--
-- `__plugin_id` is Kong's plugin entity id, stamped on every config table by
-- the plugins iterator. It names the instance and, unlike `__seq__`, survives
-- a configuration edit: a counter must NOT reset every time someone PATCHes an
-- unrelated field. Falls back to the service id, then to a constant, so a key
-- is always well-formed.
local function rate_limit_scope(plugin_conf)
  local pid = plugin_conf and plugin_conf.__plugin_id
  if pid and pid ~= "" then return tostring(pid) end
  -- The indexing has to happen INSIDE the pcall: `pcall(kong.router.get_service)`
  -- evaluates `kong.router.get_service` first and throws on its own when
  -- `kong.router` is absent, which is the one case this fallback exists for.
  local ok_svc, service = pcall(function()
    return kong.router and kong.router.get_service()
  end)
  if ok_svc and service and service.id then return tostring(service.id) end
  return "noscope"
end

local function routed_service_id()
  local ok, service = pcall(function()
    return kong.router and kong.router.get_service()
  end)
  if ok and service and service.id then return tostring(service.id) end
end

-- Parse the rules a specific plugin instance contributes dynamically —
-- i.e. CRS exclusion plugins loaded from disk (`crs_plugins_enabled`
-- entries under `crs_plugins_path/<name>/plugins/`) and inline SecLang
-- strings (`custom_secrules`). Cached by get_plugin_dynamic_rules under the
-- conf_cache_key identity (plugin id + configuration hash), one entry
-- per (plugin instance, configuration): a configuration change gets a new
-- hash, so it never sees the rules parsed from the previous config.
local load_plugin_dynamic_rules = function(plugin_conf)
  local enabled = plugin_conf.crs_plugins_enabled or {}
  local inline = plugin_conf.custom_secrules or {}
  if #enabled == 0 and #inline == 0 then return {} end

  local out = {}

  local dirs, rejected = crs_plugin_dirs(plugin_conf)
  for _, idx in ipairs(rejected) do
    kong.log.warn("Ignoring invalid CRS plugin directory name at index "
                  .. tostring(idx))
  end
  for _, d in ipairs(dirs) do
    local files = seclang.collect_plugin_conf_files(d.dir)
    for fname, content in pairs(files) do
      local parsed = seclang.parse_isolated(content)
      local count = 0
      for _ in pairs(parsed) do count = count + 1 end
      debug("CRS plugin '" .. d.name .. "/" .. fname
            .. "' parsed " .. tostring(count) .. " rules")
      for _, r in pairs(parsed) do table.insert(out, r) end
    end
  end

  for idx, raw in ipairs(inline) do
    local parsed = seclang.parse_isolated(raw)
    local count = 0
    for _ in pairs(parsed) do count = count + 1 end
    debug("custom_secrules[" .. idx .. "] parsed "
          .. tostring(count) .. " rules")
    for _, r in pairs(parsed) do table.insert(out, r) end
  end

  return out
end

-- The parsed dynamic rules, pre-split into the two evaluator paths and cached
-- with the parse. Same shape and same reason as the global rules pack:
-- `controls` (exclusions — only rule_control, no action) go on the multi-match
-- pass path, `detection` (anything carrying a real action) on the standard
-- first-terminal-match-wins path.
--
-- Before this split, everything here went to the pass path only, which
-- deliberately ignores `fixed_response` — so an inline `SecRule ... "deny"` in
-- `custom_secrules` was parsed, matched, and had its terminal action silently
-- discarded. The rules were already being evaluated on every request; only the
-- result was thrown away.
--
-- Splitting here rather than per request means it is paid once per (worker,
-- plugin instance, configuration): the key comes from conf_cache_key (plugin
-- id + configuration hash), so a configuration change lands on a new key. Mirrors
-- get_local_request_rules, which precomputes its own per-phase subsets for
-- the same reason.
local get_plugin_dynamic_rules = function(plugin_conf)
  local key = conf_cache_key("plugin_dyn_rules", plugin_conf)
  local cached = key and conf_cache:get(key)
  if cached then return cached end
  local parsed = load_plugin_dynamic_rules(plugin_conf)
  -- Compile dynamic rules into closures before caching. plugin_conf is
  -- passed so private_debug source dumps respect the per-service flag.
  -- See ka_compile.compile_rule for the contract.
  ka_compile.compile_rules(parsed, plugin_conf)

  -- Three buckets, not two: `controls_prebody.access` holds the control-only
  -- access rules whose conditions never read the request body (path, headers,
  -- cookies, query — ModSecurity phase 1). The access handler runs them BEFORE
  -- the body gates, so a `ctl:requestBodyAccess=Off` keyed on the path takes
  -- the body out of the body-parser and argument-count gates and the body is
  -- never parsed for that request. Everything else keeps its slot after the
  -- gates. See ka_compile.is_prebody_control.
  local split = {
    all = parsed,
    controls_prebody = { access = {} },
    controls  = { access = {}, header_filter = {} },
    detection = { access = {}, header_filter = {} },
  }
  for _, rule in ipairs(parsed) do
    local bucket
    if ka_compile.is_prebody_control(rule) then
      bucket = split.controls_prebody
    elseif ka_compile.is_control_only(rule) then
      bucket = split.controls
    else
      bucket = split.detection
    end
    local phase_list = bucket[rule.phase]
    -- A phase this channel never evaluates (body_filter, mcp_event, or a typo
    -- in `phase:N`) lands nowhere rather than being parked where it would never
    -- run. seclang maps phase:1/2 to access and phase:3 to header_filter.
    if phase_list then
      phase_list[#phase_list + 1] = rule
    end
  end

  if key then conf_cache:set(key, split) end
  return split
end

-- Parse + compile the rules carried inline by `plugin_conf.rules_request`
-- (JSON strings authored by service operators). Cached under the
-- conf_cache_key identity (plugin id + configuration hash), NOT the
-- table address: the GC recycles addresses, and an address-keyed entry
-- would let another plugin instance pick up this service's compiled rules
-- (see conf_cache_key). cjson.decode used to run twice per rule per
-- request (pcall validate + actual decode); now it runs once per (worker,
-- plugin instance, configuration).
-- The returned table carries these views:
--   .all           : every parsed rule, used as the cross-phase
--                    kong.ctx.plugin.local_rules (body_filter / mcp_event
--                    filter by .phase).
--   .access        : the subset whose .phase == "access", consumed
--                    directly by the access-phase rule loop.
--   .header_filter : the subset whose .phase == "header_filter", consumed
--                    directly by the header_filter loop. Precomputing it
--                    means a response pass iterates only response-phase
--                    rules, not the whole set filtered per request — this
--                    is why there is no separate `rules_response` config
--                    array; the phase field plus this cache do the job.
--   .access_prebody: the control-only access rules whose conditions never
--                    read the body (ka_compile.is_prebody_control). They run
--                    in the pre-body controls pass, before the body gates,
--                    and are NOT in .access — each rule runs exactly once.
--                    Same split the SecLang channel and the global pack get,
--                    so a `body_access_off` keyed on the path behaves the
--                    same whichever channel it arrives on.
local get_local_request_rules = function(plugin_conf)
  if not plugin_conf.rules_request or #plugin_conf.rules_request == 0 then
    return { all = {}, access = {}, header_filter = {}, access_prebody = {} }
  end
  local key = conf_cache_key("local_request_rules", plugin_conf)
  local cached = key and conf_cache:get(key)
  if cached then return cached end

  local all = {}
  local access = {}
  local header_filter = {}
  for _, req_rule_raw in pairs(plugin_conf.rules_request) do
    local ok, req_rule_or_err = pcall(cjson.decode, req_rule_raw)
    if ok then
      table.insert(all, req_rule_or_err)
      if req_rule_or_err.phase == "access" then
        table.insert(access, req_rule_or_err)
      elseif req_rule_or_err.phase == "header_filter" then
        table.insert(header_filter, req_rule_or_err)
      end
    else
      kong.log.err("Error parsing JSON rule: " .. tostring(req_rule_or_err))
    end
  end

  ka_compile.compile_rules(all, plugin_conf)

  -- `_prebody` is a compiler output, so the partition comes after compile.
  local access_prebody, access_rest = {}, {}
  for _, rule in ipairs(access) do
    if ka_compile.is_prebody_control(rule) then
      access_prebody[#access_prebody + 1] = rule
    else
      access_rest[#access_rest + 1] = rule
    end
  end

  local result = {
    all = all, access = access_rest, header_filter = header_filter,
    access_prebody = access_prebody,
  }
  if key then conf_cache:set(key, result) end
  return result
end

-- Lightweight `%{var}` resolver for access-phase callers that need to
-- resolve a small set of request-context macros (the rate_limit counter
-- key) without paying the cost of the full
-- inspection_table parser (which eagerly reads the request body and
-- has measurable PL1 side effects when invoked early). Falls back to
-- leaving unrecognised macros literal — same fail-soft posture as
-- engine:replace_variable_in_string when its inspection_table is
-- empty. Supported macros today:
--   %{remote_addr}     — ngx.var.remote_addr (Kong-visible client IP)
--   %{request.method}  — HTTP method
--   %{request.host}    — Host header
--   %{request.scheme}  — http / https
--   %{request.path}    — raw path (no querystring)
--   %{connection.id}   — pseudonymous connection id (ka_tls), for a
--                        per-connection rather than per-IP counter
--   %{time.<field>}    — the request's time in the service's time_zone
--                        (ka_time), e.g. a counter per local day
--   %{request_cookies.<name>}, %{request.query.value:<name>},
--   %{request.body.urlencode.value:<name>} and %{sha256:<macro>} — through
--                        the engine's per-client pass, so a rate_limit key
--                        and a redis_* action key agree on the same string
-- Anything else stays literal. Second return value: true when a per-client
-- macro had no value (cookie or argument missing); the caller must not use
-- the key.
local resolve_request_macros = function(str)
  if type(str) ~= "string" then return str, false end
  -- Cheap early-out for the common case of no macros at all. The
  -- 2-character `%{` substring is what gsub's pattern matches; we
  -- pass plain=true so the search is a literal byte-match (a
  -- previous version used `%%{` which is actually the 3-character
  -- sequence `%`,`%`,`{` and silently skipped every callsite).
  if not str:find("%{", 1, true) then return str, false end

  local resolvers = {
    ["remote_addr"]    = function() return tostring(ngx.var.remote_addr or "") end,
    ["request.method"] = function() return tostring(kong.request.get_method() or "") end,
    ["request.host"]   = function() return tostring(kong.request.get_host() or "") end,
    ["request.scheme"] = function() return tostring(kong.request.get_scheme() or "") end,
    ["request.path"]   = function() return tostring(kong.request.get_path() or "") end,
    -- Pinned into the plugin ctx by ka_tls.populate at the top of access, so
    -- it is there by the time a rate_limit key is resolved. Returns nil when
    -- connection ids are unavailable, and the macro then stays literal — an
    -- empty segment would fold every client into one shared counter.
    ["connection.id"]  = function()
      local cid = kong.ctx.plugin and kong.ctx.plugin.connection_id
      return cid and tostring(cid) or nil
    end,
  }
  local resolved = str:gsub("%%{([^}]+)}", function(name)
    local fn = resolvers[name]
    local v
    if fn then
      v = fn()
    else
      v = ka_time.value(kong.ctx.plugin, name)
    end
    if v then return v end
    return "%{" .. name .. "}"  -- leave literal
  end)
  return engine:__resolve_client_key_macros(resolved)
end

-- Selector grammar for `rule_action_overrides` / `rule_response_overrides`.
-- `selector` matches when ANY positive criterion (ids / id_ranges / tags)
-- matches AND no `except_*` criterion matches. Empty positive set means
-- "match everything" — useful for "override default for all rules".
local selector_matches = function(selector, rule)
  if not selector or not rule then return false end

  -- except_* short-circuits negative.
  if selector.except_ids and rule.id then
    for _, eid in ipairs(selector.except_ids) do
      if tostring(eid) == tostring(rule.id) then return false end
    end
  end
  if selector.except_tags and rule.tags then
    for _, etag in ipairs(selector.except_tags) do
      for _, rtag in ipairs(rule.tags) do
        if rtag == etag then return false end
      end
    end
  end

  -- positive: if no positive criteria, the selector matches everything
  -- that wasn't excluded above. Useful for "fix every rule except …".
  local has_positive = (selector.ids and #selector.ids > 0)
                    or (selector.id_ranges and #selector.id_ranges > 0)
                    or (selector.tags and #selector.tags > 0)
                    or (selector.any == true)
  if not has_positive then return false end
  if selector.any == true then return true end

  if selector.ids and rule.id then
    for _, sid in ipairs(selector.ids) do
      if tostring(sid) == tostring(rule.id) then return true end
    end
  end
  if selector.id_ranges and rule.id then
    local rule_id_n = tonumber(rule.id)
    if rule_id_n then
      for _, rng in ipairs(selector.id_ranges) do
        local lo, hi = string.match(rng, "^(%d+)%-(%d+)$")
        if lo and hi and rule_id_n >= tonumber(lo) and rule_id_n <= tonumber(hi) then
          return true
        end
      end
    end
  end
  if selector.tags and rule.tags then
    for _, stag in ipairs(selector.tags) do
      for _, rtag in ipairs(rule.tags) do
        if rtag == stag then return true end
      end
    end
  end

  return false
end

-- Lazy-parse + cache the two override arrays per (plugin instance,
-- configuration). Same caching scheme as `get_plugin_dynamic_rules`: keyed
-- by conf_cache_key (plugin id + configuration hash), never by the
-- table address, which the GC recycles across plugin instances; a
-- configuration change lands on a new key.
local DEFAULT_FIX_PATTERN = [=[[<>"';&|`$()]]=]

local get_overrides_cached = function(plugin_conf)
  local key = conf_cache_key("overrides", plugin_conf)
  local cached = key and conf_cache:get(key)
  if cached then return cached end

  local out = { action_overrides = {}, response_overrides = {} }

  for _, raw in ipairs(plugin_conf.rule_action_overrides or {}) do
    local ok, parsed = pcall(cjson.decode, raw)
    if ok and type(parsed) == "table" and parsed.selector and parsed.action then
      table.insert(out.action_overrides, parsed)
    else
      kong.log.err("[karna] invalid rule_action_overrides entry: " .. tostring(raw):sub(1, 200))
    end
  end

  for _, raw in ipairs(plugin_conf.rule_response_overrides or {}) do
    local ok, parsed = pcall(cjson.decode, raw)
    if ok and type(parsed) == "table" and parsed.selector and parsed.response then
      table.insert(out.response_overrides, parsed)
    else
      kong.log.err("[karna] invalid rule_response_overrides entry: " .. tostring(raw):sub(1, 200))
    end
  end

  if key then conf_cache:set(key, out) end
  return out
end

-- Compiled per-path limit overrides (`limit_arg_num_overrides`,
-- `request_body_limit_overrides`), cached per (plugin instance, configuration)
-- like the override arrays above, then resolved against the request method and
-- normalized path. Returns the matching entry or nil. No overrides configured =
-- one table length check per request, nothing else. An entry this node cannot
-- compile is logged and dropped, so its path keeps the service limit.
local resolve_path_limit_override = function(plugin_conf, field, cache_prefix, kind)
  local entries = plugin_conf[field]
  if type(entries) ~= "table" or #entries == 0 then return nil end

  local key = conf_cache_key(cache_prefix, plugin_conf)
  local compiled = key and conf_cache:get(key)
  if not compiled then
    local errs
    compiled, errs = ka_arg_limits.compile(entries, nil, kind)
    for _, e in ipairs(errs) do
      kong.log.err("[karna] " .. field .. ": " .. e)
    end
    if key then conf_cache:set(key, compiled) end
  end

  return ka_arg_limits.resolve(compiled, kong.request.get_method(), kong.request.get_path())
end

local resolve_arg_limit_override = function(plugin_conf)
  return resolve_path_limit_override(plugin_conf, "limit_arg_num_overrides", "arg_limits")
end

local resolve_body_limit_override = function(plugin_conf)
  return resolve_path_limit_override(plugin_conf, "request_body_limit_overrides", "body_limits")
end

-- Passed to the header gate as a function: it is resolved only when the
-- request carries a repeated header.
local resolve_dup_header_override = function(plugin_conf)
  return resolve_path_limit_override(plugin_conf, "request_headers_duplicate_allowed_overrides",
                                     "dup_headers", "headers")
end

-- Compiled audit-log redaction spec, cached per (plugin instance,
-- configuration) exactly like the override arrays above. `compile` returns nil
-- when nothing would ever be masked, and an LRU cannot hold nil, so `false` is
-- the "compiled to nothing" sentinel: without it a deployment with redaction
-- switched off would recompile the spec on every logged request.
local get_redact_spec_cached = function(plugin_conf)
  local key = conf_cache_key("redact", plugin_conf)
  if key then
    local cached = conf_cache:get(key)
    if cached ~= nil then
      if cached == false then return nil end
      return cached
    end
  end

  local spec = ka_redact.compile(plugin_conf)
  if key then
    -- Written with an if, not `spec == nil and false or spec`: that idiom can
    -- never yield false in Lua, so the sentinel would be stored as nil and the
    -- "nothing to mask" answer would recompile on every logged request.
    if spec == nil then
      conf_cache:set(key, false)
    else
      conf_cache:set(key, spec)
    end
  end
  return spec
end

-- Apply config-level overrides on top of the rule's declared action.
-- Returns a fresh `action` table (or the original reference if no
-- override matched). NEVER mutates the cached rule. The caller is
-- expected to swap the action on a shallow copy of rule_matched_obj
-- so downstream branches (sanitize dispatch, audit log) see the
-- effective behaviour.
local apply_action_and_response_overrides = function(plugin_conf, rule)
  local overrides = get_overrides_cached(plugin_conf)
  local n_a = #overrides.action_overrides
  local n_r = #overrides.response_overrides
  if n_a == 0 and n_r == 0 then return rule.action end

  local effective = rule.action

  -- action override (first matching wins)
  if n_a > 0 then
    for _, ov in ipairs(overrides.action_overrides) do
      if selector_matches(ov.selector, rule) then
        local t = ov.action and ov.action.type
        if t == "fix" then
          effective = {
            fix_matched_parts = {
              remove_chars_pattern = ov.action.remove_chars_pattern or DEFAULT_FIX_PATTERN,
            },
          }
        elseif t == "passthrough" then
          effective = { setvar = {} }
        elseif t == "block" then
          -- status_code only when the rule had no fixed_response: body
          -- and headers stay nil so the serve path fills them from
          -- default_block_response_* / the built-in fallback.
          local base = (rule.action and rule.action.fixed_response)
            or { status_code = 403 }
          effective = { fixed_response = {
            status_code = base.status_code,
            body = base.body,
            headers = base.headers,
          } }
        end
        break
      end
    end
  end

  -- response override (customises body/status/headers if action is block)
  if n_r > 0 and effective and effective.fixed_response then
    for _, ov in ipairs(overrides.response_overrides) do
      if selector_matches(ov.selector, rule) then
        local fr = effective.fixed_response
        -- ensure we own the fixed_response table — it may still point
        -- at the cached rule's original when no action override fired.
        local new_fr = {
          status_code = fr.status_code,
          body = fr.body,
          headers = {},
        }
        if fr.headers then
          for k, v in pairs(fr.headers) do new_fr.headers[k] = v end
        end
        if ov.response.status_code then new_fr.status_code = ov.response.status_code end
        if ov.response.body then
          -- Operator-authored body used verbatim. We deliberately do NOT
          -- resolve %{...} macros here: this body is reflected back to the
          -- client in Karna's own block response, and request-derived macros
          -- (e.g. %{request.path} / %{request.host}) would let an attacker
          -- place their input into that response — a reflected-XSS sink if the
          -- operator serves the page as HTML. HTML-escaping is not enough
          -- (it depends on the output context the operator chose). A static,
          -- operator-controlled body is safe by construction.
          new_fr.body = ov.response.body
        end
        if ov.response.headers then
          for k, v in pairs(ov.response.headers) do new_fr.headers[k] = v end
        end
        effective = { fixed_response = new_fr }
        if rule.action and rule.action.setvar then effective.setvar = rule.action.setvar end
        if rule.action and rule.action.fix_matched_parts then effective.fix_matched_parts = rule.action.fix_matched_parts end
        break
      end
    end
  end

  return effective
end

-- Side-effects of a matched rule's `rule_control` list onto the
-- per-request `kong.ctx.plugin.rule_controls`. Extracted so both the
-- standard evaluate_rules path (first-match-wins) and the CRS-plugins
-- multi-match path can apply controls without duplicating dispatch.
-- Single applier for `rule_control` side effects, in ka_engine so the engine's
-- own inline call site (loop_rules, non-terminal matches) and the two handler
-- call sites share one implementation. See
-- ka_engine:__apply_rule_controls_inline for the directive list.
local apply_rule_controls = function(rule)
  engine.__apply_rule_controls_inline(rule.rule_control, rule.id)
end

-- True when a rule has flipped this request to detection-only via
-- ctl:ruleEngine=DetectionOnly. Detection-only means "observe, don't alter the
-- transaction": rules still match, still run their side effects
-- (set_variable / set_log_fields / redis_*) and still land in the audit log, but
-- nothing that changes what upstream or the client sees is allowed to run.
--
-- Separate from `engine_blocking_mode` on purpose. `fix_matched_parts` has
-- always sanitized regardless of the service's blocking mode, and that is not
-- changed here — only the rule control suppresses it.
local detection_only_active = function()
  local rc = kong.ctx.plugin and kong.ctx.plugin.rule_controls
  return (rc and rc.detection_only) == true
end

-- Terminal blocking (fixed_response, the rate_limit 429) fires only when the
-- service is in blocking mode AND this request has not been flipped to
-- detection-only — unless a rule applied ctl:ruleEngine=On (`engine_on`), which
-- forces blocking for the rest of the request whatever the service setting and
-- whatever an earlier DetectionOnly said. The applier keeps `engine_on` and
-- `detection_only` mutually exclusive (last applied wins) and never lets
-- `engine_on` survive next to `engine_off`.
--
-- Note the always-on validation gates in ka_engine read plugin_conf directly,
-- never this function: neither `detection_only` nor `engine_on` changes what a
-- gate does. The one control a gate honours is `body_access_off`, and only the
-- three body gates, through the body getters (see the pre-body controls pass
-- in plugin:access).
local rule_blocking_enabled = function(plugin_conf)
  local rc = kong.ctx.plugin and kong.ctx.plugin.rule_controls
  if rc and rc.engine_on == true then return true end
  if not plugin_conf.engine_blocking_mode then return false end
  return not detection_only_active()
end

local function valid_ban_policy(rl)
  local ban = type(rl) == "table" and rl.ban
  if type(ban) ~= "table" or type(ban.key) ~= "string" or ban.key == "" then return nil end
  local duration = tonumber(ban.duration_seconds)
  local excess = tonumber(ban.after_exceedances or 1)
  local limit = tonumber(rl.limit)
  local window = tonumber(rl.window_seconds) or 60
  if window <= 0 then window = 60 end
  if not duration or duration < 1 or duration > 86400 or duration ~= math.floor(duration)
      or not excess or excess < 1 or excess > 100000 or excess ~= math.floor(excess)
      or not limit or limit < 1 or limit ~= math.floor(limit)
      or not window or window < 1 or window ~= math.floor(window) then return nil end
  return duration, excess
end

local function service_ban_key(plugin_conf, service_id, rule)
  local rl = rule.action and rule.action.rate_limit
  if not service_id or not rule.id or not valid_ban_policy(rl) then return nil end
  local ban_key, absent = resolve_request_macros(rl.ban.key)
  -- No cookie, no ban key: a shared key would ban every cookieless client.
  if absent then return nil, true end
  return "karna:ban:" .. rate_limit_scope(plugin_conf) .. ":" .. service_id
      .. ":" .. tostring(rule.id) .. ":" .. ban_key
end

-- Rate-limit matches are noisy by nature: every request admitted by the rule
-- still matches its conditions. Keep the useful enforcement events by default
-- and let operators opt into the former per-match stream explicitly.
local function set_rate_limit_audit_eligibility(match_entry, rl)
  match_entry.audit_loggable = rl.log_all_matches == true
      or match_entry.rate_limited == true
      or match_entry.rate_limit_ban_active == true
end

-- Evaluate a pack of `pass`-action rules (CRS exclusion plugins +
-- `custom_secrules` whose actions are purely ctl:* / setvar:* side
-- effects), applying every matching rule's rule_control. Unlike the
-- standard `evaluate_rules` path this does NOT stop on first match
-- and does NOT honor fixed_response (those rules belong in the main
-- rule pool, evaluated through `loop_rules`).
local apply_pass_rule_controls = function(plugin_conf, rules, phase)
  if not rules or #rules == 0 then return end
  local matched = engine:loop_rule_controls_pass(plugin_conf, rules, phase)
  for _, rule in pairs(matched) do
    if rule.rule_control then
      apply_rule_controls(rule)
    end
  end
end

local evaluate_rules = function(plugin_conf, rules, phase)
  local is_rule_matched, rule_matched_obj, matches_info, err = engine:loop_rules(plugin_conf, rules, phase)
  if err then
    debug("Error looping local rules: "..err)
    response_exit(
      500,
      "Error looping local rules: "..err,
      {
        ["content-type"] = "text/plain",
        ["cache-control"] = "max-age=0, private, no-store, no-cache, must-revalidate"
      }
    )
  end
  if is_rule_matched then

    -- mcp_event-phase rules don't terminate the request (headers already
    -- sent). Stash the action on kong.ctx.plugin.mcp.event_action; the
    -- caller (ka_mcp.body_filter) reads it and rewrites the SSE chunk.
    if phase == "mcp_event"
       and rule_matched_obj.action
       and rule_matched_obj.action.mcp_event_action
       and kong.ctx.plugin.mcp then
      kong.ctx.plugin.mcp.event_action = rule_matched_obj.action.mcp_event_action
      return
    end

    -- Apply config-level action / response overrides. The original
    -- rule object stays immutable — we shallow-copy and swap `.action`
    -- so the rest of the dispatch (sanitize, fixed_response, audit
    -- log) sees the effective behaviour. No-op (returns the original
    -- action reference) when no override matches this rule.
    if rule_matched_obj.action then
      local effective_action = apply_action_and_response_overrides(plugin_conf, rule_matched_obj)
      if effective_action ~= rule_matched_obj.action then
        local copy = {}
        for k, v in pairs(rule_matched_obj) do copy[k] = v end
        copy.action = effective_action
        rule_matched_obj = copy
      end
    end

    -- Record the match so the log phase can surface it in audit log v2.
    -- Without this, only the always-on gate violations (method/path/CT)
    -- showed up in the v2 `matches[]` array; standard rule matches were
    -- silently swallowed when blocking-mode response_exit'd. We populate
    -- here once and let the downstream branches mutate `sanitized` /
    -- response details before the log phase reads it.
    local match_entry = {
      rule = rule_matched_obj,
      part = matches_info,
      sanitized = false,
    }
    table.insert(kong.ctx.plugin.ka_matched_rules, match_entry)

    -- A terminal rule can also carry rule_control (a blocking rule that drops a
    -- noisy CRS id, a virtual patch that forces the engine On). Applied HERE,
    -- before the rule's own action is dispatched, in ModSecurity order: ctl:* is
    -- non-disruptive and runs first, then the disruptive action is checked
    -- against the engine state it just set. That is what lets `engine_on` +
    -- `fixed_response` block on a detection-only service, and what makes
    -- `detection_only` + `fixed_response` on one rule observe instead of block.
    -- It also has to be here mechanically: response_exit does not return, and
    -- the sanitize / rate-limit branches below return early, so anything placed
    -- after them never ran for those rules. Same single applier the pass-rule
    -- path and the engine's inline call site use.
    if rule_matched_obj.rule_control then
      apply_rule_controls(rule_matched_obj)
    end

    -- sanitize-not-block: when a rule carries a `fix_matched_parts`
    -- action, Karna strips dangerous characters from the matched
    -- targets in-place and lets the request continue to upstream. This
    -- is the killer FP-mitigation: a payload that looks like SQLi/XSS
    -- but is actually a proper name ("O'Brien") or a street address
    -- ("Via dell'Orso, 5") goes through with the unsafe characters
    -- removed. Takes precedence over `fixed_response` when both are
    -- declared on the same rule — sanitize wins because it preserves
    -- the user journey.
    --
    -- Under ctl:ruleEngine=DetectionOnly the strip is skipped: sanitizing is
    -- disruptive (it rewrites what upstream receives), and detection-only means
    -- observe without altering the transaction. The match is still logged, as
    -- `detect` rather than `sanitized`.
    --
    -- The exception is a match on an uploaded file's content
    -- (`request.body.multipart.file_head` / `file_content`): there is nothing
    -- to strip safely, so the rule blocks instead (its own fixed_response, or
    -- the default block page). The swap goes on a shallow copy, never on the
    -- cached rule.
    if rule_matched_obj.action and rule_matched_obj.action.fix_matched_parts and matches_info then
      if engine.__matches_upload_content(matches_info) then
        local blocking_copy = {}
        for k, v in pairs(rule_matched_obj) do blocking_copy[k] = v end
        blocking_copy.action = { fixed_response = rule_matched_obj.action.fixed_response or {} }
        rule_matched_obj = blocking_copy
      else
        if not detection_only_active() then
          engine:__fix_matching_parts(rule_matched_obj, matches_info)
          match_entry.sanitized = true
        end
        -- skip the block branch; sanitize already mutated the upstream
        -- request and the response should be whatever upstream returns.
        return
      end
    end

    -- Rate-limit action: when a rule with `rate_limit` declared on its
    -- action fires, Karna increments a Redis counter keyed by the plugin
    -- instance + the rule id + the resolved `key` macro (default `%{remote_addr}`),
    -- sets a TTL = `window_seconds` the first time the counter is
    -- created (fixed-window semantics), and:
    --   - if the post-incr count exceeds `limit` → respond with the
    --     configured response (defaults to 429 Too Many Requests).
    --   - otherwise → request continues to upstream as if the rule
    --     hadn't fired.
    -- Counter increments happen regardless of engine_blocking_mode
    -- (detection-only dry runs are useful for tuning thresholds);
    -- the terminal 429 only fires when blocking is on.
    if rule_matched_obj.action and rule_matched_obj.action.rate_limit then
      local rl = rule_matched_obj.action.rate_limit
      local limit = tonumber(rl.limit) or 0
      -- A non-positive window is a misconfiguration, and it must not become an
      -- unbounded counter: the counter would never reset, so every later match
      -- would get the terminal 429 forever. Fall back to the documented
      -- default rather than leaving a key with no TTL behind.
      local window = tonumber(rl.window_seconds) or 60
      if window <= 0 then window = 60 end
      local key_macro = rl.key
      if type(key_macro) ~= "string" or key_macro == "" then
        key_macro = "%{remote_addr}"
      end
      local resolved_key, key_absent = resolve_request_macros(key_macro)
      if key_absent then
        -- A per-client macro (cookie) has no value: counting it would put every
        -- such client into one shared bucket. Not limited, nothing counted.
        kong.log.debug("Karna: rate_limit skipped (rule ", tostring(rule_matched_obj.id),
                       "), a key macro has no value: ", key_macro)
        set_rate_limit_audit_eligibility(match_entry, rl)
        return
      end
      local scope = rate_limit_scope(plugin_conf)
      local full_key = "karna:rl:" .. scope .. ":" .. tostring(rule_matched_obj.id) .. ":" .. tostring(resolved_key)
      local rconf = engine:get_redis_conf(plugin_conf)

      local count
      local seconds, excess = valid_ban_policy(rl)
      local service_id = routed_service_id()
      local ban_blocking = plugin_conf.engine_blocking_mode and not detection_only_active()
      -- A ban requires a routed service. Without one, keep ordinary limiting
      -- rather than creating state that could affect another service.
      local ban_key, ban_key_absent
      if ban_blocking and seconds and service_id and rule_matched_obj.id then
        ban_key, ban_key_absent = service_ban_key(plugin_conf, service_id, rule_matched_obj)
      end
      if ban_key then
        full_key = "karna:rl:" .. scope .. ":" .. service_id .. ":"
            .. tostring(rule_matched_obj.id) .. ":" .. tostring(resolved_key)
        local created, ttl, active
        count, created, ttl, active = utils:redis_incr_key_with_ban(
            rconf, full_key, window, ban_key, limit, seconds, excess)
        match_entry.rate_limit_ban_key = ban_key
        match_entry.rate_limit_ban_created = created
        match_entry.rate_limit_ban_ttl = ttl
        match_entry.rate_limit_ban_active = active
        match_entry.rate_limit_count = count
        match_entry.rate_limit_limit = limit
        match_entry.rate_limit_window = window
        match_entry.rate_limit_key = full_key
        match_entry.rate_limited = active or (count ~= nil and limit > 0 and count > limit)
        set_rate_limit_audit_eligibility(match_entry, rl)
        if active then
          local resp = rl.ban.response or {}
          local body, headers = utils:build_block_response(plugin_conf, resp.body,
              resp.headers, "Forbidden\r\n")
          if not headers["retry-after"] then headers["Retry-After"] = tostring(ttl) end
          return response_exit(tonumber(resp.status_code) or 403, body, headers)
        end
      else
        if rl.ban and ban_blocking and not ban_key_absent then
          kong.log.err("Karna: invalid rate_limit.ban configuration for rule ", tostring(rule_matched_obj.id))
        end
        count = utils:redis_incr_key(rconf, full_key, window)
      end
      match_entry.rate_limit_count = count
      match_entry.rate_limit_limit = limit
      match_entry.rate_limit_window = window
      match_entry.rate_limit_key = full_key
      match_entry.rate_limited = (count ~= nil and limit > 0 and count > limit)
      set_rate_limit_audit_eligibility(match_entry, rl)

      if rule_blocking_enabled(plugin_conf) and match_entry.rate_limited then
        local resp = rl.response or {}
        -- "ratelimit" variant: default_ratelimit_response_* slots between
        -- the rule's own response and the block-page defaults, so throttled
        -- clients can get a dedicated page instead of the attack-block one.
        local body, headers = utils:build_block_response(plugin_conf, resp.body, resp.headers, "Too Many Requests\r\n", nil, "ratelimit")
        if not headers["retry-after"] then
          headers["Retry-After"] = tostring(window)
        end
        response_exit(
          tonumber(resp.status_code) or 429,
          body,
          headers
        )
      end
      -- Counter has been bumped; the rule's role for this request is
      -- done. Skip the standard block / control branches below.
      return
    end

    -- Whether THIS rule's fixed_response is enforced, decided now that its own
    -- controls are in. Recorded per entry because the audit log is written with
    -- the request's final state: a rule that only detected, followed by one
    -- that forced the engine On and blocked, must still read `detect`.
    local blocking = rule_blocking_enabled(plugin_conf)
    if rule_matched_obj.action and rule_matched_obj.action.fixed_response then
      match_entry.blocked = blocking
    end

    -- if blocking mode enabled (or forced by ctl:ruleEngine=On, and no
    -- ctl:ruleEngine=DetectionOnly), exit with error
    if blocking then
      if rule_matched_obj.action then

        if rule_matched_obj.action.fixed_response then
          local fr = rule_matched_obj.action.fixed_response
          if plugin_conf.private_debug then
            -- Echo the matched rule id in a response header as well.
            -- The JSON body in `private_debug` mode carries the same
            -- info, but HTTP HEAD responses strip the body — the header
            -- is the only channel that survives, so test harnesses
            -- (CRS regression suite) can identify which rule fired
            -- regardless of method.
            local extra
            if rule_matched_obj.id then
              extra = { ["x-karna-rule-id"] = tostring(rule_matched_obj.id) }
            end
            local _, dbg_headers = utils:build_block_response(plugin_conf, nil, fr.headers, nil, extra)
            response_exit(
              fr.status_code or 403,
              cjson.encode(ka_compile.public_view(rule_matched_obj)),
              dbg_headers
            )
          else
            -- body/headers precedence: rule-authored (fr, includes any
            -- rule_response_overrides merge) → default_block_response_*
            -- (plugin config) → built-in "Forbidden\r\n".
            local body, headers = utils:build_block_response(plugin_conf, fr.body, fr.headers, "Forbidden\r\n")
            response_exit(
              fr.status_code or 403,
              body,
              headers
            )
          end
        end

      end
    end

  end
end

function plugin:init_worker()
  if conf_cache then
    debug("Loading rules on worker number "..ngx.worker.id())

    local rules = {}
    local rcontrol_rules = {}
    local dfiles = {}

    -- flush the per-config cache
    conf_cache:flush_all()
    conf_cache_live = {}
    conf_identity = setmetatable({}, { __mode = "k" })

    -- the CRS pack lives in module locals, out of reach of LRU eviction
    rules, rcontrol_rules, dfiles = engine:load_rules()
    crs_rules = rules
    crs_rcontrol_rules = rcontrol_rules

    local ka_dfiles = {}
    for condition_value,dfile in pairs(dfiles) do
      ka_dfiles[condition_value] = dfile
    end
    crs_dfiles = ka_dfiles

    debug("#########> Loaded "..tostring(#rules).." CRS rules on worker number "..ngx.worker.id())

    -- Global rules pack: read inline from disk (KARNA_GLOBAL_RULES_PATH) and
    -- polled from Redis (KARNA_REDIS_URL, HMAC-verified). init_worker cannot
    -- use cosockets, so the Redis half only schedules its timers (immediate
    -- load + poll) while the disk half is read here and is live before the
    -- first request. The engine/compile refs are injected to keep
    -- ka_global_rules requirable from plain-Lua unit tests. No-op when neither
    -- env var is set.
    ka_global_rules.init({ engine = engine, compile = ka_compile.compile_rules })

    -- TLS telemetry / connection id per-worker state: HMAC key from
    -- KARNA_CONNECTION_ID_HMAC_KEY (random per worker when unset, one warning),
    -- per-worker nonce, serial -> id LRU. Fail-open: on error the audit log and
    -- the connection.id variable simply have no connection id.
    local ok_tls, err_tls = pcall(ka_tls.init)
    if not ok_tls then
      kong.log.warn("[karna] ka_tls.init failed, connection ids disabled: ", err_tls)
    end

    -- RE2 @rx gate (engine_re2_scan spike — memory karna-re2-spike). Build the
    -- RE2::Set over gateable CRS @rx once per worker; config-independent, so
    -- built unconditionally (usage is flag-gated at request time). nil when
    -- libka_re2.so is unavailable -> engine_re2_scan falls back to the Lua path.
    local ok_gate, gate = pcall(ka_re2_gate.build, rules)
    if ok_gate and gate then
      engine._re2_gate = gate
      local st = gate.stats or {}
      kong.log.notice("[karna] RE2 gate built: "..tostring(gate.gateable).." gateable / "
            ..tostring(gate.n_patterns).." patterns / "..tostring(gate.rejected)
            .." RE2-rejected / "..tostring(#gate.specs).." scan specs"
            .." | excl: not_rx="..tostring(st.not_rx).." negated="..tostring(st.negated)
            .." multimatch="..tostring(st.multimatch).." macro="..tostring(st.macro)
            .." unresolvable="..tostring(st.unresolvable).." / total="..tostring(st.total))
      kong.log.notice("[karna] RE2 gate unresolvable vars: "..tostring(gate.unres))
    else
      engine._re2_gate = nil
      if not ok_gate then
        debug("#########> RE2 gate build error (engine_re2_scan disabled): "..tostring(gate))
      end
    end
  end
end

-- Check bans for the routed service before the cache short-circuit and before
-- matching rule conditions. A ban triggered on one path covers every path of
-- that service, without requiring a separate Redis-inspection rule.
local function enforce_service_bans(plugin_conf)
  if not plugin_conf.engine_blocking_mode then return end
  local service_id = routed_service_id()
  if not service_id then return end
  local keys, policies, audit_rules, seen = {}, {}, {}, {}
  local function collect(rule_pack)
    for _, rule in ipairs(rule_pack or {}) do
      if rule.phase == "access" and rule.id and rule.action then
        local action = apply_action_and_response_overrides(plugin_conf, rule)
        local effective = rule
        if action ~= rule.action then
          effective = {}
          for k, v in pairs(rule) do effective[k] = v end
          effective.action = action
        end
        local key = service_ban_key(plugin_conf, service_id, effective)
        if key and not seen[key] then
          seen[key] = true
          keys[#keys + 1] = key
          policies[#policies + 1] = action.rate_limit.ban
          audit_rules[#audit_rules + 1] = effective
        end
      end
    end
  end
  local dynamic = get_plugin_dynamic_rules(plugin_conf)
  collect(dynamic.detection.access)
  local global = ka_global_rules.get()
  if global then collect(global.detection.access) end
  if plugin_conf.local_rules_enabled then collect(get_local_request_rules(plugin_conf).access) end
  if plugin_conf.coreruleset_enabled then collect(crs_rules) end
  if #keys == 0 then return end
  local index, ttl = utils:redis_first_active_ban(engine:get_redis_conf(plugin_conf), keys)
  if not index then return end
  local active_rule = audit_rules[index]
  table.insert(kong.ctx.plugin.ka_matched_rules, {
    rule = active_rule,
    part = nil,
    blocked = true,
    audit_loggable = true,
    rate_limited = true,
    rate_limit_ban_key = keys[index],
    rate_limit_ban_created = false,
    rate_limit_ban_active = true,
    rate_limit_ban_ttl = ttl,
  })
  local response = policies[index].response or {}
  local body, headers = utils:build_block_response(plugin_conf, response.body,
      response.headers, "Forbidden\r\n")
  if not headers["retry-after"] then headers["Retry-After"] = tostring(ttl) end
  return response_exit(tonumber(response.status_code) or 403, body, headers)
end

-- Per-request scratch tables the engine writes into (the value and variable
-- caches, the matched rules, the `var:` rule variables) plus the one flag a
-- rule can flip. `access` creates them before anything can leave the phase;
-- `header_filter` creates them when access never ran for the request (a
-- sibling plugin served the response from its cache) and local response-phase
-- rules are about to be evaluated. See the comment at the top of plugin:access.
local function init_request_scratch()
  kong.ctx.plugin.ka_value_cache = {}
  kong.ctx.plugin.ka_variable_cache = {}
  kong.ctx.plugin.ka_matched_rules = {}
  kong.ctx.plugin.rule_variables = {}
  -- Variables that can be overwritten by rules
  kong.ctx.plugin.enable_check_arg_len = true
end

-- The empty per-request rule-control store. Its fields are documented where
-- access creates it, after the always-on validation gates.
local function new_rule_controls()
  return {
    ids = {},
    ids_targets = {},
    tags = {},
    removed_tags = {},
    remove_target_from_all_rules = {},
    engine_off = false,
    detection_only = false,
    engine_on = false,
    body_access_off = false,
    audit_request_body = false,
  }
end

function plugin:access(plugin_conf)
  -- Per-request scratch context, initialised BEFORE anything can leave this
  -- function. `access` has four early exits — the cache short-circuit below, the
  -- self-identification path, the profiling trigger, and the local-IP skip — and
  -- all of them used to return with `kong.ctx.plugin` still empty while
  -- `header_filter`, `body_filter` and `log` ran anyway, for this plugin and for
  -- every other plugin in the chain. Karna's own later phases are nil-guarded, so
  -- a Karna-only deployment never noticed; a chained one can, and the symptom is
  -- ugly and hard to trace (no response headers, the stream dies, only on the one
  -- path that exits early). Initialising first costs four empty tables and makes
  -- the invariant simple: whatever happens next, the context exists.
  --
  -- Deliberately NOT hoisted: `kong.ctx.plugin.rule_controls`, which is created
  -- after the always-on validation gates precisely so no `ctl:*` directive can
  -- switch them off. See the comment at its assignment below.
  init_request_scratch()

  -- One clock read per request: every time.* variable and macro uses it.
  ka_time.pin(kong.ctx.plugin, plugin_conf.time_zone, ngx.time())

  -- Request header NAMES in wire order and casing, for the audit log
  -- (`request.header_names` + `header_names_capture`, both formats). Captured
  -- here, before every early exit below and before any plugin (this one
  -- included) rewrites a header, so on HTTP/1.x the list is the wire view.
  -- Fail-open: an error leaves the two fields absent and touches nothing else.
  do
    local ok, names, mode = pcall(ka_header_names.capture)
    if ok then
      kong.ctx.plugin.request_header_names         = names
      kong.ctx.plugin.request_header_names_capture = mode
    end
  end

  -- Negotiated TLS telemetry + pseudonymous connection id, read once per
  -- request into kong.ctx.plugin.tls / .connection_id (ka_tls). Feeds the
  -- audit log `tls` / `network` blocks and the tls.* / connection.id rule
  -- variables, so it runs before any rule can ask for them. Fail-open.
  pcall(ka_tls.populate)

  enforce_service_bans(plugin_conf)

  -- skip access phase if response sent from cache
  if kong.ctx.shared.response_from_cache then
    return
  end

  -- Self-identification endpoint. A reserved well-known path that any caller
  -- can probe to confirm Karna is in the request path and read its build
  -- (version + git commit). Always on (no config flag), short-circuits before
  -- upstream like the block/rate-limit paths. This is a transparent watermark:
  -- the path is reserved, so it does not reach the upstream service.
  if kong.request.get_path() == "/.well-known/karna" then
    return response_exit(200, cjson.encode({
      engine       = "karna",
      version      = ka_version.version,
      commit       = ka_version.commit,
      commit_short = ka_version.commit_short,
      built_at     = ka_version.built_at,
    }), { ["content-type"] = "application/json" })
  end

  -- jit.p profiling trigger — only active when KARNA_PROFILE env is
  -- set on the worker (so this is a literal no-op in production: the
  -- os.getenv result is captured once at module load). Drive it with:
  --   X-Karna-Profile: start  → begin LuaJIT sampling profiler
  --   X-Karna-Profile: stop   → stop + flush report to
  --                             /tmp/karna-jitp.txt
  --   X-Karna-Profile: mem    → JSON memory snapshot of THIS worker: Lua heap
  --                             (collectgarbage("count")) and RSS from
  --                             /proc/self/status (ka-stress-test/argmem_load.py)
  --   X-Karna-Profile: gc     → same, after a full collectgarbage("collect"):
  --                             the live set, without the garbage the
  --                             incremental collector has not reached yet
  -- Run with KONG_NGINX_WORKER_PROCESSES=1 so all load hits the one
  -- worker the profiler is attached to.
  if _KARNA_PROFILE_ENABLED then
    local pdir = kong.request.get_header("x-karna-profile")
    if pdir == "start" then
      require("jit.p").start("3Fli", "/tmp/karna-jitp.txt")
      return kong.response.exit(200, "profile started\n")
    elseif pdir == "stop" then
      pcall(function() require("jit.p").stop() end)
      return kong.response.exit(200, "profile stopped\n")
    elseif pdir == "mem" or pdir == "gc" then
      local lua_kb_before = collectgarbage("count")
      if pdir == "gc" then collectgarbage("collect") end
      local lua_kb = collectgarbage("count")
      local rss_kb
      local f = io.open("/proc/self/status", "r")
      if f then
        for line in f:lines() do
          local v = line:match("^VmRSS:%s*(%d+)")
          if v then rss_kb = tonumber(v) break end
        end
        f:close()
      end
      return kong.response.exit(200, cjson.encode({
        worker_id     = ngx.worker.id(),
        pid           = ngx.worker.pid(),
        lua_kb        = lua_kb,
        lua_kb_before = lua_kb_before,
        rss_kb        = rss_kb,
        collected     = (pdir == "gc"),
      }), { ["content-type"] = "application/json" })
    end
  end

  -- if ignore from local IPs
  if plugin_conf.ignore_from_local_ips then
    local local_ips = ipmatcher.new({
        "127.0.0.0/8",
        "192.168.0.0/16",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "::1",
        "fe80::/32"
    })

    if local_ips:match(ngx.var.remote_addr) then
        debug("Ignoring request from local IP: " .. ngx.var.remote_addr)
        return
    end
  end

  -- (ka_value_cache / ka_variable_cache initialised at the top of this function)

  -- MCP detection + JSON-RPC envelope parsing. No-op when mcp_enabled=false.
  -- Populates kong.ctx.plugin.mcp consumed later by the variable resolver
  -- and by the mcp_method_in / mcp_jsonrpc_valid operators.
  if plugin_conf.mcp_enabled then
    ka_mcp.detect(plugin_conf)
    ka_mcp.parse_request(plugin_conf)
  end

  -- Rule Evaluation (access phase). ka_matched_rules and enable_check_arg_len
  -- are initialised at the top of this function.
  --
  -- Order, and why:
  --   1. the header-level gates (method, path, content-type charset) — hard
  --      limits, nothing can switch them off;
  --   2. the per-request rule-control store and the TX bag;
  --   3. the PRE-BODY controls pass: control-only access rules whose
  --      conditions never read the body (ka_compile.is_prebody_control), from
  --      every channel — custom_secrules / CRS plugins, the global pack,
  --      rules_request. This is ModSecurity phase 1: a
  --      `ctl:requestBodyAccess=Off` keyed on the path or a header is applied
  --      here, BEFORE the body is read;
  --   3b. the header gate (denied headers, repeated header names): after the
  --      pre-body pass so an `allow_duplicate_header` control can admit a
  --      repeated header; that control is the only one it reads;
  --   4. the three body gates (content-type enforce, body parser, argument
  --      count). Under body_access_off from step 3 they see no body: the body
  --      is never parsed, nothing is counted, nothing is blocked — and the
  --      ~30 MB a 20 000-argument form used to allocate before the switch-off
  --      rule could run is not allocated at all;
  --   5. everything else as before: post-body controls, detection rules,
  --      global, local, CRS.
  -- Only two controls reach a gate: body_access_off (the body gates) and
  -- allow_duplicate_header (the header gate). engine_off, detection_only and
  -- engine_on set in step 3 change nothing for any gate.

  -- check if method is allowed
  engine:method_allowed(plugin_conf)

  -- check path violations
  engine:uri_path_check_violation(plugin_conf)

  -- check if content-type charset is allowed
  engine:check_request_content_type_charset(plugin_conf)

  -- (rule_variables initialised at the top of this function)

  -- set transaction variables (for setvar support + CRS-setup-style
  -- config knobs). Karna users configure via plugin_conf; we mirror the
  -- relevant values into the TX bag so CRS rules that read TX:<name>
  -- directly (e.g. 920250's `TX:CRS_VALIDATE_UTF8_ENCODING @eq 1`) get
  -- the expected gate value without requiring crs-setup.conf.
  -- Lowercase keys — seclang emits `tx:<lowercase>` for TX:<NAME> lookups.
  kong.ctx.plugin.tx_variables = {
    crs_validate_utf8_encoding = plugin_conf.validate_utf8_encoding and "1" or "0",
  }

  -- set rule controls — per-request store populated by rules whose
  -- `rule_control` action fires (CRS `ctl:*` directives end up here).
  --   ids[<rule_id>]                 = { action = "remove" }  → drop rule entirely for this request
  --   ids_targets[<rule_id>]         = { target1, target2 }   → drop these targets when <rule_id> evaluates
  --   tags[<tag>]                    = { action = "remove_target", target = [...] }
  --   remove_target_from_all_rules   = [target1, target2, …]  → drop globally for this request
  --   engine_off                     = bool                   → ctl:ruleEngine=Off; skips all subsequent rules
  --   detection_only                 = bool                   → ctl:ruleEngine=DetectionOnly; rules still
  --                                                             match and log, terminal actions suppressed
  --   engine_on                      = bool                   → ctl:ruleEngine=On; terminal actions enforced
  --                                                             for the rest of the request even on a
  --                                                             detection-only service (clears detection_only;
  --                                                             engine_off still wins)
  --   engine_forced_by               = string|nil             → id of the rule that set engine_on (audit log)
  --   removed_tags[<tag>]            = true                   → ctl:ruleRemoveByTag; drop every rule
  --                                                             carrying <tag> for this request
  --   body_access_off                = bool                   → ctl:requestBodyAccess=Off; the request body
  --                                                             is not inspected for the rest of the request
  --   audit_request_body             = bool                   → ctl:auditLogParts=+C; attach the raw request
  --                                                             body to the audit record, if one is written
  --   _has_removed_tags              = bool                   → gate for the per-rule tag walk (perf)
  --   _has_tag_targets               = bool                   → gate for the per-rule tag-target walk (perf)
  --
  --   duplicate_headers_allowed      = { [name] = rule_id }   → allow_duplicate_header; created on first
  --                                                             use. Read only by the header gate
  --
  -- The method / path / charset gates above ran before this store existed. The
  -- header gate and the body gates run after the pre-body controls pass: the
  -- header gate honours duplicate_headers_allowed, the body gates
  -- body_access_off; every other control is invisible to every gate. To loosen
  -- a gate otherwise, use the schema knobs.
  kong.ctx.plugin.rule_controls = new_rule_controls()

  -- get the CRS rule pack (loaded from disk at init_worker)
  local rules = crs_rules
  if rules then
    debug("Loaded "..tostring(#rules).." CRS rules")
  end

  local rcontrol_rules = crs_rcontrol_rules
  if rcontrol_rules then
    debug("Loaded "..tostring(#rcontrol_rules).." CRS Rule Control rules")
  end

  -- get dfiles
  local dfiles = crs_dfiles

  -- get service local request rules from the per-plugin_conf cache.
  -- The cache carries the full list (for cross-phase consumption via
  -- kong.ctx.plugin.local_rules), the access-phase subset and the pre-body
  -- controls subset. See get_local_request_rules for the cache key + parse
  -- contract.
  local local_request_rules_cache = get_local_request_rules(plugin_conf)
  kong.ctx.plugin.local_rules = local_request_rules_cache.all
  local local_rules_request = local_request_rules_cache.access

  -- CRS exclusion plugins + inline custom_secrules, parsed and split once per
  -- (plugin instance, configuration). See get_plugin_dynamic_rules.
  local plugin_dyn_rules = get_plugin_dynamic_rules(plugin_conf)

  -- Global rules (disk and/or Redis pack, see ka_global_rules.lua). The pack
  -- reference is pinned in kong.ctx.plugin so later phases (header_filter,
  -- mcp_event) see the same snapshot even if the poll timer swaps the pack
  -- mid-request.
  local global_rules_pack = ka_global_rules.get()
  kong.ctx.plugin.global_rules = global_rules_pack

  -- PRE-BODY controls pass (ModSecurity phase 1). Control-only access rules
  -- whose conditions never read the request body, from every channel, in the
  -- same channel order the post-body passes use: custom_secrules / CRS plugins,
  -- then the global pack, then rules_request. Multi-match: every matching rule
  -- contributes its ctl:*. A rule listed here is not evaluated again later.
  apply_pass_rule_controls(plugin_conf, plugin_dyn_rules.controls_prebody.access, "access")
  if global_rules_pack and global_rules_pack.controls_prebody
     and #global_rules_pack.controls_prebody.access > 0 then
    apply_pass_rule_controls(plugin_conf, global_rules_pack.controls_prebody.access, "access")
  end
  if plugin_conf.local_rules_enabled and #local_request_rules_cache.access_prebody > 0 then
    apply_pass_rule_controls(plugin_conf, local_request_rules_cache.access_prebody, "access")
  end

  -- Header gate (request_headers_denied + repeated header names). It runs here,
  -- after the pre-body pass, so a pre-body control rule can admit a repeated
  -- header (allow_duplicate_header); no other rule control reaches it.
  engine:check_request_headers_allowed(plugin_conf, resolve_dup_header_override)

  -- block body-bearing requests whose content-type Karna cannot parse into
  -- ARGS (no content-type / text/plain / octet-stream / …) — closes the
  -- uninspectable-body bypass class. Gated by request_content_type_enforce,
  -- exempt under body_access_off (a body the operator switched off is not
  -- "uninspectable", it is uninspected by decision).
  engine:check_request_content_type_enforce(plugin_conf)

  -- Body size cap (request_body_limit / request_body_limit_overrides): an
  -- oversized body is refused (413) before the parser gate below reads or
  -- parses it. In detection mode the violation is logged and rule evaluation
  -- is skipped, like the argument-count gate: inspecting it is the cost the cap
  -- exists to bound. An oversized octet-stream body that does not look like
  -- JSON passes uninspected instead (see check_request_body_limit).
  if engine:check_request_body_limit(plugin_conf, resolve_body_limit_override(plugin_conf)) then
    return
  end

  -- pre-validate request body parser (multipart hardening flags reject
  -- malformed payloads upstream of rule evaluation; without this gate
  -- the rejection produces an empty values table and slips through).
  -- Under body_access_off the getter resolves empty without parsing.
  engine:check_request_body_parser(plugin_conf)

  -- DoS guard: cap arguments (query + urlencoded + multipart parts + JSON
  -- keys) at limit_arg_num. The body is parsed+cached above, so counting
  -- is cheap; over the limit we skip the ~160-rule scan (the real cost).
  -- In blocking mode this already returned 403; the flag only matters in
  -- detection mode, where we still skip the scan so a pathological request
  -- can't pin the worker. Under body_access_off only the query is counted.
  -- A matching limit_arg_num_overrides entry replaces the limit for this path.
  local ka_arg_limit_exceeded = engine:check_request_arg_count(plugin_conf,
    resolve_arg_limit_override(plugin_conf))

  -- Over the argument-count limit (detection mode): the body parsed clean
  -- but carries more args than limit_arg_num. Skip all rule evaluation —
  -- scanning a pathological request is the DoS. Setup above (local_rules,
  -- tx_variables, global pack pin) already ran so later phases stay
  -- consistent; the violation is recorded in ka_matched_rules for the audit
  -- log.
  if ka_arg_limit_exceeded then
    return
  end

  -- loop rule control
  evaluate_rules(plugin_conf, rcontrol_rules, "access")

  -- CRS exclusion plugins + inline custom_secrules. Evaluated AFTER the
  -- built-in rule controls and BEFORE local + global rules so the
  -- ctl:* directives they emit populate `kong.ctx.plugin.rule_controls`
  -- in time to affect every subsequent rule's evaluation. Unlike the
  -- detection-rule path, this evaluator does NOT stop on first match
  -- — every matching pass-rule contributes its ctl:* side-effects
  -- (the wp-rule-exclusions plugin alone fires multiple rules per
  -- WordPress endpoint, each whitelisting a different ARGS target).
  --
  -- Detection rules from the same source (an inline `SecRule ... "deny"`, or a
  -- CRS plugin rule that blocks rather than excludes) run right after their own
  -- exclusions, in this same slot. That puts them AHEAD of global, local and CRS
  -- rules: a rule an operator wrote by hand for this specific service wins over
  -- the shipped packs, and its ctl:* siblings have already been applied.
  --
  -- The pre-body controls of this channel already ran, before the body gates;
  -- `controls.access` is the remainder (controls that read ARGS or the body).
  apply_pass_rule_controls(plugin_conf, plugin_dyn_rules.controls.access, "access")
  if #plugin_dyn_rules.detection.access > 0 then
    evaluate_rules(plugin_conf, plugin_dyn_rules.detection.access, "access")
  end

  -- Diagnostic dump of the resolved rule_controls. This used to run
  -- unconditionally on every access request (a full inspect-library
  -- table serialization in the hot path); gate it behind private_debug
  -- like every other diagnostic so production traffic doesn't pay it.
  if plugin_conf.private_debug then
    kong.log.inspect(kong.ctx.plugin.rule_controls)
  end

  -- Global rules (disk and/or Redis pack, see ka_global_rules.lua).
  -- Evaluated on EVERY service — no per-service opt-out — AFTER the rule
  -- controls above (so ctl:* exclusions and rule_action_overrides can tame a
  -- global rule per service) and BEFORE local + CRS rules. The pack was
  -- fetched and pinned in kong.ctx.plugin above, before the pre-body pass.
  --
  -- The pack arrives pre-split: `controls_prebody` already ran before the
  -- body gates; `controls` (the remaining exclusion rules — only
  -- rule_control, no action) runs first here on the multi-match path so every
  -- matching exclusion contributes its ctl:* side effects, then `detection`
  -- runs on the standard first-terminal-wins path. That split is what makes
  -- rule order inside a pack irrelevant: a blocking rule matching early can
  -- no longer swallow an exclusion declared after it. Within each list the
  -- order is disk before Redis.
  if global_rules_pack then
    if #global_rules_pack.controls.access > 0 then
      apply_pass_rule_controls(plugin_conf, global_rules_pack.controls.access, "access")
    end
    if #global_rules_pack.detection.access > 0 then
      evaluate_rules(plugin_conf, global_rules_pack.detection.access, "access")
    end
  end

  -- loop local rules (rules_request minus the pre-body controls, which ran
  -- before the body gates)
  if plugin_conf.local_rules_enabled then
    evaluate_rules(plugin_conf, local_rules_request, "access")
  end

  -- loop the OWASP ModSecurity Core Rule Set rules
  if plugin_conf.coreruleset_enabled then
    evaluate_rules(plugin_conf, rules, "access")
  end

end

function plugin:header_filter(plugin_conf)
  -- No-op when access ran; otherwise (a sibling plugin answered first) the
  -- response-phase rules still need the time.
  ka_time.pin(kong.ctx.plugin, plugin_conf.time_zone, ngx.time())

  if kong.ctx.shared.response_from_cache then
    -- A sibling plugin served this response from its cache and exited in
    -- access before Karna ran, so the request was never inspected and
    -- kong.ctx.plugin is empty. Local rules of this phase are evaluated
    -- anyway: a response-phase rule sees every response Karna's header_filter
    -- runs on, cached or not. Otherwise a request-side counter kept by such a
    -- rule (per client, keyed on a request header) misses every cached asset
    -- and never reaches its threshold. Everything else stays skipped: the
    -- Karna headers, MCP, custom_secrules / CRS exclusion plugins, the global
    -- pack (its snapshot is pinned in access) and the 5xx mask all inspect the
    -- upstream response, and a cached one was inspected when it was stored.
    -- Zero cost for a service with no local response rule. Non-terminal
    -- actions defer their Redis writes to a timer in this phase, so nothing
    -- here adds a synchronous round trip to a cached response. The scratch
    -- tables and the rule-control store are created only when access did not
    -- (a cache below Karna in the chain leaves an access that already ran).
    if plugin_conf.local_rules_enabled then
      local header_filter_rules = get_local_request_rules(plugin_conf).header_filter
      if #header_filter_rules > 0 then
        if not kong.ctx.plugin.ka_matched_rules then
          init_request_scratch()
        end
        if not kong.ctx.plugin.rule_controls then
          kong.ctx.plugin.rule_controls = new_rule_controls()
        end
        pcall(ka_tls.populate)
        engine:get_inspection_table(plugin_conf)
        evaluate_rules(plugin_conf, header_filter_rules, "header_filter")
      end
    end
    return
  end

  -- set Karna response headers
  if plugin_conf.set_karna_headers then
    response_set_header("X-Karna-Engine", "Karna")
    response_set_header("X-Karna-Engine-Version", plugin.VERSION)
  end

  -- MCP: detect SSE response (Content-Type: text/event-stream) and arm
  -- the reassembler for body_filter. No-op for non-MCP traffic.
  if plugin_conf.mcp_enabled then
    ka_mcp.header_filter(plugin_conf)
  end

  -- generate global inspection table
  engine:get_inspection_table(plugin_conf)

  -- CRS exclusion plugins + inline custom_secrules, response phase. seclang maps
  -- `phase:3` to header_filter, but before the controls/detection split this
  -- channel was only ever evaluated in access, so such a rule did nothing at
  -- all. Same order as the access phase: this rule's own exclusions, then its
  -- detection, then the shipped packs.
  local plugin_dyn_rules = get_plugin_dynamic_rules(plugin_conf)
  if #plugin_dyn_rules.controls.header_filter > 0 then
    apply_pass_rule_controls(plugin_conf, plugin_dyn_rules.controls.header_filter, "header_filter")
  end
  if #plugin_dyn_rules.detection.header_filter > 0 then
    evaluate_rules(plugin_conf, plugin_dyn_rules.detection.header_filter, "header_filter")
  end

  -- Global rules next (same precedence and controls-then-detection split as
  -- the access phase: see the comment there). Uses the pack snapshot pinned by
  -- :access; requests that skipped access (cache hit) skip here too via the
  -- response_from_cache guard above.
  local global_rules_pack = kong.ctx.plugin.global_rules
  if global_rules_pack then
    if #global_rules_pack.controls.header_filter > 0 then
      apply_pass_rule_controls(plugin_conf, global_rules_pack.controls.header_filter, "header_filter")
    end
    if #global_rules_pack.detection.header_filter > 0 then
      evaluate_rules(plugin_conf, global_rules_pack.detection.header_filter, "header_filter")
    end
  end

  -- Header_filter-phase local rules. Use the precomputed, cached
  -- header_filter subset (get_local_request_rules is LRU-cached per
  -- plugin_conf) so the response pass iterates only response-phase rules
  -- instead of filtering the whole set on every request.
  if plugin_conf.local_rules_enabled then
    local header_filter_rules = get_local_request_rules(plugin_conf).header_filter
    evaluate_rules(plugin_conf, header_filter_rules, "header_filter")
  end

  -- Upstream-5xx mask (default_50x_response_*): replace body and headers of
  -- a 500-599 response with the operator's error page, preserving the status
  -- code. Info-leak hygiene — stack traces, framework error pages and server
  -- banners never reach the client. Runs AFTER the response rules above so
  -- they see the original upstream response (and a terminal response rule
  -- has already exited by now). Source guard: only responses that actually
  -- came from the upstream ("service") or Kong's error handler ("error") are
  -- masked — never "exit" (Karna's own blocks or sibling plugins' responses).
  -- Independent of engine_blocking_mode: this is presentation, not attack
  -- blocking. kong.response.exit is supported in header_filter — Kong buffers
  -- the body via ngx.ctx.response_body and recomputes content-length.
  if plugin_conf.default_50x_response_body then
    local status = kong.response.get_status()
    if status and status >= 500 and status <= 599 then
      local source = kong.response.get_source()
      if source == "service" or source == "error" then
        local body, headers = utils:build_50x_response(plugin_conf)
        debug("masking upstream " .. tostring(status) .. " response (source: " .. tostring(source) .. ")")
        return response_exit(status, body, headers)
      end
    end
  end
end

function plugin:body_filter(plugin_conf)
  if kong.ctx.shared.response_from_cache then
    return
  end

  -- MCP streaming: reassembles SSE events from upstream chunks and
  -- evaluates `mcp_event`-phase rules per event. Mutates ngx.arg[1] in
  -- place to drop/replace/inject/terminate events. No-op for non-MCP
  -- traffic or non-streaming responses.
  if plugin_conf.mcp_enabled then
    ka_mcp.body_filter(plugin_conf, evaluate_rules)
  end

  -- get service local request rules
  local local_rules_request = {}
  if kong.ctx.plugin.local_rules then
    for _,req_rule in pairs(kong.ctx.plugin.local_rules) do
      if req_rule.phase == "body_filter" then
        table.insert(local_rules_request, req_rule)
      end
    end
  end

  -- local rules
  -- Intentionally disabled: body_filter runs once per response chunk, so
  -- evaluating rules here without end-of-stream / body-accumulation
  -- handling would fire non-terminal side effects (redis_incr_key, …)
  -- multiple times per request. Body-phase local rules also rely on the
  -- body_filter-specific `replace_response_body` action, which is a
  -- separate unwired feature. Enable as a dedicated follow-up.
  if plugin_conf.local_rules_enabled then
    --evaluate_rules(plugin_conf, local_rules_request, "body_filter")
  end
end

function plugin:log(plugin_conf)
  -- this phase doesn't need to be skipped
  -- if response is sent from cache due to
  -- logging purposes

  if plugin_conf.auditlog_enabled then
    if plugin_conf.ignore_from_local_ips then
      local local_ips = ipmatcher.new({
        "127.0.0.0/8",
        "192.168.0.0/16",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "::1",
        "fe80::/32"
      })

      if local_ips:match(ngx.var.remote_addr) then
        debug("Ignoring request from local IP: " .. ngx.var.remote_addr)
        return
      end
    end

    -- collect matched rules with log=true
    local loggable_matches = {}
    if kong.ctx.plugin.ka_matched_rules and #kong.ctx.plugin.ka_matched_rules > 0 then
      for _, matched in pairs(kong.ctx.plugin.ka_matched_rules) do
        if utils:is_match_audit_eligible(matched) then
          loggable_matches[#loggable_matches + 1] = matched
        end
      end
    end

    -- check if any sibling plugin queued external log entries
    local has_external_entries = false
    if kong.ctx.shared.karna
       and type(kong.ctx.shared.karna.log_entries) == "table"
       and #kong.ctx.shared.karna.log_entries > 0 then
      has_external_entries = true
    end

    -- skip logging if auditlog_only_on_match and no matches and no external entries
    if plugin_conf.auditlog_only_on_match
       and #loggable_matches == 0
       and not has_external_entries then
      return
    end

    local json_log = nil

    if plugin_conf.auditlog_format == "v2" then
      -- v2 format: structured JSON with all matches in a single log entry
      json_log = utils:get_auditlog_v2(loggable_matches, plugin_conf)
    else
      -- v1 format: legacy format (last matched rule wins). Sibling-plugin
      -- entries from kong.ctx.shared.karna.log_entries are appended to
      -- transaction.messages[] inside get_auditlog, so a request with no rule
      -- match but a queued external event still produces a document.
      -- Called once: building the document flattens every request and
      -- response header, so the old build-then-rebuild cost that twice.
      if #loggable_matches > 0 then
        local last_match = loggable_matches[#loggable_matches]
        json_log = utils:get_auditlog(last_match.rule, last_match.part, last_match)
      else
        json_log = utils:get_auditlog(nil, nil)
      end

      if plugin_conf.auditlog_modsec then
        json_log["transaction"]["producer"] = {}
        -- ctl:ruleEngine=DetectionOnly reports as DetectionOnly here too, which
        -- is exactly the ModSecurity label this field mirrors.
        if rule_blocking_enabled(plugin_conf) then
          json_log["transaction"]["producer"]["secrules_engine"] = "Enabled"
        else
          json_log["transaction"]["producer"]["secrules_engine"] = "DetectionOnly"
        end
      end
    end

    -- Raw request body, only when a rule applied the `audit_request_body`
    -- control (ctl:auditLogParts=+C) and body access was not switched off.
    -- Pure enrichment of a record that is being written anyway: v2 under
    -- `request` (body_raw + body_encoding / body_truncated / body_length), v1 in
    -- ModSecurity's part C slot (transaction.request.body). Clipped at
    -- auditlog_request_body_max_bytes, base64 when not valid UTF-8.
    utils:attach_audit_request_body(json_log, plugin_conf)

    -- From a rule, it is possible to add additional log fields
    if kong.ctx.plugin.additional_log_fields then
      for alf_name, alf_value in pairs(kong.ctx.plugin.additional_log_fields) do
        json_log[alf_name] = engine:resolve_variable(alf_value)
      end
    end

    -- Mask secret-bearing request/response headers (Authorization, Cookie,
    -- API keys, and the MCP session id when mcp_redact_session_id_in_audit is
    -- on) before the async writer flushes the entry to disk. Last step on
    -- purpose: it also covers a header map that anything above may have
    -- touched. Scoped to the two header maps — matched values, the URI and the
    -- raw body attached by `audit_request_body` are left alone by design.
    -- `get_redact_spec_cached` returns nil when nothing would be masked, so a
    -- deployment with the feature off pays one nil check per logged request.
    local redact_spec = get_redact_spec_cached(plugin_conf)
    if redact_spec then
      ka_redact.apply(json_log, redact_spec)
    end

    -- write log to file (one JSONL file per worker per minute; see write_auditlog)
    local now = ngx.time()
    local worker_id = ngx.worker.id() or 0
    ngx.timer.at(0, utils.write_auditlog, json_log, plugin_conf.auditlog_path, now, worker_id)
  end
end

-- Test seam. The per-config cache getters are module-private, but their
-- keying is exactly what must stay pinned by a unit test
-- (ka-unittest/conf_cache_key.lua loads this file behind stubbed Kong
-- modules). Kong ignores extra fields on a handler table — it adds its own
-- (`_wasm`, `_go`) to the same table.
plugin._internals = {
  conf_cache_key           = conf_cache_key,
  conf_cache               = function() return conf_cache end,
  crs_pack                 = function() return crs_rules, crs_rcontrol_rules, crs_dfiles end,
  rate_limit_scope         = rate_limit_scope,
  evaluate_rules           = evaluate_rules,
  get_plugin_dynamic_rules = get_plugin_dynamic_rules,
  get_local_request_rules  = get_local_request_rules,
  get_overrides_cached     = get_overrides_cached,
  get_redact_spec_cached   = get_redact_spec_cached,
  resolve_arg_limit_override = resolve_arg_limit_override,
  resolve_body_limit_override = resolve_body_limit_override,
  resolve_dup_header_override = resolve_dup_header_override,
}

return plugin
