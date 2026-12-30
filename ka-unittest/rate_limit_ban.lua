-- A configured rate-limit ban is created and enforced by one rule, across all
-- paths of its routed service, without affecting another service.
local active_rule = {
    id = 'login', phase = 'access', log = true,
    message = 'synthetic login limit', tags = {'ratelimit'},
    action = {rate_limit = {
        key = '%{remote_addr}', limit = 2, window_seconds = 60,
        ban = {key = '%{remote_addr}', after_exceedances = 2, duration_seconds = 20},
    }},
}

local engine, utils = {}, {}
for _, name in ipairs({'ka_body_parser','ka_seclang','ka_mcp','ka_re2_gate',
    'ka_header_names','ka_tls','ka_redact','ka_arg_limits'}) do
    package.preload['kong.plugins.karna.' .. name] = function() return {} end
end
package.preload['kong.plugins.karna.ka_engine'] = function() return engine end
package.preload["kong.plugins.karna.ka_tzdata"] = function() return dofile("./kong/plugins/karna/modules/ka_tzdata.lua") end
package.preload["kong.plugins.karna.ka_time"] = function() return dofile("./kong/plugins/karna/modules/ka_time.lua") end
package.preload['kong.plugins.karna.ka_utils'] = function() return utils end
package.preload['kong.plugins.karna.ka_compile'] = function()
    -- No rule here is a control, so nothing is pre-body (see prebody_controls.lua).
    return {
        compile_rules = function() end,
        is_control_only = function() return false end,
        is_prebody_control = function() return false end,
    }
end
package.preload['kong.plugins.karna.ka_global_rules'] = function()
    return {get = function() end}
end
package.preload['kong.plugins.karna.version'] = function() return {version = 'test'} end
package.preload['resty.ipmatcher'] = function() return {new = function() return {match = function() end} end} end
package.preload['resty.lrucache'] = function()
    return {new = function()
        local data = {}
        return {get = function(_, k) return data[k] end, set = function(_, k, v) data[k] = v end}
    end}
end
package.preload['cjson'] = function()
    return {decode = function() return active_rule end, encode = function() return '{}' end}
end

local clock = 0
ngx = {time = function() return clock end, var = {remote_addr = '203.0.113.9'}, worker = {id = function() return 0 end}}
local service_id, path, response, cache_hit = 'service-a', '/login', nil, false
kong = {
    ctx = {plugin = {}, shared = {}},
    log = {err = function() end, debug = function() end, warn = function() end, inspect = function() end},
    router = {get_service = function() return {id = service_id} end},
    request = {
        get_host = function() return 'example.test' end,
        get_method = function() return 'GET' end,
        get_scheme = function() return 'https' end,
        get_path = function() return path end,
        get_header = function() end,
    },
    response = {
        set_header = function() end,
        exit = function(status, body, headers)
            response = {status = status, body = body, headers = headers}
            error('__EXIT__', 0)
        end,
    },
}

for _, method in ipairs({'method_allowed','uri_path_check_violation',
    'check_request_headers_allowed','check_request_content_type_charset',
    'check_request_content_type_enforce','check_request_body_parser'}) do
    engine[method] = function() end
end
engine.check_request_arg_count = function() return false end
engine.check_request_body_limit = function() return false end
engine.loop_rules = function(_, _, rules)
    if rules and #rules > 0 then return true, rules[1], {} end
    return false
end

local counts, bans, last_counter_key, last_ban_key = {}, {}, nil, nil
engine.get_redis_conf = function() return {} end
-- The engine's per-client key pass (cookie macros). Stand-in: a missing
-- `sid` cookie is absent, everything else passes through.
local sid_cookie = nil
engine.__resolve_client_key_macros = function(_, s)
    if s:find('%{request_cookies.sid}', 1, true) then
        if not sid_cookie then return s, true end
        return (s:gsub('%%{request_cookies%.sid}', sid_cookie)), false
    end
    return s, false
end
utils.redis_first_active_ban = function(_, _, keys)
    for i, key in ipairs(keys) do if bans[key] then return i, bans[key] end end
end
utils.redis_incr_key = function(_, _, key)
    counts[key] = (counts[key] or 0) + 1
    return counts[key]
end
utils.redis_incr_key_with_ban = function(_, _, key, _, ban_key, limit, seconds, excess)
    last_counter_key, last_ban_key = key, ban_key
    if bans[ban_key] then return 0, false, bans[ban_key], true end
    counts[key] = (counts[key] or 0) + 1
    local count = counts[key]
    if count >= limit + excess then
        bans[ban_key], counts[key] = seconds, nil
        return count, true, seconds, true
    end
    return count, false, 0, false
end
utils.build_block_response = function(_, _, _, fallback) return fallback, {} end

local handler = dofile('kong/plugins/karna/handler.lua')
local conf = {
    __plugin_id = 'plugin-a', __seq__ = 1, engine_blocking_mode = true,
    rules_request = {'rule'}, local_rules_enabled = true, coreruleset_enabled = false,
    redis_host = 'redis', redis_port = 6379,
}
local last_match
local function run()
    response = nil
    kong.ctx.plugin, kong.ctx.shared = {}, {response_from_cache = cache_hit}
    local ok, err = pcall(handler.access, handler, conf)
    if not ok then assert(tostring(err):find('__EXIT__', 1, true)) end
    last_match = kong.ctx.plugin.ka_matched_rules and kong.ctx.plugin.ka_matched_rules[1]
    return response
end

assert(run() == nil and last_match.audit_loggable == false)
assert(run() == nil and last_match.audit_loggable == false)
assert(run().status == 429 and last_match.audit_loggable == true)
local triggered = run()
assert(triggered.status == 403 and triggered.headers['Retry-After'] == '20')
assert(last_match.rate_limit_ban_created and last_match.rate_limit_ban_active
    and last_match.rate_limit_count == 4 and last_match.audit_loggable == true)
assert(last_counter_key == 'karna:rl:plugin-a:service-a:login:203.0.113.9')
assert(last_ban_key == 'karna:ban:plugin-a:service-a:login:203.0.113.9')

path, cache_hit = '/other', true
assert(run().status == 403)
assert(last_match.rule.id == 'login' and last_match.rule.message == 'synthetic login limit')
assert(last_match.rate_limit_ban_active and not last_match.rate_limit_ban_created
    and last_match.audit_loggable == true)

service_id, cache_hit = 'service-b', false
assert(run() == nil)
assert(last_ban_key == 'karna:ban:plugin-a:service-b:login:203.0.113.9')

service_id, conf.engine_blocking_mode = 'service-c', false
assert(run() == nil and run() == nil and run() == nil and run() == nil)
assert(not bans['karna:ban:plugin-a:service-c:login:203.0.113.9'])

service_id, conf.engine_blocking_mode = 'service-d', true
active_rule.action.rate_limit.log_all_matches = true
assert(run() == nil and last_match.audit_loggable == true)
active_rule.action.rate_limit.log_all_matches = nil
print('integrated ban enforcement and service isolation: passed')

-- A per-day limit: %{time.*} resolves in the service's zone, in the counter key
-- and in the ban key, and an unknown field stays literal.
service_id, conf.time_zone, clock = 'service-t', 'Europe/Rome', 1815517800  -- 22:30Z, 00:30 in Rome
active_rule.action.rate_limit.key = 'day:%{time.date}'
active_rule.action.rate_limit.ban.key = '%{time.hour}:%{time.nope}'
assert(run() == nil)
assert(last_counter_key == 'karna:rl:plugin-a:service-t:login:day:2027-07-14')
assert(last_ban_key == 'karna:ban:plugin-a:service-t:login:0:%{time.nope}')
conf.time_zone = nil
assert(run() == nil)
assert(last_counter_key == 'karna:rl:plugin-a:service-t:login:day:2027-07-13')
print('time macros in rate_limit keys: passed')

-- A cookie-keyed limit: with the cookie, the key carries its value; without
-- it, nothing is counted and nothing is banned (no shared bucket).
service_id = 'service-e'
active_rule.action.rate_limit.key = 'sid:%{request_cookies.sid}'
active_rule.action.rate_limit.ban.key = 'sid:%{request_cookies.sid}'
sid_cookie = 'synthetic-session-1'
assert(run() == nil)
assert(last_counter_key == 'karna:rl:plugin-a:service-e:login:sid:synthetic-session-1')
assert(last_ban_key == 'karna:ban:plugin-a:service-e:login:sid:synthetic-session-1')
sid_cookie = nil
last_counter_key, last_ban_key = nil, nil
local before = 0
for _ in pairs(counts) do before = before + 1 end
for _ = 1, 6 do assert(run() == nil) end
local after = 0
for _ in pairs(counts) do after = after + 1 end
assert(last_counter_key == nil and last_ban_key == nil and after == before)
assert(last_match.rate_limited ~= true and last_match.audit_loggable == false)
active_rule.action.rate_limit.key = '%{remote_addr}'
active_rule.action.rate_limit.ban.key = '%{remote_addr}'
print('cookie-keyed limit, cookie absent → not counted: passed')

-- Execute the real Redis scripts against a clocked in-memory Redis fixture.
package.preload['inspect'] = function() return function() return '' end end
kong.request.get_headers = function() return {} end
kong.request.get_path_with_query = function() return '/' end
kong.request.get_http_version = function() return 1.1 end
kong.service = {response = {get_headers = function() return {} end, get_status = function() return 200 end}}
kong.response.get_status = function() return 200 end
ngx.re = {match = function() end}

local now, store, fail = 0, {}, false
local function slot(key)
    local value = store[key]
    if value and value.deadline and value.deadline <= now then store[key] = nil; value = nil end
    return value
end
local function command(op, key, a, b, c, d)
    local value = slot(key)
    if op == 'EXISTS' then return value and 1 or 0
    elseif op == 'INCR' then
        value = value or {value = 0}; value.value = value.value + 1; store[key] = value; return value.value
    elseif op == 'TTL' then return not value and -2 or (value.deadline and math.ceil(value.deadline - now) or -1)
    elseif op == 'EXPIRE' then assert(value); value.deadline = now + tonumber(a); return 1
    elseif op == 'SET' then
        assert(b == 'EX' and d == 'NX')
        if value then return false end
        store[key] = {value = a, deadline = now + tonumber(c)}; return 'OK'
    elseif op == 'DEL' then store[key] = nil; return value and 1 or 0
    else error('unexpected command ' .. op) end
end
-- The counter and the ban live in the configured database, like every other
-- key a rule touches: the stub pins the SELECT and the pool name per database.
local selected, pool_name
local red = {
    close = function() end, set_keepalive = function() return true end,
    set_timeouts = function() end,
    connect = function(_, _, _, opts) pool_name = opts and opts.pool; return true end,
    select = function(_, db) assert(db == 2); selected = true; return true end,
}
function red:eval(script, nkeys, ...)
    if fail then return nil, 'synthetic Redis error' end
    local args, keys, argv = {...}, {}, {}
    for i = 1, nkeys do keys[i] = args[i] end
    for i = nkeys + 1, #args do argv[#argv + 1] = args[i] end
    local env = {redis = {call = command}, KEYS = keys, ARGV = argv,
                 tonumber = tonumber, ipairs = ipairs}
    local fn
    if _VERSION == 'Lua 5.1' then fn = assert(loadstring(script)); setfenv(fn, env)
    else fn = assert(load(script, 'redis-script', 't', env)) end
    return fn()
end
package.preload['resty.redis'] = function() return {new = function() return red end} end
local real_utils = dofile('kong/plugins/karna/modules/ka_utils.lua')
local rconf = real_utils:redis_conf({redis_host = 'redis', redis_port = 6379, redis_database = 2})
local function incr(counter, ban)
    return real_utils:redis_incr_key_with_ban(rconf, counter, 21600, ban, 50, 1200, 10)
end
for i = 1, 50 do
    local count, created, ttl, active = incr('counter-a', 'ban-a')
    assert(count == i and not created and ttl == 0 and not active)
end
for i = 51, 59 do
    local count, created, ttl, active = incr('counter-a', 'ban-a')
    assert(count == i and not created and ttl == 0 and not active)
end
local count, created, ttl, active = incr('counter-a', 'ban-a')
assert(count == 60 and created and ttl == 1200 and active)
assert(not slot('counter-a'))
local deadline = store['ban-a'].deadline
now = 90
count, created, ttl, active = incr('counter-a', 'ban-a')
assert(count == 0 and not created and ttl == 1110 and active)
assert(store['ban-a'].deadline == deadline)
selected, pool_name = nil, nil
local index, remaining = real_utils:redis_first_active_ban(rconf, {'ban-b', 'ban-a'})
assert(index == 2 and remaining == 1110)
assert(selected and pool_name == 'redis:6379:2')
now = 1200
count, created, ttl, active = incr('counter-a', 'ban-a')
assert(count == 1 and not created and ttl == 0 and not active)
fail = true
assert(incr('counter-a', 'ban-a') == nil)
local fields = real_utils:build_rate_limit_fields({
    rate_limit_key = 'counter-a', rate_limit_count = 60, rate_limit_limit = 50,
    rate_limit_window = 21600, rate_limit_ban_key = 'ban-a',
    rate_limit_ban_created = true, rate_limit_ban_active = true,
    rate_limit_ban_ttl = 1200,
})
assert(fields.rate_limit_ban_created and fields.rate_limit_ban_active
    and fields.rate_limit_ban_ttl == 1200)
print('atomic threshold, fixed deadline, reset and lookup: passed')
