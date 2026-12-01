-- ka-unittest/duplicate_header_allow.lua
--
-- The header gate (ka_engine.check_request_headers_allowed) blocks a repeated
-- request header. Three sources can admit one (1.9.0):
--   request_headers_duplicate_allowed, request_headers_duplicate_allowed_overrides,
--   and the rule control allow_duplicate_header (pre-body control rules).
--
-- Pinned here:
--   1. default (empty lists) = today: a repeated header is blocked (403);
--   2. a name in request_headers_duplicate_allowed passes (any case), and is
--      recorded as a non-blocking `allowed` entry naming the source;
--   3. a repeated header NOT in the list is still blocked, even when another
--      repeated header of the same request is admitted;
--   4. content-type / authorization: admitted only when the copies are
--      byte-identical; content-length / transfer-encoding / host: never;
--   5. the schema validator refuses the never-names and non-token names;
--   6. overrides: compiled by ka_arg_limits (kind "headers"), scoped by
--      path_rx + methods, resolved only when a repeated header is present;
--   7. the rule control: stored lowercase with the rule id, admits the header,
--      and a rule on method + path is a pre-body control (runs before the gate);
--   8. a denied header sent twice is blocked by the deny list, even when its
--      name is in the duplicate allow-list;
--   9. detection mode: logged, no exit.
--
-- Run from repo root:
--   lua ka-unittest/duplicate_header_allow.lua

package.path = "./kong/plugins/karna/modules/?.lua;" .. package.path

package.preload["inspect"] = function() return function() return "" end end
local H = dofile("./ka-unittest/_engine_harness.lua")
local engine = H.engine
local dup = dofile("./kong/plugins/karna/modules/ka_dup_headers.lua")
local arg_limits = dofile("./kong/plugins/karna/modules/ka_arg_limits.lua")

local fails = 0
local function ok(cond, name, detail)
    if cond then print("  ok  - " .. name)
    else print("  FAIL- " .. name .. (detail and ("  (" .. tostring(detail) .. ")") or "")); fails = fails + 1 end
end

-- kong.response.exit records the status; build_block_response is real
local exited
kong.response.exit = function(status) exited = status; return status end

local function conf(extra)
    local c = {
        engine_blocking_mode = true,
        request_headers_denied = { "content-encoding", "proxy", "lock-token", "content-range", "if" },
        request_headers_duplicate_allowed = {},
        request_headers_duplicate_allowed_overrides = {},
    }
    for k, v in pairs(extra or {}) do c[k] = v end
    return c
end

local function run(headers, c, method, path, setup)
    H.request.method   = method or "POST"
    H.request.path     = path or "/hook/status"
    H.request.raw_path = H.request.path
    H.request.raw_query = ""
    H.request.headers  = headers
    H.request.body     = nil
    H.reset()
    kong.ctx.plugin.ka_matched_rules = {}
    exited = nil
    if setup then setup() end
    local resolve_calls = 0
    local resolver = function(pc)
        resolve_calls = resolve_calls + 1
        -- plain Lua has no regex engine: the one pattern used below is
        -- emulated (ka-unittest/arg_limit_overrides.lua does the same)
        local compiled = arg_limits.compile(pc.request_headers_duplicate_allowed_overrides, function(rx)
            assert(rx == "^/hook/(status|gather)$", rx)
            return function(p) return p == "/hook/status" or p == "/hook/gather" end
        end, "headers")
        return arg_limits.resolve(compiled, H.request.method, H.request.path)
    end
    engine:check_request_headers_allowed(c, resolver)
    local allowed, blocked = {}, {}
    for _, m in ipairs(kong.ctx.plugin.ka_matched_rules) do
        if m.allowed then allowed[#allowed + 1] = m else blocked[#blocked + 1] = m end
    end
    return { status = exited, allowed = allowed, blocked = blocked, resolve_calls = resolve_calls }
end

local TWO = { "1", "2" }

-- ===========================================================================
print("- 1. default: a repeated header is blocked")
-- ===========================================================================
local r = run({ ["x-vendor-retry"] = TWO }, conf())
ok(r.status == 403, "403", r.status)
ok(#r.blocked == 1 and r.blocked[1].part[1].matched_on == "request.header.name:x-vendor-retry",
   "the block entry names the header")
ok(#r.allowed == 0, "no allowed entry")
r = run({ ["x-vendor-retry"] = "1", accept = "*/*" }, conf())
ok(r.status == nil and #r.blocked == 0, "single headers pass")
ok(r.resolve_calls == 0, "no repeated header: the overrides are not resolved")

-- ===========================================================================
print("- 2. request_headers_duplicate_allowed")
-- ===========================================================================
r = run({ ["x-vendor-retry"] = TWO }, conf({ request_headers_duplicate_allowed = { "X-Vendor-Retry" } }))
ok(r.status == nil, "listed (any case): passes", r.status)
ok(#r.allowed == 1 and #r.blocked == 0, "one allowed entry, no block entry")
local a = r.allowed[1]
ok(a and a.rule.message == "Request header name duplicated, allowed by request_headers_duplicate_allowed",
   "the entry names the source", a and a.rule.message)
ok(a and a.rule.response_status_override == nil, "the entry carries no status override")
ok(a and a.part[1].matched_on == "request.header.name:x-vendor-retry", "the entry names the header")

-- ===========================================================================
print("- 3. a repeated header not in the list is still blocked")
-- ===========================================================================
r = run({ ["x-vendor-retry"] = TWO, ["x-other"] = TWO },
        conf({ request_headers_duplicate_allowed = { "x-vendor-retry" } }))
ok(r.status == 403, "403", r.status)
ok(#r.blocked == 1 and r.blocked[1].part[1].matched_on == "request.header.name:x-other",
   "blocked on the unlisted header")
ok(#r.allowed == 1, "the listed one is still recorded as allowed")

-- ===========================================================================
print("- 4. content-type / authorization need identical copies; never-names never")
-- ===========================================================================
local CT = "application/json"
r = run({ ["content-type"] = { CT, CT } }, conf({ request_headers_duplicate_allowed = { "content-type" } }))
ok(r.status == nil and #r.allowed == 1, "identical Content-Type copies: pass")
r = run({ ["content-type"] = { CT, "multipart/form-data; boundary=x" } },
        conf({ request_headers_duplicate_allowed = { "content-type" } }))
ok(r.status == 403, "different Content-Type copies: 403 although listed", r.status)
r = run({ ["content-type"] = { CT, CT .. " " } }, conf({ request_headers_duplicate_allowed = { "content-type" } }))
ok(r.status == 403, "byte-identical means byte-identical (trailing space differs)", r.status)
r = run({ authorization = { "Bearer a", "Bearer b" } }, conf({ request_headers_duplicate_allowed = { "authorization" } }))
ok(r.status == 403, "different Authorization copies: 403", r.status)
r = run({ authorization = { "Bearer a", "Bearer a" } }, conf({ request_headers_duplicate_allowed = { "authorization" } }))
ok(r.status == nil, "identical Authorization copies: pass", r.status)
for _, n in ipairs({ "content-length", "transfer-encoding", "host" }) do
    ok(dup.allowed_by(n, { "1", "1" }, { n }, { path_rx = "x", headers = { [n] = true } }, { [n] = "1" }) == nil,
       n .. ": no source admits it, even with identical copies")
end

-- ===========================================================================
print("- 5. schema validator")
-- ===========================================================================
ok(dup.validate_header_name("X-Vendor-Retry") == true, "a token is accepted")
for _, n in ipairs({ "Content-Length", "transfer-encoding", "HOST" }) do
    local v, err = dup.validate_header_name(n)
    ok(v == nil and err and err:find("never", 1, true), n .. " is refused", err)
end
ok(dup.validate_header_name("content-type") == true, "content-type is accepted (identical copies only)")
ok(dup.validate_header_name("bad name") == nil, "a name with a space is refused")
ok(dup.validate_header_name("x:y") == nil, "a name with a colon is refused")
ok(dup.validate_header_name("") == nil, "an empty name is refused")

-- ===========================================================================
print("- 6. overrides (path_rx + methods)")
-- ===========================================================================
local ov = { { path_rx = "^/hook/(status|gather)$", methods = { "POST" }, headers = { "X-Vendor-Retry" } } }
r = run({ ["x-vendor-retry"] = TWO }, conf({ request_headers_duplicate_allowed_overrides = ov }))
ok(r.status == nil and #r.allowed == 1, "matching path + method: pass", r.status)
ok(r.allowed[1] and r.allowed[1].rule.message:find("overrides ^/hook/(status|gather)$", 1, true),
   "the entry names the override", r.allowed[1] and r.allowed[1].rule.message)
ok(r.resolve_calls == 1, "resolved once")
r = run({ ["x-vendor-retry"] = TWO }, conf({ request_headers_duplicate_allowed_overrides = ov }), "GET")
ok(r.status == 403, "other method: 403", r.status)
r = run({ ["x-vendor-retry"] = TWO }, conf({ request_headers_duplicate_allowed_overrides = ov }), "POST", "/other")
ok(r.status == 403, "other path: 403", r.status)
local compiled, errs = arg_limits.compile({ { path_rx = "^/a" }, { path_rx = "^/b", headers = {} } },
    function() return function() return true end end, "headers")
ok(#compiled == 0 and #errs == 2, "an entry without headers is skipped", #errs)
compiled = arg_limits.compile({ { path_rx = "^/a", limit = 10 } }, function() return function() return true end end)
ok(#compiled == 1 and compiled[1].limit == 10 and compiled[1].headers == nil, "limit entries compile as before")

-- ===========================================================================
print("- 7. rule control allow_duplicate_header")
-- ===========================================================================
r = run({ ["x-vendor-retry"] = TWO }, conf(), "POST", "/hook/status", function()
    engine.__apply_rule_controls_inline({ { allow_duplicate_header = { name = "X-Vendor-Retry" } } }, "1001")
end)
ok(r.status == nil and #r.allowed == 1, "admitted by the rule", r.status)
ok(r.allowed[1] and r.allowed[1].rule.message == "Request header name duplicated, allowed by rule 1001",
   "the entry names the rule", r.allowed[1] and r.allowed[1].rule.message)
r = run({ ["content-length"] = { "1", "1" } }, conf(), "POST", "/hook/status", function()
    engine.__apply_rule_controls_inline({ { allow_duplicate_header = { name = "content-length" } } }, "1002")
end)
ok(r.status == 403, "a rule cannot admit content-length", r.status)
r = run({ ["x-vendor-retry"] = TWO }, conf(), "POST", "/hook/status", function()
    engine.__apply_rule_controls_inline({ { allow_duplicate_header = { name = "" } } }, "1003")
    engine.__apply_rule_controls_inline({ { allow_duplicate_header = true } }, "1004")
end)
ok(r.status == 403, "malformed controls admit nothing", r.status)

local rule = {
    id = "1001", phase = "access",
    conditions = {
        { variables = { "request.method" }, op = "eq", value = "POST", transform = {} },
        { variables = { "request.path" }, op = "rx", value = "^/hook/(status|gather)$", transform = {} },
    },
    rule_control = { { allow_duplicate_header = { name = "x-vendor-retry" } } },
}
H.ka_compile.compile_rules({ rule })
ok(H.ka_compile.is_prebody_control(rule), "a method + path rule is a pre-body control")
local body_rule = {
    id = "1005", phase = "access",
    conditions = { { variables = { "request.arg.value" }, op = "contains", value = "x", transform = {} } },
    rule_control = { { allow_duplicate_header = { name = "x-vendor-retry" } } },
}
local warned = {}
local saved_warn = kong.log.warn
kong.log.warn = function(...) warned[#warned + 1] = table.concat({ ... }) end
H.ka_compile.compile_rules({ body_rule })
kong.log.warn = saved_warn
ok(not H.ka_compile.is_prebody_control(body_rule), "a rule reading ARGS is not")
local saw = false
for _, w in ipairs(warned) do if w:find("not a pre-body control rule", 1, true) then saw = true end end
ok(saw, "and it is warned about at load")

-- ===========================================================================
print("- 8. a denied header sent twice")
-- ===========================================================================
r = run({ proxy = TWO }, conf({ request_headers_duplicate_allowed = { "proxy" } }))
ok(r.status == 403 and r.blocked[1] and r.blocked[1].rule.message == "Request header not allowed",
   "blocked by the deny list", r.blocked[1] and r.blocked[1].rule.message)

-- ===========================================================================
print("- 9. detection mode")
-- ===========================================================================
r = run({ ["x-vendor-retry"] = TWO }, conf({ engine_blocking_mode = false }))
ok(r.status == nil and #r.blocked == 1 and r.blocked[1].rule.response_status_override == 200,
   "logged, no exit")

print("")
if fails > 0 then
    print(fails .. " FAILED")
    os.exit(1)
end
print("all passed")
