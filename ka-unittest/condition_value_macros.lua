-- ka-unittest/condition_value_macros.lua
--
-- Request-context macros in a condition's `value`. The engine first checks
-- whether the value holds one, and that check looked for "%%{remote_addr}" (two
-- percent signs) in a plain search: `%{remote_addr}` was never replaced. A
-- Redis ban list looked up by client IP never matched, and the negated form
-- (allow list) matched every client.
--
-- Run from repo root:
--   lua ka-unittest/condition_value_macros.lua

local H = dofile("./ka-unittest/_engine_harness.lua")
local utils = require "kong.plugins.karna.ka_utils"

local fails = 0
local function ok(cond, name)
    if not cond then fails = fails + 1 end
    print((cond and "  ok   - " or "  FAIL - ") .. name)
end

local CLIENT = "192.0.2.10"  -- ngx.var.remote_addr in the harness
local members, asked = {}, nil
utils.redis_inspect_read = function(_, _, _, _, member)
    asked = member
    return members[member] and 1 or 0
end

local conf = { engine_fast_path = true, private_debug = false, redis_inspect_enabled = true }
local function match(op, value, variable, negated)
    H.reset()
    asked = nil
    return (H.match({ id = "t", phase = "access", action = {}, conditions = {
        { op = op, value = value, negated = negated, variables = { variable } } } }, conf)) == true
end

for _, op in ipairs({ "redis_sismember", "redis_hexists" }) do
    members = { [CLIENT] = true }
    ok(match(op, "%{remote_addr}", "redis.list"), op .. ": listed client matches")
    ok(asked == CLIENT, op .. ": Redis is asked for the client IP")
    ok(not match(op, "%{remote_addr}", "redis.list", true), op .. " negated: listed client does not match")
    members = { ["198.51.100.1"] = true }
    ok(not match(op, "%{remote_addr}", "redis.list"), op .. ": other client does not match")
    ok(match(op, "%{remote_addr}", "redis.list", true), op .. " negated: other client matches")
end

ok(match("eq", "%{remote_addr}", "request.remote_addr"), "eq")
ok(match("eq", "GET", "request.method"), "a value with no macro is unchanged")
ok(match("eq", "%{request.method}", "request.method"), "%{request.*} still resolves")
members = { ["GET:" .. CLIENT] = true }
ok(match("redis_sismember", "%{request.method}:%{remote_addr}", "redis.list"), "two macros in one value")

if fails > 0 then print(fails .. " FAILED"); os.exit(1) end
print("all passed")
