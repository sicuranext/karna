-- ka-unittest/ipmatch_nul.lua
--
-- @ipMatch must not match a value that carries a NUL byte. resty.ipmatcher
-- passes the string to inet_pton() through the FFI, which stops at the first
-- NUL, so `10.0.0.1\0x` (from `%00` in an argument) used to be read as
-- 10.0.0.1 and pass an allow-list written as `!@ipMatch`.
--
-- The ipmatcher stub below reproduces that C behaviour (truncate at NUL, then
-- compare), so the test fails on an engine without the guard.
--
-- Run from repo root:   lua ka-unittest/ipmatch_nul.lua

local H = dofile("./ka-unittest/_engine_harness.lua")
local engine = H.engine

-- The engine captured the stub module table at load; replace its `new`.
local ipm = package.loaded["resty.ipmatcher"]
ipm.new = function(entries)
    local set = {}
    for _, e in ipairs(entries) do set[e] = true end
    return {
        match = function(_, ip)
            local c = ip:match("^[^%z]*")              -- inet_pton reads up to NUL
            if not (c:match("^%d+%.%d+%.%d+%.%d+$") or c:find(":", 1, true)) then
                return nil, "invalid ip address"
            end
            return set[c] == true
        end,
    }
end

local failures = 0
local function check(label, cond)
    if cond then print("  PASS  " .. label) else print("  FAIL  " .. label); failures = failures + 1 end
end

local function m(v)    H.reset(); return (engine.__match_op_ipmatch("v", v, "10.0.0.1, ::1")) end
local function notm(v) H.reset(); return (engine.__match_op_ipmatch_negative("v", v, "10.0.0.1, ::1")) end

print("== stub sanity: the NUL truncation is reproduced ==")
check("stub reads 10.0.0.1\\0x as 10.0.0.1", ipm.new({"10.0.0.1"}):match("10.0.0.1\0x") == true)

print("== @ipMatch ==")
check("listed IPv4 matches",              m("10.0.0.1") == true)
check("unlisted IPv4 does not match",     m("10.0.0.2") == false)
check("listed IPv6 matches",              m("::1") == true)
check("IPv4 + NUL + junk does not match", m("10.0.0.1\0x") == false)
check("IPv6 + NUL + junk does not match", m("::1\0zz") == false)
check("NUL only does not match",          m("\0") == false)
check("non-IP does not match",            m("unknown") == false)

print("== !@ipMatch (allow-list) ==")
check("listed IPv4: negated does not fire",  notm("10.0.0.1") == false)
check("IPv4 + NUL: negated fires (blocked)", notm("10.0.0.1\0x") == true)
check("IPv6 + NUL: negated fires (blocked)", notm("::1\0zz") == true)
check("non-IP: negated fires",               notm("unknown") == true)

if failures > 0 then
    io.stderr:write(("\n%d failure(s)\n"):format(failures))
    os.exit(1)
end
print("\nall green")
