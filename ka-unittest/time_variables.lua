-- ka-unittest/time_variables.lua
--
-- The time.* rule variables, the %{time.*} macros and the `time_zone` option:
--   1. calendar values in UTC and in Europe/Rome, on both sides of both DST
--      changes, plus zones with unusual rules
--   2. conditions, through the real engine: windows, eq, isSet, unknown names
--   3. macros, through the real engine
--   4. one clock read per request
--   5. schema validation of the zone name
--
-- Run from repo root:
--   lua ka-unittest/time_variables.lua

local H = dofile("./ka-unittest/_engine_harness.lua")
local ka_time = require "kong.plugins.karna.ka_time"

local fails = 0
local function ok(cond, name, got)
    if cond then
        print("  ok   - " .. name)
    else
        fails = fails + 1
        print("  FAIL - " .. name .. (got ~= nil and (" (got: " .. tostring(got) .. ")") or ""))
    end
end
local function is(got, want, name) ok(got == want, name, got) end

local function clock(zone, epoch)
    local f = ka_time.fields(zone, epoch)
    return string.format("%s %02d:%02d", f["time.date"], f["time.hour"], f["time.minute"])
end

-- Epochs, UTC
local SPRING_2026 = 1774746000  -- Sun 2026-03-29 01:00
local AUTUMN_2026 = 1792890000  -- Sun 2026-10-25 01:00
local WINTER_0500 = 1799730000  -- Tue 2027-01-12 05:00
local SUMMER_0400 = 1815451200  -- Tue 2027-07-13 04:00
local SUMMER_2230 = 1815517800  -- Tue 2027-07-13 22:30
local LEAP_DAY    = 1835438400  -- Tue 2028-02-29 12:00

print("- calendar values")
local f = ka_time.fields("UTC", SUMMER_0400)
is(f["time.epoch"], "1815451200", "UTC time.epoch")
is(f["time.hour"], "4", "UTC time.hour, no leading zero")
is(f["time.minute"], "0", "UTC time.minute")
is(f["time.minute_of_day"], "240", "UTC time.minute_of_day")
is(f["time.weekday"], "2", "UTC time.weekday (Tuesday)")
is(f["time.day"], "13", "UTC time.day")
is(f["time.month"], "7", "UTC time.month")
is(f["time.date"], "2027-07-13", "UTC time.date")
f = ka_time.fields("Europe/Rome", SUMMER_0400)
is(f["time.minute_of_day"], "360", "Rome in summer is UTC+2")
is(f["time.epoch"], "1815451200", "time.epoch does not depend on the zone")
is(ka_time.fields("Europe/Rome", WINTER_0500)["time.minute_of_day"], "360", "Rome in winter is UTC+1")
is(ka_time.fields("UTC", SPRING_2026)["time.weekday"], "7", "Sunday is 7")
is(ka_time.fields("UTC", SPRING_2026 + 86400)["time.weekday"], "1", "Monday is 1")
is(clock("UTC", LEAP_DAY), "2028-02-29 12:00", "leap day")
is(clock("UTC", 0), "1970-01-01 00:00", "the epoch")

print("\n- DST changes")
is(clock("Europe/Rome", SPRING_2026 - 1), "2026-03-29 01:59", "Rome, one second before the spring change")
is(clock("Europe/Rome", SPRING_2026), "2026-03-29 03:00", "Rome, at the spring change")
is(clock("Europe/Rome", AUTUMN_2026 - 1), "2026-10-25 02:59", "Rome, one second before the autumn change")
is(clock("Europe/Rome", AUTUMN_2026), "2026-10-25 02:00", "Rome, at the autumn change")
is(clock("Europe/Rome", SPRING_2026 - 1), "2026-03-29 01:59", "the cached interval is left when the clock goes back")
is(clock("UTC", SPRING_2026), "2026-03-29 01:00", "UTC has no change")
is(clock("Australia/Sydney", WINTER_0500), "2027-01-12 16:00", "southern hemisphere, DST across new year")
is(clock("Australia/Sydney", SUMMER_0400), "2027-07-13 14:00", "southern hemisphere, standard time")
is(clock("Asia/Kolkata", WINTER_0500), "2027-01-12 10:30", "half-hour offset")
is(clock("America/St_Johns", WINTER_0500), "2027-01-12 01:30", "negative half-hour offset")
is(clock("Europe/Dublin", SUMMER_0400), "2027-07-13 05:00", "Dublin in summer")
-- tzdata lists Cuba on daylight time until 2027-11-07 05:00 UTC, which its
-- yearly rule does not say.
is(clock("America/Havana", WINTER_0500), "2027-01-12 01:00", "an announced exception overrides the yearly rule")
is(clock("America/Havana", 1825563600), "2027-11-07 00:00", "...and the rule applies after it")

-- ---------------------------------------------------------------------------
local function at(zone, epoch)
    H.reset()
    ka_time.pin(kong.ctx.plugin, zone, epoch)
end
local function matches(conditions)
    local rule = { id = "t", phase = "access", conditions = conditions, action = {} }
    H.ka_compile.compile_rules({ rule }, H.plugin_conf)
    return (H.match(rule)) == true
end
local function window(from, to)
    return matches({
        { op = "ge", value = from, variables = { "time.minute_of_day" } },
        { op = "le", value = to, variables = { "time.minute_of_day" } },
    })
end

print("\n- conditions")
for _, season in ipairs({ { "winter", WINTER_0500 }, { "summer", SUMMER_0400 } }) do
    local label, t = season[1], season[2]
    at("Europe/Rome", t - 1);        ok(not window("360", "390"), label .. ": 05:59:59 is outside")
    at("Europe/Rome", t);            ok(window("360", "390"), label .. ": 06:00:00 is inside")
    at("Europe/Rome", t + 1859);      ok(window("360", "390"), label .. ": 06:30:59 is inside")
    at("Europe/Rome", t + 1860);      ok(not window("360", "390"), label .. ": 06:31:00 is outside")
    at("UTC", t);                    ok(not window("360", "390"), label .. ": same instant, UTC service, outside")
end
at("Europe/Rome", SUMMER_0400)
ok(window(360, 390), "numbers instead of strings in the window")
ok(matches({ { op = "eq", value = "2", variables = { "time.weekday" } } }), "eq with a string")
ok(matches({ { op = "eq", value = 2, variables = { "time.weekday" } } }), "eq with a JSON number")
ok(not matches({ { op = "eq", value = 3, variables = { "time.weekday" } } }), "eq with another number")
ok(not matches({ { op = "eq", value = 2, negated = true, variables = { "time.weekday" } } }), "negated eq with a JSON number")
ok(matches({ { op = "eq", value = "2027-07-13", variables = { "time.date" } } }), "eq on time.date")
ok(matches({ { op = "isSet", value = "", variables = { "time.hour" } } }), "isSet")
ok(not matches({ { op = "isSet", value = "", variables = { "time.second" } } }), "an unknown field is absent")
kong.ctx.plugin.ka_variable_cache = {}
ok(matches({ { op = "eq", value = "%{time.date}", variables = { "time.date" } } }), "macro in a condition value")

print("\n- load-time checks")
local warned = {}
local saved_warn = kong.log.warn
kong.log.warn = function(...) warned[#warned + 1] = table.concat({ ... }) end
for name in pairs(ka_time.VARIABLES) do
    matches({ { op = "isSet", value = "", variables = { name } } })
    ok(H.ka_compile.is_known_condition_variable(name), name .. " is a known condition variable")
end
is(#warned, 0, "no warning for the known names")
matches({ { op = "eq", value = "1", variables = { "time.wekday" } } })
kong.log.warn = saved_warn
ok(#warned == 1 and warned[1]:find("time.wekday", 1, true), "an unknown time.* name is reported", warned[1])
ok(H.ka_compile.is_prebody_var("time.hour"), "time.* never needs the body")

print("\n- macros")
at("Europe/Rome", SUMMER_2230)
is(H.engine:replace_variable_in_string("rl:%{time.date}"), "rl:2027-07-14", "the date changes at local midnight")
at("UTC", SUMMER_2230)
is(H.engine:replace_variable_in_string("rl:%{time.date}"), "rl:2027-07-13", "...not at UTC midnight")
at("Europe/Rome", SUMMER_2230 - 1801)
is(H.engine:replace_variable_in_string("%{time.date} %{time.hour}:%{time.minute}"), "2027-07-13 23:59",
   "one second before local midnight")
is(H.engine:__resolve_redis_key_macros("k:%{time.month}:%{time.minute_of_day}"), "k:7:1439", "Redis key")
is(H.engine:replace_variable_in_string("%{time.nope}"), "%{time.nope}", "an unknown field stays literal")
local shared = {}
H.engine:apply_set_variable({ name = "day", value = "%{time.date}", type = "shared" }, {}, shared)
is(shared.day, "2027-07-13", "set_variable")
is(H.engine:__key_macro_value("time.date"), "2027-07-13", "inside sha256:")
is(H.engine:__key_macro_value("time.nope"), nil, "an unknown field inside sha256: is absent")
-- set_log_fields resolves through its own function, at log time. The engine
-- took ngx.re.match at load, so give it this one pattern in plain Lua.
local re_match = ngx.re.match
ngx.re.match = function(s)
    local name = s:match("^%%{([^}]+)}")
    return name and { [0] = s, name } or nil
end
package.loaded["kong.plugins.karna.ka_engine"] = nil
local log_engine = require "kong.plugins.karna.ka_engine"
is(log_engine:resolve_variable("%{time.date}"), "2027-07-13", "set_log_fields")
is(log_engine:resolve_variable("%{time.nope}"), "%{time.nope}", "set_log_fields, unknown field stays literal")
ngx.re.match = re_match
H.request.path = "/%{time.date}"
is(H.engine:replace_variable_in_string("%{request.path}"), "/%{time.date}", "client bytes are not scanned for macros")
H.request.path = "/"

print("\n- one instant per request")
at("Europe/Rome", SUMMER_2230 - 1801)
ka_time.pin(kong.ctx.plugin, "UTC", SUMMER_2230)
is(ka_time.value(kong.ctx.plugin, "time.date"), "2027-07-13", "a later pin does not move the time")
local computed, fields = 0, ka_time.fields
ka_time.fields = function(...) computed = computed + 1; return fields(...) end
at("Europe/Rome", SUMMER_0400)
window("360", "390"); window("100", "200")
H.engine:replace_variable_in_string("%{time.date}")
is(computed, 1, "the calendar is computed once")
at("Europe/Rome", SUMMER_0400)
matches({ { op = "rx", value = "x", variables = { "request.raw_path" } } })
is(computed, 1, "...and not at all when no rule asks")
ka_time.fields = fields
H.reset()
is(ka_time.value(kong.ctx.plugin, "time.hour"), nil, "no value on a request that was never pinned")
ka_time.pin(kong.ctx.plugin, nil, SUMMER_0400)
is(ka_time.value(kong.ctx.plugin, "time.hour"), "4", "no time_zone in the config is UTC")

print("\n- schema")
package.preload["kong.db.schema.typedefs"] = function()
    return { no_consumer = { type = "foreign" }, protocols_http = { type = "set" } }
end
package.preload["kong.plugins.karna.ka_arg_limits"] = function()
    return dofile("./kong/plugins/karna/modules/ka_arg_limits.lua")
end
local schema = assert(loadfile("./kong/plugins/karna/schema.lua"))("kong.plugins.karna.schema")
local field
for _, top in ipairs(schema.fields) do
    for _, entry in ipairs(top.config and top.config.fields or {}) do
        field = entry.time_zone or field
    end
end
is(field and field.default, "UTC", "time_zone defaults to UTC")
for _, zone in ipairs({ "UTC", "Etc/UTC", "Europe/Rome", "America/Argentina/Buenos_Aires" }) do
    ok(field.custom_validator(zone) == true, zone .. " is accepted")
end
for _, zone in ipairs({ "Europe/Roma", "europe/rome", "CEST", "+02:00", "", "../../etc/passwd" }) do
    local valid, err = field.custom_validator(zone)
    ok(not valid and type(err) == "string", "'" .. zone .. "' is refused")
end

print("")
if fails > 0 then print(fails .. " FAILED"); os.exit(1) end
print("all passed")
