-- ka_time: the `time.*` rule variables and `%{time.*}` macros.
--
-- The request's time is pinned once, at the start of the first Karna phase that
-- runs (`pin`: one epoch and the service's `time_zone`), and every rule and
-- macro of the request reads that same instant, up to the log phase. The
-- calendar fields are computed on the first `time.*` read and kept in the
-- request context, so a request whose rules never look at the time pays one
-- clock read and nothing else.
--
-- Zone rules come from ka_tzdata.lua (generated), never from the host: the Kong
-- image has no zoneinfo. The current offset of a zone is cached per worker
-- together with the interval it holds for, so a lookup is two comparisons
-- until the next DST change.
--
-- Values are STRINGS, like every other scalar rule variable: the numeric
-- operators convert them, while `eq` compares strings. ka_compile turns a JSON
-- number in a time condition into its string form, so both spellings match.
--
-- Pure Lua: no kong / ngx globals, so ka-unittest/time_variables.lua requires
-- it directly.

local ka_tzdata = require "kong.plugins.karna.ka_tzdata"

local type          = type
local tonumber      = tonumber
local floor         = math.floor
local string_format = string.format
local string_gmatch = string.gmatch
local string_match  = string.match
local string_sub    = string.sub

local _M = {}

local DAY = 86400
local HUGE = math.huge

_M.VARIABLES = {
    ["time.epoch"]         = true,
    ["time.hour"]          = true,
    ["time.minute"]        = true,
    ["time.minute_of_day"] = true,
    ["time.weekday"]       = true,
    ["time.day"]           = true,
    ["time.month"]         = true,
    ["time.date"]          = true,
}

-- zone name -> POSIX TZ rule
local ZONE_RULE = {}
for rule, names in pairs(ka_tzdata.rules) do
    for name in string_gmatch(names, "%S+") do ZONE_RULE[name] = rule end
end

-- Days since 1970-01-01 of a civil date, and back (proleptic Gregorian).
local function days_from_civil(y, m, d)
    if m <= 2 then y = y - 1 end
    local era = floor(y / 400)
    local yoe = y - era * 400
    local doy = floor((153 * (m + (m > 2 and -3 or 9)) + 2) / 5) + d - 1
    local doe = yoe * 365 + floor(yoe / 4) - floor(yoe / 100) + doy
    return era * 146097 + doe - 719468
end

local function civil_from_days(z)
    z = z + 719468
    local era = floor(z / 146097)
    local doe = z - era * 146097
    local yoe = floor((doe - floor(doe / 1460) + floor(doe / 36524) - floor(doe / 146096)) / 365)
    local doy = doe - (365 * yoe + floor(yoe / 4) - floor(yoe / 100))
    local mp = floor((5 * doy + 2) / 153)
    local d = doy - floor((153 * mp + 2) / 5) + 1
    local m = mp + (mp < 10 and 3 or -9)
    return yoe + era * 400 + (m <= 2 and 1 or 0), m, d
end

-- "[+-]h[:mm[:ss]]" -> seconds
local function parse_seconds(s)
    local sign, h, rest = string_match(s, "^([+-]?)(%d+)(.*)$")
    local mm = string_match(rest, "^:(%d+)")
    local ss = string_match(rest, "^:%d+:(%d+)")
    local v = h * 3600 + (mm or 0) * 60 + (ss or 0)
    return sign == "-" and -v or v
end

-- "Mm.w.d[/time]" -> { month, week, wday (0 = Sunday), seconds after midnight }
local function parse_change(s)
    local m, w, d, at = string_match(s, "^M(%d+)%.(%d)%.(%d)/?(.*)$")
    return { m = tonumber(m), w = tonumber(w), d = tonumber(d),
             at = at ~= "" and parse_seconds(at) or 7200 }
end

-- POSIX offsets count hours WEST of Greenwich, hence the minus signs.
local function parse_rule(rule)
    local head, start_s, end_s = string_match(rule, "^([^,]+),([^,]+),([^,]+)$")
    local rest = string_match(head or rule, "^<[^>]+>(.+)$")
              or string_match(head or rule, "^%a+(.+)$")
    local std, dst_part = string_match(rest, "^([+-]?[%d:]+)(.*)$")
    local zone = { std = -parse_seconds(std) }
    if head then
        local dst = string_match(dst_part, "^<[^>]+>(.*)$") or string_match(dst_part, "^%a+(.*)$")
        zone.dst = dst ~= "" and -parse_seconds(dst) or zone.std + 3600
        zone.dst_start = parse_change(start_s)
        zone.dst_end = parse_change(end_s)
    end
    return zone
end

-- Local wall-clock seconds (since 1970) of a change in a given year.
local function change_at(y, c)
    local first = days_from_civil(y, c.m, 1)
    local day = first + (c.d - (first + 4) % 7) % 7 + 7 * (c.w - 1)
    local ny, nm = y, c.m + 1
    if nm > 12 then ny, nm = y + 1, 1 end
    local next_month = days_from_civil(ny, nm, 1)
    while day >= next_month do day = day - 7 end  -- week 5 = the last one
    return day * DAY + c.at
end

-- Fill zone.off / .from / .till with the offset in force at `epoch` and the
-- interval [from, till) it holds for.
local function refresh(zone, epoch)
    -- Announced changes the rule does not describe come first.
    local rule_from = -HUGE
    local pending = zone.pending
    if pending then
        for i = 1, #pending, 2 do
            if epoch < pending[i] then
                zone.from, zone.till, zone.off = rule_from, pending[i], pending[i + 1]
                return
            end
            rule_from = pending[i]
        end
    end
    if not zone.dst then
        zone.from, zone.till, zone.off = rule_from, HUGE, zone.std
        return
    end
    local year = civil_from_days(floor((epoch + zone.std) / DAY))
    local from, till, off
    for y = year - 1, year + 1 do
        -- The start is written in standard time, the end in daylight time.
        local s = change_at(y, zone.dst_start) - zone.std
        local e = change_at(y, zone.dst_end) - zone.dst
        if s <= epoch and (not from or s > from) then from, off = s, zone.dst end
        if e <= epoch and (not from or e > from) then from, off = e, zone.std end
        if s > epoch and (not till or s < till) then till = s end
        if e > epoch and (not till or e < till) then till = e end
    end
    if from < rule_from then from = rule_from end
    zone.off, zone.from, zone.till = off, from, till
end

local zones = {}

-- Seconds to add to UTC in `name` at `epoch`. An unknown name is UTC (the
-- schema refuses it, so it cannot come from a saved configuration).
function _M.offset(name, epoch)
    local zone = zones[name]
    if not zone then
        local rule = ZONE_RULE[name]
        if not rule then return 0 end
        zone = parse_rule(rule)
        zone.pending = ka_tzdata.pending[name]
        zones[name] = zone
    end
    if not zone.from or epoch < zone.from or epoch >= zone.till then refresh(zone, epoch) end
    return zone.off
end

-- Schema custom_validator for `time_zone`.
function _M.validate_zone(name)
    if type(name) == "string" and ZONE_RULE[name] then return true end
    return nil, "unknown time zone '" .. tostring(name)
        .. "': use an IANA name such as Europe/Rome (case-sensitive)"
end

-- Every time.* value for one instant in one zone.
function _M.fields(name, epoch)
    local lt = epoch + _M.offset(name, epoch)
    local days = floor(lt / DAY)
    local minutes = floor((lt - days * DAY) / 60)
    local y, m, d = civil_from_days(days)
    return {
        ["time.epoch"]         = string_format("%d", epoch),
        ["time.hour"]          = string_format("%d", floor(minutes / 60)),
        ["time.minute"]        = string_format("%d", minutes % 60),
        ["time.minute_of_day"] = string_format("%d", minutes),
        ["time.weekday"]       = string_format("%d", (days + 3) % 7 + 1),
        ["time.day"]           = string_format("%d", d),
        ["time.month"]         = string_format("%d", m),
        ["time.date"]          = string_format("%04d-%02d-%02d", y, m, d),
    }
end

-- Fix the instant and the zone of this request. The first call wins.
function _M.pin(ctx, name, epoch)
    if ctx.ka_time_epoch then return end
    ctx.ka_time_epoch = floor(epoch)
    ctx.ka_time_zone = name or "UTC"
end

-- Value of `time.<field>` for the request, nil for an unknown field or a
-- request that was never pinned.
function _M.value(ctx, name)
    if type(name) ~= "string" or string_sub(name, 1, 5) ~= "time." then return nil end
    if not ctx or not ctx.ka_time_epoch then return nil end
    local fields = ctx.ka_time_fields
    if not fields then
        fields = _M.fields(ctx.ka_time_zone, ctx.ka_time_epoch)
        ctx.ka_time_fields = fields
    end
    return fields[name]
end

return _M
