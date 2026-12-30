-- ka-unittest/mcp_sse_reassembly.lua
--
-- Pure-helper tests for ka_mcp_sse (chunk reassembly + event parsing).
-- Run from repo root:   lua ka-unittest/mcp_sse_reassembly.lua

package.path = "./kong/plugins/karna/modules/?.lua;" .. package.path

-- Stub cjson.safe with a minimal implementation so we don't need OpenResty.
package.preload["cjson.safe"] = function()
    return {
        decode = function(s)
            -- Tiny ad-hoc JSON decoder for the test cases. Only objects
            -- with string keys and string/number/boolean scalars supported.
            if type(s) ~= "string" then return nil end
            local trimmed = s:gsub("^%s+", ""):gsub("%s+$", "")
            if trimmed == "" or trimmed:sub(1,1) ~= "{" then return nil end
            local t = {}
            for k, v in trimmed:gmatch('"([^"]+)"%s*:%s*"([^"]*)"') do
                t[k] = v
            end
            for k, v in trimmed:gmatch('"([^"]+)"%s*:%s*(-?%d+%.?%d*)') do
                if t[k] == nil then t[k] = tonumber(v) end
            end
            return next(t) and t or nil
        end,
        encode = function() return "" end,
    }
end

local ok, sse = pcall(require, "ka_mcp_sse")
if not ok then io.stderr:write("FAIL load ka_mcp_sse: " .. tostring(sse) .. "\n"); os.exit(1) end

local failures = 0
local function check(label, cond)
    if cond then print("  PASS  " .. label) else print("  FAIL  " .. label); failures = failures + 1 end
end

print("== parse_event ==")
local ev = sse.parse_event("event: message\nid: 42\ndata: hello")
check("parse: type",   ev.type == "message")
check("parse: id",     ev.id == "42")
check("parse: data",   ev.data == "hello")

local ev2 = sse.parse_event("data: line1\ndata: line2")
check("parse: multi-line data joined with \\n", ev2.data == "line1\nline2")

local ev3 = sse.parse_event(": this is a comment\nevent: x\ndata: y")
check("parse: comments skipped", ev3.type == "x" and ev3.data == "y")

local ev4 = sse.parse_event("retry: 3000\ndata: foo")
check("parse: retry as number", ev4.retry == 3000)

local ev5 = sse.parse_event("data:no-space-after-colon")
check("parse: data without space after colon", ev5.data == "no-space-after-colon")

print("== feed (chunked reassembly) ==")
local state = sse.new()
local events = sse.feed(state, "event: a\ndata: 1\n\nevent: b\ndata: 2\n\n")
check("two events in one feed", #events == 2 and events[1].type == "a" and events[2].type == "b")

-- Chunk split mid-event
state = sse.new()
events = sse.feed(state, "event: a\nda")
check("partial: returns 0 events",       #events == 0)
events = sse.feed(state, "ta: 1\n\n")
check("partial: completes after rest",   #events == 1 and events[1].data == "1")

-- Multiple events with chunk boundary at separator
state = sse.new()
events = sse.feed(state, "event: a\ndata: 1\n")
check("boundary mid-separator: 0 events", #events == 0)
events = sse.feed(state, "\nevent: b\ndata: 2\n\n")
check("boundary mid-separator: completes", #events == 2)

-- CRLF separators
state = sse.new()
events = sse.feed(state, "event: a\r\ndata: 1\r\n\r\n")
check("CRLF separator",                  #events == 1 and events[1].data == "1")

-- Oversize event
state = sse.new()
local big = "data: " .. string.rep("x", 100) .. "\n\n"
events = sse.feed(state, big, 50)
check("oversize: marked",                #events == 1 and events[1].oversize == true)

-- JSON data auto-decode
state = sse.new()
events = sse.feed(state, 'data: {"method":"tools/call","id":1}\n\n')
check("JSON data decoded",               events[1].data_decoded and events[1].data_decoded.method == "tools/call")

-- terminated state ignores further chunks
state = sse.new()
state.terminated = true
events = sse.feed(state, "event: x\ndata: 1\n\n")
check("terminated: returns no events",   #events == 0)

print("== separator split across chunks ==")
-- Every way a separator can straddle two (or more) chunks.
local split_cases = {
    { "data: 1\n",     "\ndata: 2\n\n" },
    { "data: 1\r\n",   "\r\ndata: 2\r\n\r\n" },
    { "data: 1\r\n\r", "\ndata: 2\r\n\r\n" },
    { "data: 1\r",     "\n\r\ndata: 2\r\n\r\n" },
    { "data: 1\n\r",   "\ndata: 2\n\n" },
    { "data: 1", "\r", "\n", "\r", "\n", "data: 2", "\n", "\n" },
}
for i, chunks in ipairs(split_cases) do
    state = sse.new()
    local got = {}
    for _, c in ipairs(chunks) do
        for _, e in ipairs(sse.feed(state, c)) do got[#got + 1] = e.data end
    end
    check("split case " .. i .. ": both events", #got == 2 and got[1] == "1" and got[2] == "2")
    check("split case " .. i .. ": nothing pending", sse.pending(state) == "" and state.buffer_bytes == 0)
end

print("== same events as the reference algorithm, any chunking ==")
-- The pre-fix algorithm (append + rescan from byte 1), used as the oracle.
local function reference(stream)
    local buf, out = stream, {}
    while true do
        local s, e = buf:find("\r?\n\r?\n", 1)
        if not s then break end
        out[#out + 1] = buf:sub(1, s - 1)
        buf = buf:sub(e + 1)
    end
    return out, buf
end
math.randomseed(7)
local alphabet = { "a", "b", ":", " ", "\n", "\r", "data: ", "event: x" }
local mismatches = 0
for _ = 1, 500 do
    local t = {}
    for _ = 1, math.random(0, 60) do t[#t + 1] = alphabet[math.random(#alphabet)] end
    local stream = table.concat(t)
    local want, want_rest = reference(stream)
    state = sse.new()
    local got, pos = {}, 1
    while pos <= #stream do
        local n = math.random(1, 7)
        for _, e in ipairs(sse.feed(state, stream:sub(pos, pos + n - 1))) do got[#got + 1] = e.raw end
        pos = pos + n
    end
    local same = #got == #want and sse.pending(state) == want_rest
              and state.buffer_bytes == #want_rest
    for k = 1, #want do if got[k] ~= want[k] then same = false end end
    if not same then mismatches = mismatches + 1 end
end
check("500 random streams in random chunks: identical events and remainder", mismatches == 0)

print("== an event that never ends costs linear time ==")
-- 4 MB in 64-byte chunks with no separator. The old append + rescan did
-- ~64k copies of a growing buffer (~130 GB of work); linear is well under
-- a second.
state = sse.new()
local piece = string.rep("x", 64)
local t0 = os.clock()
for _ = 1, 65536 do sse.feed(state, piece) end
local dt = os.clock() - t0
check(("4 MB unterminated event in 64-byte chunks: %.2fs < 2s"):format(dt), dt < 2)
check("pending bytes counted", state.buffer_bytes == 4 * 1024 * 1024)
check(("pending chunks stay few: %d <= 32"):format(#state.parts), #state.parts <= 32)
local evs = sse.feed(state, "\n\n")
check("closing it yields one event of 4 MB", #evs == 1 and #evs[1].raw == 4 * 1024 * 1024)
check("nothing pending after it", sse.pending(state) == "" and state.buffer_bytes == 0)

-- 1-byte chunks: the list must not hold one string per byte.
state = sse.new()
t0 = os.clock()
for _ = 1, 1024 * 1024 do sse.feed(state, "y") end
dt = os.clock() - t0
check(("1 MB in 1-byte chunks: %.2fs < 3s, %d pending chunks <= 32"):format(dt, #state.parts),
      dt < 3 and #state.parts <= 32)
evs = sse.feed(state, "\r\n\r\n")
check("closing it yields the whole event", #evs == 1 and #evs[1].raw == 1024 * 1024)

print("== clear ==")
state = sse.new()
sse.feed(state, "data: partial")
sse.clear(state)
check("clear drops pending bytes", sse.pending(state) == "" and state.buffer_bytes == 0)
evs = sse.feed(state, "data: 3\n\n")
check("feed works after clear", #evs == 1 and evs[1].data == "3")

print("== serialize ==")
local s = sse.serialize({ type = "alert", data = "boom" })
check("serialize includes event field",  s:find("event: alert", 1, true) ~= nil)
check("serialize includes data field",   s:find("data: boom",   1, true) ~= nil)
check("serialize ends with blank line",  s:sub(-2) == "\n\n")

local s2 = sse.serialize({ data = "multi\nline" })
check("serialize: multi-line data → multiple data: lines",
      s2:find("data: multi", 1, true) and s2:find("data: line", 1, true))

local s3 = sse.serialize({ type = "message", data = "x" })
check("serialize: default 'message' type omitted",
      s3:find("event:", 1, true) == nil)

if failures > 0 then
    io.stderr:write(("\n%d failure(s)\n"):format(failures))
    os.exit(1)
end
print("\nall green")
