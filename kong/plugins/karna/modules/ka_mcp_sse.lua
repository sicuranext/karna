-- modules/ka_mcp_sse.lua
--
-- Server-Sent Events (SSE) reassembler. Consumed by ka_mcp.body_filter to
-- turn nginx body_filter chunks into complete SSE events for rule evaluation.
--
-- Wire format reference: https://html.spec.whatwg.org/multipage/server-sent-events.html
--   * Events are separated by a blank line (CRLF CRLF or LF LF).
--   * Within an event, lines are `field: value` pairs.
--   * Fields: `event` (type, default "message"), `id`, `data` (may repeat,
--     joined with \n), `retry` (milliseconds).
--   * Lines starting with `:` are comments and MUST be ignored.
--
-- For MCP-over-streamable-HTTP, the SSE `data:` field carries the JSON-RPC
-- payload (request, notification, response or error). ka_mcp_sse only parses
-- the SSE envelope; JSON-RPC decoding stays in ka_mcp.

local cjson_safe = require "cjson.safe"

local _M = {}

local string_find = string.find
local string_sub  = string.sub
local string_gsub = string.gsub
local string_gmatch = string.gmatch
local tonumber = tonumber
local tostring = tostring
local table_concat = table.concat
local table_insert = table.insert

-- ------------------------------------------------------------
-- Per-request state
-- ------------------------------------------------------------

-- Returns a fresh state object. Held in kong.ctx.plugin.mcp.sse for the
-- lifetime of the request.
function _M.new()
    return {
        buffer       = "",     -- pending bytes already joined into one string
        parts        = {},     -- pending chunks not joined yet (after `buffer`)
        tail         = "",     -- last 3 pending bytes, for a separator split across chunks
        buffer_bytes = 0,      -- total pending bytes (buffer + parts), for the cap check
        bypassed     = false,  -- once cap exceeded, switch to passthrough mode
        terminated   = false,  -- set by a terminate_stream action; ignore further chunks
    }
end

-- ------------------------------------------------------------
-- Parsing
-- ------------------------------------------------------------

-- Parse a single raw event text (no trailing separator) into a structured
-- event. Comments are ignored. `data` field collected across multiple lines
-- and joined with a literal newline per spec.
function _M.parse_event(raw)
    local ev = { type = "message" }
    local data_lines = {}
    for line in string_gmatch(raw, "[^\n]+") do
        line = string_gsub(line, "\r$", "")
        if line ~= "" and string_sub(line, 1, 1) ~= ":" then
            local colon = string_find(line, ":", 1, true)
            local field, val
            if colon then
                field = string_sub(line, 1, colon - 1)
                val   = string_sub(line, colon + 1)
                if string_sub(val, 1, 1) == " " then
                    val = string_sub(val, 2)
                end
            else
                field = line
                val   = ""
            end
            if field == "event" then
                ev.type = val
            elseif field == "id" then
                ev.id = val
            elseif field == "data" then
                table_insert(data_lines, val)
            elseif field == "retry" then
                ev.retry = tonumber(val)
            end
        end
    end
    ev.data = table_concat(data_lines, "\n")
    return ev
end

-- ------------------------------------------------------------
-- Reassembly
-- ------------------------------------------------------------

-- Append a chunk and return any complete events that emerged.
-- `max_event_size` caps a single event; oversize events are kept as raw
-- (passthrough, never matched against rules) to avoid memory blow-up on
-- pathological producers.
-- Returns: events (array), where each event is either parsed (with .data,
-- .type, .id, .retry, .raw) or `{ oversize = true, raw = "..." }`.
--
-- Linear in the stream size. An event that never ends, sent in small
-- chunks, must not cost a copy and a rescan of everything pending per chunk
-- (O(n^2): an upstream trickling an 8 MB event in 100-byte chunks used to
-- pin the worker for minutes). A chunk is only searched together with the
-- last 3 pending bytes (a separator is at most 4 bytes, `\r\n\r\n`, so one
-- that ends in this chunk starts there at the earliest), and pending chunks
-- are kept in a list and joined once, when an event completes.
local SEP = "\r?\n\r?\n"

local function last3(s)
    local n = #s
    if n <= 3 then return s end
    return string_sub(s, n - 2)
end

-- Queue a chunk. The list is kept as a stack whose entries shrink from the
-- bottom up: a new piece at least as long as the one below it is merged into
-- it, repeatedly. That leaves O(log n) entries (1-byte chunks would otherwise
-- mean millions of tiny strings, each with its own header) for O(n log n)
-- copying in all.
local function push_part(parts, chunk)
    local n = #parts + 1
    parts[n] = chunk
    while n > 1 and #parts[n] >= #parts[n - 1] do
        parts[n - 1] = parts[n - 1] .. parts[n]
        parts[n] = nil
        n = n - 1
    end
end

-- Join the pending bytes into `state.buffer` and empty the chunk list.
-- Returns the joined string.
function _M.pending(state)
    local parts = state.parts
    if parts and #parts > 0 then
        state.buffer = (state.buffer or "") .. table_concat(parts)
        state.parts = {}
    end
    return state.buffer or ""
end

-- Drop every pending byte (used when the stream switches to passthrough).
function _M.clear(state)
    state.buffer = ""
    state.parts = {}
    state.tail = ""
    state.buffer_bytes = 0
end

function _M.feed(state, chunk, max_event_size)
    if state.bypassed or state.terminated then
        return {}
    end
    if chunk == nil or chunk == "" then
        return {}
    end
    if not state.parts then state.parts = {} end

    local window = (state.tail or "") .. chunk
    state.buffer_bytes = (state.buffer_bytes or 0) + #chunk

    if not string_find(window, SEP, 1) then
        -- No event ends in this chunk: queue it, no join, no rescan.
        push_part(state.parts, chunk)
        state.tail = last3(window)
        return {}
    end

    -- At least one event completes: join once and cut events in order. The
    -- bytes left after the last separator all come from this chunk.
    state.parts[#state.parts + 1] = chunk
    local buf = _M.pending(state)

    local events = {}
    local pos = 1
    while true do
        local sep_start, sep_end = string_find(buf, SEP, pos)
        if not sep_start then break end
        local raw = string_sub(buf, pos, sep_start - 1)
        pos = sep_end + 1

        if max_event_size and max_event_size > 0 and #raw > max_event_size then
            table_insert(events, { oversize = true, raw = raw })
        else
            local ev = _M.parse_event(raw)
            ev.raw = raw
            -- If `data` looks like JSON, decode it once for cheap json-path
            -- access from rules. Best-effort: errors are silently ignored.
            if ev.data and string_sub(ev.data, 1, 1) == "{" then
                ev.data_decoded = cjson_safe.decode(ev.data)
            end
            table_insert(events, ev)
        end
    end

    state.buffer = string_sub(buf, pos)
    state.buffer_bytes = #state.buffer
    state.tail = last3(state.buffer)
    return events
end

-- ------------------------------------------------------------
-- Serialization (for replace_event / inject_event actions)
-- ------------------------------------------------------------

-- Build wire-format event bytes from a structured event-like table.
-- Used by ka_mcp.body_filter when constructing synthetic events.
function _M.serialize(ev)
    if type(ev) ~= "table" then return "" end
    local parts = {}
    if ev.type and ev.type ~= "" and ev.type ~= "message" then
        table_insert(parts, "event: " .. tostring(ev.type))
    end
    if ev.id then
        table_insert(parts, "id: " .. tostring(ev.id))
    end
    if ev.retry then
        table_insert(parts, "retry: " .. tostring(ev.retry))
    end
    if ev.data ~= nil then
        local d = tostring(ev.data)
        -- One `data:` line per LF in the payload, per spec.
        for line in string_gmatch(d .. "\n", "([^\n]*)\n") do
            table_insert(parts, "data: " .. line)
        end
    end
    return table_concat(parts, "\n") .. "\n\n"
end

return _M
