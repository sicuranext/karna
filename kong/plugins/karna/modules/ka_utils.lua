local ngx                   = ngx
local kong                  = kong
local rmatch                = ngx.re.match

local request_get_header            = kong.request.get_header
local request_get_headers           = kong.request.get_headers
local request_get_path_with_query   = kong.request.get_path_with_query
local response_get_headers          = kong.service.response.get_headers
local service_response_get_status   = kong.service.response.get_status
local response_get_status           = kong.response.get_status
local request_get_method            = kong.request.get_method
local request_get_http_version      = kong.request.get_http_version

local string_match                  = string.match
local string_byte                   = string.byte
local string_sub                    = string.sub
local string_find                   = string.find
local string_format                 = string.format
local table_concat                  = table.concat

local ka_version            = require "kong.plugins.karna.version"

local internal_dev_host     = "karna-test"

local _M = {}

_M.auditlog_path = ""

--_M.debug = function (i) return end
--_M.inspect = kong.log.inspect
--_M.debug = kong.log.debug

_M.debug       = function(i) return end
_M.inspect     = function(i) return end

_M.dev_env_enabled = function (self)
    -- get host request header
    local host = request_get_header("host")
    if host == internal_dev_host then
        local test_header = request_get_header("x-karna-test")
        if test_header then
            return true
        end
    end
    return false
end

_M.dev_filter_rule_id = function(self, is_dev_env_enabled)
    local filter_rule_id = false
    if is_dev_env_enabled then
        local test_rule_id = kong.request.get_header("x-karna-test-rule-id")
        if test_rule_id then
            filter_rule_id = test_rule_id
        end
    end
    return filter_rule_id
end

_M.urldecode = function(self, s)
    -- try to urldecode 3 times
    for i=1,3 do
        if string.match(s, '%%[a-fA-F0-9][a-fA-F0-9]') then
            s = ngx.unescape_uri(s)
        end
    end

    return s
end

---Attempts to decode a base64 string safely using pcall
---@param self table The module instance
---@param value string The string to attempt base64 decoding on
---@param debug_enabled boolean Whether to log debug information
---@return string|nil decoded The decoded string if successful, nil otherwise
---@return boolean success Whether the decoding was successful
_M.base64_decode = function(self, value, debug_enabled)
    if not value or type(value) ~= "string" then
        return nil, false
    end
    
    -- Replace base64url specific characters to make it compatible
    local prepared_value = value:gsub("+", "-"):gsub("/", "_")
    
    -- Replace URL-encoded equals sign with actual equals sign
    prepared_value = prepared_value:gsub("%%3[dD]", "=")
    
    -- Use pcall to safely handle decoding errors
    local b64 = require "ngx.base64"
    local status, decoded = pcall(b64.decode_base64url, prepared_value)
    
    if status and decoded then
        if debug_enabled then
            self.debug("BASE64 decoded successfully: " .. tostring(decoded))
        end
        return tostring(decoded), true
    else
        if debug_enabled then
            self.debug("BASE64 decode failed for value: " .. value)
        end
        return nil, false
    end
end

_M.request_body_parser_type = function(self)
    local request_body_type = "text"

    -- get request header content-type
    local content_type = request_get_header("content-type")

    if content_type then
        -- HTTP content-type is case-insensitive: lowercase before matching so
        -- e.g. "application/JSON" or "APPLICATION/X-WWW-FORM-URLENCODED" parse
        -- as their real type instead of falling through to raw "text" (which
        -- let structured-arg attacks skip inspection — WAF bypass).
        content_type = content_type:lower()

        -- Classify on the BASE media type only — the token before the first
        -- `;` or whitespace — NOT a substring of the whole header. Substring
        -- matching on the full value let a parser keyword smuggled into a
        -- parameter reclassify the body: with sequential `if` blocks the LAST
        -- match won, so `application/json;charset=myxml` matched "json" and
        -- then "xml" (inside "myxml") and was XML-parsed. The XML parser
        -- choked on the JSON body while the backend read base type
        -- `application/json` and parsed it as JSON — a parser desync that
        -- skipped argument inspection (body-parser bypass). Extracting the
        -- base type mirrors check_request_content_type_enforce, and `elseif`
        -- removes the "last match wins" footgun. Permissive structured
        -- subtype suffixes (`+json`, `+xml`) are still honoured so
        -- application/cloudevents+json, application/soap+xml et al. classify
        -- correctly.
        local base = string.match(content_type, "^%s*([^;%s]+)")
        if base then
            if base == "application/json" or string.match(base, "%+json$") then
                request_body_type = "json"
            elseif base == "text/xml" or base == "application/xml"
                   or string.match(base, "%+xml$") then
                request_body_type = "xml"
            elseif base == "application/x-www-form-urlencoded" then
                request_body_type = "urlencoded"
            elseif string.match(base, "^multipart/") then
                request_body_type = "multipart"
            end
        end
    end

    return request_body_type
end

_M.url_is_in_scope = function (self, url, header_host)
    local url_parsed = self:url_parser(url)
    if header_host == url_parsed.host then
        return true
    end
end

_M.url_parser = function(self, raw_url)
    local url = {
        scheme      = nil,
        host        = nil,
        port        = nil,
        path        = nil,
        query       = nil,
        fragment    = nil
    }

    local m = rmatch(raw_url, "^([a-z0-9-]+)://", "jo")
    if m then url.scheme = m[1] end

    local m = rmatch(raw_url, "^([a-z0-9-]+://)?([a-zA-Z0-9_.:-]+)", "jo")
    if m then
        if string.match(m[2], ":%d+") then
            local host_port = string.match(m[2], "([^:]+):(%d+)")
            url.host = host_port[1]
            url.port = host_port[2]
        else
            url.host = m[2]
        end
    end

    local m = rmatch(raw_url, "^([a-z0-9-]+://)?([a-zA-Z0-9_.:-]+)(/[^?]*)", "jo")
    if m then url.path = m[3] end

    local m = rmatch(raw_url, "^([a-z0-9-]+://)?([a-zA-Z0-9_.:-]+)/[^?]*[?]([^#]+)", "jo")
    if m then url.query = m[3] end

    local m = rmatch(raw_url, "^([a-z0-9-]+://)?([a-zA-Z0-9_.:-]+)/[^?]*([?][^#]+)?[#](.+)", "jo")
    if m then url.fragment = m[4] end

    return url
end

_M.utf8FromHex = function(self, hex)
    local result = ""

    local cleanHex = hex:gsub("%%u", "")

    -- convert hex to integer
    local code = tonumber(cleanHex, 16)

    -- input check
    if not code then
        return result
    end

    if code < 0x80 then
        -- 1 byte (0xxxxxxx)
        result = string.char(code)
    elseif code < 0x800 then
        -- 2 byte (110xxxxx 10xxxxxx)
        result = string.char(
            0xC0 + math.floor(code / 0x40),
            0x80 + (code % 0x40)
        )
    elseif code < 0x10000 then
        -- 3 byte (1110xxxx 10xxxxxx 10xxxxxx)
        result = string.char(
            0xE0 + math.floor(code / 0x1000),
            0x80 + (math.floor(code / 0x40) % 0x40),
            0x80 + (code % 0x40)
        )
    elseif code < 0x110000 then
        -- 4 byte (11110xxx 10xxxxxx 10xxxxxx 10xxxxxx)
        result = string.char(
            0xF0 + math.floor(code / 0x40000),
            0x80 + (math.floor(code / 0x1000) % 0x40),
            0x80 + (math.floor(code / 0x40) % 0x40),
            0x80 + (code % 0x40)
        )
    else
        return result
    end

    return result
end

_M.hexFromUTF8 = function(self, utf8char)
    if not string_match(utf8char, "^[nil]+$") and utf8char ~= "" then
        self.inspect(utf8char)
        local bytes = {utf8char:byte(1, -1)}
        local codepoint = nil

        if #bytes == 1 then
            -- Carattere 1-byte (0xxxxxxx)
            codepoint = bytes[1]
        elseif #bytes == 2 then
            -- Carattere 2-byte (110xxxxx 10xxxxxx)
            codepoint = (bytes[1] - 0xC0) * 0x40 + (bytes[2] - 0x80)
        elseif #bytes == 3 then
            -- Carattere 3-byte (1110xxxx 10xxxxxx 10xxxxxx)
            codepoint = (bytes[1] - 0xE0) * 0x1000 + (bytes[2] - 0x80) * 0x40 + (bytes[3] - 0x80)
        elseif #bytes == 4 then
            -- Carattere 4-byte (11110xxx 10xxxxxx 10xxxxxx 10xxxxxx)
            codepoint = (bytes[1] - 0xF0) * 0x40000 + (bytes[2] - 0x80) * 0x1000 + (bytes[3] - 0x80) * 0x40 + (bytes[4] - 0x80)
        end

        if not codepoint then
            return utf8char
        end

        return string.format("%%u%04x", codepoint)
    else
        return utf8char
    end
end

_M.copy_rule_table = function(self, obj, configured_paranoia_lvel)
    if type(obj) ~= 'table' then return obj end
    local res = {}
    for k, v in pairs(obj) do
        res[self:copy_rule_table(k)] = self:copy_rule_table(v)
    end
    return res
end

-- Request header names for the audit log. Normally captured at the top of
-- `access` (kong.ctx.plugin.request_header_names / _capture, see handler.lua);
-- when access never ran for this request (a sibling plugin exited in an earlier
-- phase) capture now: on HTTP/1.x ngx.req.raw_header still holds the wire bytes
-- in the log phase. Returns names (a JSON array, `cjson.empty_array` when
-- empty) and mode, or nil, nil when nothing could be captured — the caller then
-- leaves both fields out, so "absent" reads as "not captured", never as "no
-- headers".
-- The module is required lazily (and under pcall) so ka_utils stays loadable
-- by the unit tests that stub only the pieces they exercise.
local ka_header_names
_M.get_request_header_names = function(self)
    local cjson = require "cjson"
    local ctx = kong.ctx.plugin
    local names, mode
    if ctx and type(ctx.request_header_names) == "table" then
        names, mode = ctx.request_header_names, ctx.request_header_names_capture
    else
        if not ka_header_names then
            local okr, mod = pcall(require, "kong.plugins.karna.ka_header_names")
            if okr then ka_header_names = mod end
        end
        if ka_header_names then
            local ok, n, m = pcall(ka_header_names.capture)
            if ok then names, mode = n, m end
        end
    end
    if type(names) ~= "table" or type(mode) ~= "string" then
        return nil, nil
    end
    if #names == 0 then
        names = cjson.empty_array
    end
    return names, mode
end

-- Audit blocks for the pseudonymous connection id (`network`) and the
-- negotiated TLS telemetry (`tls`), built by ka_tls from the block populated
-- in access; when access never ran (a sibling plugin exited earlier) populate
-- now — the ngx.var.ssl_* variables and $connection are readable in the log
-- phase too. Lazy, pcall'd require so ka_utils stays loadable behind stubs.
-- Returns network, tls (either may be nil → the caller leaves it out).
local ka_tls
_M.get_tls_audit_blocks = function(self)
    if not ka_tls then
        local okr, mod = pcall(require, "kong.plugins.karna.ka_tls")
        if not okr then return nil, nil end
        ka_tls = mod
    end
    local ctx = kong.ctx.plugin
    if not ctx then return nil, nil end
    if not ctx.tls then
        pcall(ka_tls.populate, ctx, ngx.var)
    end
    local ok, network, tls = pcall(ka_tls.audit_blocks, ctx)
    if not ok then return nil, nil end
    return network, tls
end

-- `match_meta` is the handler's match entry for the rule being logged (the
-- element of ka_matched_rules, not the rule itself). Optional: it only carries
-- the rate-limit metadata today, and v1 folds that into `details.data` rather
-- than adding a key to the ModSecurity-shaped document.
_M.get_auditlog = function(self, matched_rule, matched_parts, match_meta)
    local cjson = require "cjson"

    local service = kong.router.get_service()
    local route = kong.router.get_route()

    local customer = nil
    local hostname = nil

    -- match <customer>_<hostname> from service.name
    if service.name then
        customer = string.match(service.name, "^(.-)_")
        hostname = string.match(service.name, "_(.-)$")
    end

    -- since request headers and response headers need to be flat on logs
    -- we can't use get_headers() directly
    local request_headers = {}
    local response_headers = {}
    for k,v in pairs(request_get_headers()) do
        if type(v) == "table" then
            request_headers[k] = table.concat(v, ", ")
        else
            request_headers[k] = v
        end
    end
    for k,v in pairs(response_get_headers()) do
        if type(v) == "table" then
            response_headers[k] = table.concat(v, ", ")
        else
            response_headers[k] = v
        end
    end

    local json_log = {
        customer = customer,
        ["service-name"] = hostname,
        ["service-id"] = service.id,
        transaction = {
            client_ip = ngx.var.remote_addr,
            time_stamp = os.date("%a %b %d %H:%M:%S %Y"),
            server_id = ngx.var.server_id,
            client_port = ngx.var.remote_port,
            host_ip = ngx.var.server_addr,
            host_port = ngx.var.server_port,
            unique_id = ngx.var.request_id,
            request = {
                method = kong.request.get_method(),
                http_version = kong.request.get_http_version(),
                uri = kong.request.get_path_with_query(),
                headers = request_headers
            },
            response = {
                http_code = kong.response.get_status(),
                headers = response_headers,
                -- Bytes actually written to the client for this response
                -- (status line + headers + body, after any compression), read
                -- from the nginx core variable in the log phase. Additive,
                -- same key as v2 response.bytes.
                bytes = tonumber(ngx.var.bytes_sent) or 0
            },
            producer = {
                modsecurity = "Karna",
                connector = "none",
                secrules_engine = "DetectionOnly",
                components = {
                    "Karna"
                }
            },
            messages = cjson.empty_array
        }
    }

    -- Additive: header names in wire order/casing (v1 keeps the same two keys
    -- as v2, under transaction.request). Absent when not captured.
    do
        local hn_names, hn_mode = self:get_request_header_names()
        if hn_names then
            json_log.transaction.request.header_names         = hn_names
            json_log.transaction.request.header_names_capture = hn_mode
        end
    end

    -- Additive: pseudonymous connection id + negotiated TLS telemetry, same
    -- two objects as v2, under transaction. Absent when not captured.
    do
        local network, tls = self:get_tls_audit_blocks()
        if network then json_log.transaction.network = network end
        if tls     then json_log.transaction.tls     = tls     end
    end

    --json_log.transaction.request.uri = request_uri
    --json_log.transaction.request.headers = request_headers
    --json_log.transaction.response.headers = response_headers

    local matched_parts_string = ""
    if matched_rule and matched_parts then
        for _,v in pairs(matched_parts) do
            if v.matched_on ~= "var:paranoia_level" then
                matched_parts_string = matched_parts_string .. "Matched on: " .. v.matched_on .. " - Matched value: " .. v.matched_value .. " | "
            end
        end

        -- remove last 3 characters from matched_parts_string
        matched_parts_string = string.sub(matched_parts_string, 1, -4)

        local tags = matched_rule.tags or {"karna"}
        local rule_id = matched_rule.id or "0"

        -- ctl:ruleEngine=On fired on this request: say so on the entry, so an
        -- operator reading a v1 record can tell why a detection-only service
        -- answered 403. A fresh array — the rule's own tags table is the cached
        -- pack and is never mutated.
        local rc = kong.ctx and kong.ctx.plugin and kong.ctx.plugin.rule_controls
        if rc and rc.engine_on == true then
            local forced = {}
            if type(tags) == "table" then
                for _, t in ipairs(tags) do forced[#forced + 1] = t end
            end
            forced[#forced + 1] = "karna/engine-forced-on/" .. tostring(rc.engine_forced_by or "unknown")
            tags = forced
        end

        -- Rate-limit state is appended to `data`, the same slot
        -- build_v1_external_messages uses for a sibling plugin's `source`. No
        -- new key in the v1 document.
        local rl_data = self:build_v1_rate_limit_data(match_meta)
        local data_field = matched_parts_string
        if rl_data then
            data_field = (data_field ~= "" and (data_field .. " | ") or "") .. rl_data
        end

        json_log.transaction.messages = {
            {
                message = matched_rule.message,
                details = {
                    ruleId = rule_id,
                    data = data_field,
                    tags = tags
                }
            }
        }

        --[[json_log.transaction.messages[1].message = matched_rule.message
        json_log.transaction.messages[1].details.ruleId = rule_id
        json_log.transaction.messages[1].details.data = matched_parts_string
        json_log.transaction.messages[1].details.tags = tags]]--
    end

    if matched_rule then
        if matched_rule.response_status_override then
            json_log.transaction.response.http_code = matched_rule.response_status_override
        end
    end

    -- Sibling-plugin log entries (kong.ctx.shared.karna.log_entries) land in v1
    -- as extra transaction.messages[] elements, next to the rule match. Same
    -- source of truth as the v2 external_matches contract — see
    -- build_v1_external_messages for the field mapping. Nothing is appended
    -- when no sibling plugin logged anything, so a v1 document without
    -- external entries is byte-identical to what Karna produced before.
    local raw_external = nil
    if kong.ctx and kong.ctx.shared and kong.ctx.shared.karna then
        raw_external = kong.ctx.shared.karna.log_entries
    end
    local external_messages = self:build_v1_external_messages(raw_external)
    if external_messages then
        -- Build a fresh array instead of appending in place. `messages` is
        -- either the rule-match table or cjson.empty_array — and empty_array
        -- is a LIGHTUSERDATA, not an empty table: `ipairs` on it throws, and
        -- an error in log_by_lua costs the whole record silently. Hence the
        -- type guard, not a bare loop.
        local merged = {}
        local existing = json_log.transaction.messages
        if type(existing) == "table" then
            for _, m in ipairs(existing) do
                merged[#merged + 1] = m
            end
        end
        for _, m in ipairs(external_messages) do
            merged[#merged + 1] = m
        end
        json_log.transaction.messages = merged
    end

    return json_log
end

-- Built-in headers for Karna's own terminal (block) responses. Used
-- wherever nothing more specific was authored; the operator can layer
-- default_block_response_headers on top via the plugin config.
local DEFAULT_BLOCK_HEADERS = {
    ["content-type"] = "text/plain",
    ["cache-control"] = "max-age=0, private, no-store, no-cache, must-revalidate",
}

-- Build the body + headers for a terminal block response. Single point
-- of truth for every place Karna denies a request (rule blocks, the
-- always-on validation gates, the rate-limit 429).
--
-- Precedence:
--   body:    explicit_body (rule / override / rate-limit authored)
--            → plugin_conf.default_ratelimit_response_body (variant
--              "ratelimit" only — a dedicated page for throttled clients)
--            → plugin_conf.default_block_response_body
--            → fallback_body (the built-in per-block-point text)
--   headers: one merge chain, most specific wins per key —
--            DEFAULT_BLOCK_HEADERS
--            ← plugin_conf.default_block_response_headers
--            ← plugin_conf.default_ratelimit_response_headers (variant)
--            ← explicit_headers (rule / override / rate-limit authored)
--            ← extra_headers (e.g. x-karna-rule-id)
--            Keys are lowercased on merge so "Content-Type" overrides
--            the built-in "content-type" instead of duplicating it.
--
-- `variant` selects the per-block-point defaults layer: nil for standard
-- blocks, "ratelimit" for the 429 path. The rate-limit layer sits between
-- the explicit values and the block defaults so deployments that only set
-- the block page keep the historical behaviour (429 falls through to it).
--
-- Always returns a fresh headers table — callers may mutate it (the
-- rate-limit path adds Retry-After) without touching the cached rule
-- pack or the schema default.
_M.build_block_response = function(self, plugin_conf, explicit_body, explicit_headers, fallback_body, extra_headers, variant)
    local variant_body, variant_headers
    if variant == "ratelimit" and plugin_conf then
        variant_body = plugin_conf.default_ratelimit_response_body
        variant_headers = plugin_conf.default_ratelimit_response_headers
    end

    local body = explicit_body
    if body == nil then
        body = variant_body
    end
    if body == nil and plugin_conf then
        body = plugin_conf.default_block_response_body
    end
    if body == nil then
        body = fallback_body
    end

    local headers = {}
    for k, v in pairs(DEFAULT_BLOCK_HEADERS) do
        headers[k] = v
    end
    local conf_headers = plugin_conf and plugin_conf.default_block_response_headers
    if type(conf_headers) == "table" then
        for k, v in pairs(conf_headers) do
            if type(k) == "string" and type(v) == "string" then
                headers[k:lower()] = v
            end
        end
    end
    if type(variant_headers) == "table" then
        for k, v in pairs(variant_headers) do
            if type(k) == "string" and type(v) == "string" then
                headers[k:lower()] = v
            end
        end
    end
    if type(explicit_headers) == "table" then
        for k, v in pairs(explicit_headers) do
            if type(k) == "string" then
                headers[k:lower()] = v
            end
        end
    end
    if extra_headers then
        for k, v in pairs(extra_headers) do
            headers[k] = v
        end
    end

    return body, headers
end

-- Body + headers for the upstream-5xx mask (default_50x_response_*).
-- Deliberately NOT layered on the block chain: the 50x page is response
-- hygiene, not a block, so it inherits only the built-in header defaults
-- (content-type text/plain + no-cache) — default_block_response_headers
-- do not apply. Returns nil when the feature is off (no body configured).
_M.build_50x_response = function(self, plugin_conf)
    local body = plugin_conf and plugin_conf.default_50x_response_body
    if body == nil then
        return nil
    end

    local headers = {}
    for k, v in pairs(DEFAULT_BLOCK_HEADERS) do
        headers[k] = v
    end
    local conf_headers = plugin_conf.default_50x_response_headers
    if type(conf_headers) == "table" then
        for k, v in pairs(conf_headers) do
            if type(k) == "string" and type(v) == "string" then
                headers[k:lower()] = v
            end
        end
    end

    return body, headers
end

-- Build the request enrichment block for audit log v2. Reads brand-neutral
-- well-known keys from kong.ctx.shared.* (set by sibling plugins) and a
-- free-form bucket from kong.ctx.shared.karna.enrichment for non-standard
-- fields. Returns nil if no enrichment data is present, so the caller can
-- omit the field entirely from the JSON output.
--
-- `shared` is the kong.ctx.shared table; passed in explicitly so the function
-- stays testable without an ngx/kong global.
-- Rate-limit metadata for the audit log, taken from the match entry the handler
-- filled at dispatch (`ka_matched_rules`). Returns nil for every match that did
-- not carry a `rate_limit` action, so the shape of an ordinary match entry is
-- untouched.
--
-- Up to 1.5.8 the handler set these four fields on the match entry and NOTHING
-- read them: the v2 `matches[]` entry was a fixed literal of five keys, so
-- `rate_limit_count` / `_limit` / `_window` / `_key` never reached the document,
-- although the README had documented them for several releases. They are
-- emitted now, which is what makes a throttled request answerable from the log.
_M.is_match_audit_eligible = function(self, matched)
    return type(matched) == "table"
       and type(matched.rule) == "table"
       and not not matched.rule.log
       and matched.audit_loggable ~= false
end

_M.build_rate_limit_fields = function(self, matched)
    if type(matched) ~= "table"
       or (matched.rate_limit_key == nil and matched.rate_limit_ban_key == nil) then
        return nil
    end
    local fields = {}
    if matched.rate_limit_key ~= nil then
        fields.rate_limit_count  = tonumber(matched.rate_limit_count) or 0
        fields.rate_limit_limit  = tonumber(matched.rate_limit_limit) or 0
        fields.rate_limit_window = tonumber(matched.rate_limit_window) or 0
        fields.rate_limit_key    = tostring(matched.rate_limit_key)
    end
    if matched.rate_limit_ban_key then
        fields.rate_limit_ban_key = matched.rate_limit_ban_key
        fields.rate_limit_ban_created = matched.rate_limit_ban_created == true
        fields.rate_limit_ban_active = matched.rate_limit_ban_active == true
        fields.rate_limit_ban_ttl = tonumber(matched.rate_limit_ban_ttl) or 0
    end
    return fields
end

-- Render the same metadata as one line of text, for audit log v1. v1 is the
-- ModSecurity-shaped document and the project's rule is that it gains no new
-- keys (see build_v1_external_messages, which folds a sibling plugin's `source`
-- into `details.data` for the same reason), so the rate-limit state is appended
-- to `details.data` rather than given a field of its own. Returns nil when the
-- match carried no rate_limit action.
_M.build_v1_rate_limit_data = function(self, matched)
    local t = _M.build_rate_limit_fields(self, matched)
    if not t then return nil end
    local data = "Rate limit:"
    if t.rate_limit_key then
        data = data .. " " .. table_concat({
            "count="  .. tostring(t.rate_limit_count),
            "limit="  .. tostring(t.rate_limit_limit),
            "window=" .. tostring(t.rate_limit_window),
            "key="    .. t.rate_limit_key,
        }, " ")
    end
    if t.rate_limit_ban_key then
        data = data .. " ban_key=" .. t.rate_limit_ban_key
            .. " ban_created=" .. tostring(t.rate_limit_ban_created)
            .. " ban_active=" .. tostring(t.rate_limit_ban_active)
            .. " ban_ttl=" .. tostring(t.rate_limit_ban_ttl)
    end
    return data
end

_M.build_enrichment_block = function(self, shared)
    if type(shared) ~= "table" then return nil end

    local block = {}
    local has_any = false

    -- geoip
    if shared.geoip_country_code or shared.geoip_country_name
       or shared.geoip_continent_code or shared.geoip_continent_name then
        local geoip = {}
        if shared.geoip_country_code   then geoip.country_code   = tostring(shared.geoip_country_code)   end
        if shared.geoip_country_name   then geoip.country_name   = tostring(shared.geoip_country_name)   end
        if shared.geoip_continent_code then geoip.continent_code = tostring(shared.geoip_continent_code) end
        if shared.geoip_continent_name then geoip.continent_name = tostring(shared.geoip_continent_name) end
        block.geoip = geoip
        has_any = true
    end

    -- asn
    if shared.asn_id or shared.asn_org then
        local asn = {}
        if shared.asn_id  then asn.id  = tostring(shared.asn_id)  end
        if shared.asn_org then asn.org = tostring(shared.asn_org) end
        block.asn = asn
        has_any = true
    end

    -- useragent: pass through unchanged when a table, skip otherwise
    if type(shared.useragent) == "table" then
        block.useragent = shared.useragent
        has_any = true
    end

    -- free-form custom bucket
    if type(shared.karna) == "table" and type(shared.karna.enrichment) == "table" then
        local n = 0
        for _ in pairs(shared.karna.enrichment) do n = n + 1; break end
        if n > 0 then
            block.custom = shared.karna.enrichment
            has_any = true
        end
    end

    if not has_any then return nil end
    return block
end

-- Normalize sibling-plugin log entries written to
-- kong.ctx.shared.karna.log_entries. Each accepted entry must carry string
-- `source`, `rule_id` and `message`; `tags` (array) and `metadata` (table) are
-- optional and passed through. Oversize strings are clipped. Malformed entries
-- are silently dropped to keep one bad caller from breaking the audit log.
_M.build_external_matches = function(self, raw_entries)
    local cjson = require "cjson"
    if type(raw_entries) ~= "table" or #raw_entries == 0 then
        return cjson.empty_array
    end
    local out = {}
    for _, e in ipairs(raw_entries) do
        if type(e) == "table"
            and type(e.source) == "string"
            and type(e.rule_id) == "string"
            and type(e.message) == "string" then
            local entry = {
                source  = string.sub(e.source, 1, 100),
                rule_id = string.sub(e.rule_id, 1, 100),
                message = string.sub(e.message, 1, 1000),
            }
            if type(e.tags) == "table" then
                entry.tags = e.tags
            end
            if type(e.metadata) == "table" then
                entry.metadata = e.metadata
            end
            out[#out + 1] = entry
        end
    end
    if #out == 0 then
        return cjson.empty_array
    end
    return out
end

-- Map sibling-plugin log entries onto audit log v1 `transaction.messages[]`.
-- Validation, clipping and the drop-the-malformed rule are delegated to
-- build_external_matches, so v1 and v2 can never disagree on what a valid
-- entry is.
--
-- The emitted shape is the one Karna already produces for a rule match
-- (`message` + `details.ruleId` / `details.data` / `details.tags`) — no new
-- keys anywhere in the document, so an existing v1 consumer (Vector,
-- Elasticsearch, a ModSecurity-shaped pipeline) needs no mapping change.
-- Mapping decisions:
--   * `source`   -> `details.data` as "Source: <source>". v1 has no field of
--                   its own for the producer, and `data` is its free-text
--                   detail slot (Karna puts the matched parts there). It also
--                   doubles as the marker that tells an operator this message
--                   came from a sibling plugin, not from a Karna rule.
--   * `rule_id`  -> `details.ruleId`, verbatim.
--   * `tags`     -> `details.tags`, passed through; empty array when absent.
--   * `metadata` -> deliberately NOT emitted. v2 has a structured slot for it;
--                   v1 does not, and flattening arbitrary sibling-plugin data
--                   into a free-text field is how secrets end up in logs.
--
-- Returns nil when there is nothing to add, so the caller can leave the
-- document exactly as it was.
_M.build_v1_external_messages = function(self, raw_entries)
    local cjson = require "cjson"

    local normalized = self:build_external_matches(raw_entries)
    if type(normalized) ~= "table" or #normalized == 0 then
        return nil
    end

    local out = {}
    for _, e in ipairs(normalized) do
        out[#out + 1] = {
            message = e.message,
            details = {
                ruleId = e.rule_id,
                data   = "Source: " .. e.source,
                tags   = e.tags or cjson.empty_array,
            }
        }
    end
    return out
end

_M.get_auditlog_v2 = function(self, matched_rules, plugin_conf)
    local cjson = require "cjson"

    local service = kong.router.get_service()

    -- flatten request headers (tables to comma-separated strings)
    local request_headers = {}
    for k,v in pairs(request_get_headers()) do
        if type(v) == "table" then
            request_headers[k] = table.concat(v, ", ")
        else
            request_headers[k] = v
        end
    end

    -- flatten response headers
    local response_headers = {}
    for k,v in pairs(response_get_headers()) do
        if type(v) == "table" then
            response_headers[k] = table.concat(v, ", ")
        else
            response_headers[k] = v
        end
    end

    -- build matches array
    local matches = cjson.empty_array
    if matched_rules and #matched_rules > 0 then
        matches = {}
        for _, matched in pairs(matched_rules) do
            local rule = matched.rule
            local parts = matched.part

            -- build matched_parts as structured array
            local matched_parts = {}
            if parts then
                for _, p in pairs(parts) do
                    if p.matched_on and p.matched_on ~= "var:paranoia_level" then
                        matched_parts[#matched_parts + 1] = {
                            on = p.matched_on,
                            value = p.matched_value and string.sub(tostring(p.matched_value), 1, 200) or ""
                        }
                    end
                end
            end

            -- Empty per-match arrays must serialise as JSON `[]`, not `{}`.
            -- cjson encodes an empty Lua table as an object; a consumer that
            -- maps/iterates the value then breaks (an empty `matched_parts`
            -- or `tags` was arriving as `{}`). The top-level `matches` /
            -- `external_matches` already use empty_array for this reason.
            if #matched_parts == 0 then
                matched_parts = cjson.empty_array
            end

            -- determine action label
            -- precedence: allowed > sanitized > rate_limited > block > detect > log
            -- - allowed: the header gate let a repeated header through
            --   (request_headers_duplicate_allowed / allow_duplicate_header)
            -- - sanitized: rule had fix_matched_parts and the engine
            --   stripped dangerous chars before forwarding upstream
            --   (Karna's FP-mitigation primitive — request still goes
            --   through, just neutralized)
            -- - rate_limited: rule had rate_limit and the Redis counter
            --   exceeded the configured limit (returned 429)
            -- - block: blocking mode + fixed_response → 403 returned
            -- - detect: monitoring mode (or ctl:ruleEngine=DetectionOnly) +
            --   fixed_response → 200 logged
            -- - log: rule fired without a response action (pass / setvar
            --   / under-threshold rate_limit increment)
            --
            -- `rate_limited` is set by the handler only when the counter went
            -- over; under DetectionOnly the 429 is suppressed but the counter
            -- still tripped, so the label stays truthful about what the rule saw.
            --
            -- `blocked` is set by the handler on every fixed_response match, per
            -- entry, at dispatch time — after that rule's own controls were
            -- applied and before anything later in the request (a
            -- ctl:ruleEngine=On) could change the engine state. Entries without
            -- it (the always-on gates) fall back to the request-level formula.
            local detection_only = (kong.ctx.plugin
                                    and kong.ctx.plugin.rule_controls
                                    and kong.ctx.plugin.rule_controls.detection_only) == true
            local action_label = "log"
            if matched.allowed then
                -- a repeated request header admitted by
                -- request_headers_duplicate_allowed[_overrides] or by an
                -- allow_duplicate_header rule control: recorded, never blocked
                action_label = "allowed"
            elseif matched.sanitized then
                action_label = "sanitized"
            elseif matched.rate_limit_ban_active then
                action_label = "banned"
            elseif matched.rate_limited then
                action_label = "rate_limited"
            elseif rule.action and rule.action.fixed_response then
                local blocked = matched.blocked
                if blocked == nil then
                    blocked = plugin_conf.engine_blocking_mode and not detection_only
                end
                action_label = blocked and "block" or "detect"
            end

            -- normalise tags the same way (nil / empty table → JSON `[]`)
            local tags = rule.tags
            if type(tags) ~= "table" or next(tags) == nil then
                tags = cjson.empty_array
            end

            local entry = {
                rule_id = tostring(rule.id or "0"),
                message = rule.message or "",
                tags = tags,
                matched_parts = matched_parts,
                action = action_label
            }

            -- rate_limit_* metadata, only on matches that carried the action.
            -- Flat keys on the entry, the names the README has always used.
            local rl_fields = _M.build_rate_limit_fields(self, matched)
            if rl_fields then
                for k, v in pairs(rl_fields) do entry[k] = v end
            end

            matches[#matches + 1] = entry
        end
    end

    -- upstream latency: prefer header set by upstream/sibling plugins (ms),
    -- fallback to nginx upstream timer ($upstream_response_time, seconds float).
    local latency_ms = tonumber(response_headers["x-karna-upstream-latency"])
    if not latency_ms then
        local urt = ngx.var.upstream_response_time
        if urt then
            local first = tostring(urt):match("^[^,]+")
            local secs = tonumber(first)
            if secs then latency_ms = secs * 1000 end
        end
    end
    latency_ms = latency_ms or 0

    -- request-level latency breakdown (ms), read from the nginx timers in the
    -- log phase — no extra instrumentation in the earlier phases:
    --   total    = the whole request          ($request_time)
    --   upstream = time waiting for upstream   (latency_ms, computed above)
    --   kong     = the gateway's own processing (Karna + other plugins + proxy)
    --              i.e. total minus upstream, clamped at zero
    local total_ms
    local rt = tonumber(tostring(ngx.var.request_time or ""):match("^[^,]+"))
    if rt then total_ms = rt * 1000 end
    local kong_ms
    if total_ms then
        kong_ms = total_ms - latency_ms
        if kong_ms < 0 then kong_ms = 0 end
    end
    local function _round2(n) return n and tonumber(string.format("%.2f", n)) or 0 end
    local latencies = {
        total = _round2(total_ms),
        upstream = _round2(latency_ms),
        kong = _round2(kong_ms)
    }

    -- collect sibling-plugin log entries (external_matches), if any
    local raw_external = nil
    if kong.ctx.shared.karna and kong.ctx.shared.karna.log_entries then
        raw_external = kong.ctx.shared.karna.log_entries
    end
    local external_matches = self:build_external_matches(raw_external)

    -- collect request enrichment (geoip / asn / useragent / custom), if any
    local enrichment = self:build_enrichment_block(kong.ctx.shared)

    -- Effective engine mode for THIS request. A rule that fired
    -- ctl:ruleEngine=DetectionOnly turns it detection-only regardless of the
    -- service setting; one that fired ctl:ruleEngine=On turns it blocking
    -- regardless of the service setting (and names itself in forced_by_rule).
    -- The applier keeps the two flags mutually exclusive.
    local rc = kong.ctx.plugin and kong.ctx.plugin.rule_controls
    local engine_forced_on = (rc and rc.engine_on) == true
    local engine_detection_only = (rc and rc.detection_only) == true
    local engine_mode = "detection"
    if engine_forced_on or (plugin_conf.engine_blocking_mode and not engine_detection_only) then
        engine_mode = "blocking"
    end

    local json_log = {
        version = "2.0",
        timestamp = os.date("!%Y-%m-%dT%H:%M:%S", os.time()) .. "." .. string.format("%03d", (ngx.now() % 1) * 1000) .. "Z",
        request_id = ngx.var.request_id,
        service = {
            id = service.id,
            name = service.name
        },
        client = {
            ip = ngx.var.remote_addr,
            port = tonumber(ngx.var.remote_port) or 0
        },
        server = {
            ip = ngx.var.server_addr,
            port = tonumber(ngx.var.server_port) or 0
        },
        request = {
            method = kong.request.get_method(),
            uri = kong.request.get_path_with_query(),
            http_version = tostring(kong.request.get_http_version()),
            headers = request_headers
        },
        response = {
            status = kong.response.get_status(),
            headers = response_headers,
            -- Bytes actually written to the client for this response: status
            -- line + headers + body, as sent on the wire (compressed size if a
            -- compressor ran, what was really flushed if the client went away
            -- early). $bytes_sent is complete in the log phase, so no
            -- per-chunk counting in body_filter is needed; a Karna block or
            -- a masked 50x is counted like any other response.
            bytes = tonumber(ngx.var.bytes_sent) or 0,
            latency_ms = latency_ms,
            latencies = latencies
        },
        engine = {
            name = "karna",
            version = ka_version.version,
            commit = ka_version.commit,
            mode = engine_mode,
            paranoia_level = tonumber(plugin_conf.paranoia_level) or 1
        },
        matches = matches,
        external_matches = external_matches
    }

    -- Only when a rule forced the engine On: which one. Absent otherwise, so a
    -- record from a service that never uses the control is byte-identical to
    -- what it was before.
    if engine_forced_on and rc.engine_forced_by ~= nil then
        json_log.engine.forced_by_rule = tostring(rc.engine_forced_by)
    end

    if enrichment then
        json_log.enrichment = enrichment
    end

    -- Additive: header names in wire order/casing + capture mode. Names only,
    -- never values (those are in request.headers). Absent when not captured.
    do
        local hn_names, hn_mode = self:get_request_header_names()
        if hn_names then
            json_log.request.header_names         = hn_names
            json_log.request.header_names_capture = hn_mode
        end
    end

    -- Additive: `network.connection_id` (pseudonymous, stable per TCP
    -- connection) and the `tls` block (negotiated parameters + the cipher and
    -- curve lists the client offered, as colon-separated strings). On plain
    -- HTTP `tls` is `{enabled = false, capture_status = "not_tls"}`. Absent
    -- when not captured.
    do
        local network, tls = self:get_tls_audit_blocks()
        if network then json_log.network = network end
        if tls     then json_log.tls     = tls     end
    end

    return json_log
end

-- Raw request body for the audit record (rule control `audit_request_body`,
-- ModSecurity `ctl:auditLogParts=+C`). Returns
--   { body = <string>, encoding = "utf-8" | "base64", truncated = bool, length = <n> }
-- or nil when there is nothing to attach. `length` is always the size of the
-- body as received, `truncated` says whether `body` is a prefix of it.
--
-- Clipped at `max_bytes` (nil / negative → 16384). A clip can split a multi-byte
-- character, so when the clipped prefix is not valid UTF-8 we back off up to
-- three bytes before deciding the body itself is not text. A body that is not
-- valid UTF-8 (binary, a broken charset) is stored base64-encoded and marked
-- `encoding = "base64"`: the record must stay valid UTF-8 and the sanitiser's
-- \xNN rewrite would make the body unrecoverable. Validity is decided with the
-- same rule the writer applies (sanitize_utf8 is the identity on valid input).
_M.build_audit_request_body = function(raw, max_bytes)
    if type(raw) ~= "string" or raw == "" then return nil end

    local length = #raw
    local cap = tonumber(max_bytes)
    if cap == nil or cap < 0 then cap = 16384 end
    cap = math.floor(cap)

    local body = raw
    local truncated = false
    if length > cap then
        body = string_sub(raw, 1, cap)
        truncated = true
    end

    local encoding = "utf-8"
    if _M.sanitize_utf8(body) ~= body then
        local recovered
        if truncated then
            for back = 1, 3 do
                if #body - back < 0 then break end
                local candidate = string_sub(body, 1, #body - back)
                if _M.sanitize_utf8(candidate) == candidate then
                    recovered = candidate
                    break
                end
            end
        end
        if recovered then
            body = recovered
        else
            body = ngx.encode_base64(body)
            encoding = "base64"
        end
    end

    return { body = body, encoding = encoding, truncated = truncated, length = length }
end

-- Attach the raw request body to an audit document, in place, when — and only
-- when — a rule applied the `audit_request_body` control on this request and
-- body access was not switched off (ctl:requestBodyAccess=Off makes part C
-- unavailable in ModSecurity too). The bytes are the ones the engine pinned in
-- the request phase (kong.ctx.plugin.ka_raw_body): the body as the client sent
-- it, before any fix_matched_parts rewrite. Never forces a write and never
-- touches matches[] / messages[]: it decorates a record that exists anyway.
--
-- Placement follows the document shape, not the config flag, so a caller
-- holding either format gets the right slot:
--   v2  request.body_raw          + request.body_encoding / body_truncated / body_length
--   v1  transaction.request.body  (ModSecurity's part C slot in its JSON audit
--                                 log) + the same three siblings
-- Returns true when something was attached.
_M.attach_audit_request_body = function(self, json_log, plugin_conf)
    if type(json_log) ~= "table" then return false end
    local ctx = kong.ctx and kong.ctx.plugin
    local rc = ctx and ctx.rule_controls
    if not rc or rc.audit_request_body ~= true then return false end
    if rc.body_access_off == true then return false end

    local raw = ctx.ka_raw_body
    if type(raw) ~= "string" or raw == "" then return false end

    local max_bytes = plugin_conf and plugin_conf.auditlog_request_body_max_bytes
    local block = _M.build_audit_request_body(raw, max_bytes)
    if not block then return false end

    local target, key
    if json_log.version == "2.0" and type(json_log.request) == "table" then
        target, key = json_log.request, "body_raw"
    elseif type(json_log.transaction) == "table" and type(json_log.transaction.request) == "table" then
        target, key = json_log.transaction.request, "body"
    else
        return false
    end

    target[key]            = block.body
    target.body_encoding   = block.encoding
    target.body_truncated  = block.truncated
    target.body_length     = block.length
    return true
end

-- Rewrite every byte that is not part of a well-formed UTF-8 sequence as the
-- literal text \xNN, so an emitted record is always valid UTF-8 and therefore
-- ingestable by every UTF-8-strict log consumer (Filebeat / Fluent Bit /
-- Vector / Elasticsearch / a plain `json.loads`). cjson does NOT validate
-- UTF-8: it copies bytes >= 0x80 through untouched and reports no error, so
-- without this guard a single bad byte silently produces a line that the
-- collector drops — i.e. the request looks like it was never logged.
--
-- This is a security control, not log cosmetics: the bad byte is
-- attacker-controlled. `?p=<script>alert(1)</script>%c3%28` is blocked with a
-- 403 whose audit record is then unreadable, and a benign request carrying
-- `X-Evil: abc\xc3(def` corrupts its own record with no rule match at all.
-- Left unfixed, that is an on-demand audit-trail suppression primitive.
--
-- Why it runs here, on the already-encoded line, rather than at the ~30
-- `string.sub(value, 1, 100)` truncation sites in ka_engine:
--   * those sites run in the access phase, on the request path; this runs in
--     the ngx.timer.at() callback, after the response has left;
--   * they only cover matched values. Invalid bytes also reach the record via
--     request/response headers, the URI, gate logdata and external_matches,
--     none of which pass through a truncation site.
-- Post-encode is safe because cjson escapes every control character (keys
-- included), so the only non-ASCII left sits inside JSON string literals,
-- where inserting ASCII cannot break the syntax.
--
-- Escaping rather than dropping keeps the record forensically honest: the
-- reader sees exactly which byte arrived. A value cut mid-character by the
-- 100-byte truncation therefore ends in a visible \xc3 instead of silently
-- losing its tail.
_M.sanitize_utf8 = function(s)
    -- Pure-ASCII records — the vast majority of traffic — leave after a
    -- single C-level scan, with no Lua loop and no allocation.
    if not string_find(s, "[\128-\255]") then
        return s
    end

    local len = #s
    local out          -- built lazily: only an actually invalid byte costs us
    local n   = 0
    local run = 1      -- first byte of the pending verbatim run
    local i   = 1

    while i <= len do
        local c = string_byte(s, i)
        local seq_len = 0

        if c < 0x80 then
            seq_len = 1
        elseif c >= 0xC2 and c <= 0xDF then
            seq_len = 2
        elseif c >= 0xE0 and c <= 0xEF then
            seq_len = 3
        elseif c >= 0xF0 and c <= 0xF4 then
            seq_len = 4
        end
        -- 0x80-0xBF (stray continuation), 0xC0-0xC1 (overlong two-byte forms)
        -- and 0xF5-0xFF (beyond U+10FFFF) leave seq_len at 0 == invalid lead.

        local ok = seq_len > 0

        if ok and seq_len > 1 then
            if i + seq_len - 1 > len then
                ok = false                      -- sequence runs off the end
            else
                for k = 1, seq_len - 1 do
                    local cc = string_byte(s, i + k)
                    if cc < 0x80 or cc > 0xBF then
                        ok = false
                        break
                    end
                end

                if ok then
                    -- Reject the encodings that are structurally well-formed
                    -- but still illegal: overlong forms (a decoder that
                    -- accepts them can be tricked past a byte-level filter),
                    -- UTF-16 surrogate halves, and anything above U+10FFFF.
                    local c1 = string_byte(s, i + 1)
                    if c == 0xE0 and c1 < 0xA0 then
                        ok = false
                    elseif c == 0xED and c1 > 0x9F then
                        ok = false
                    elseif c == 0xF0 and c1 < 0x90 then
                        ok = false
                    elseif c == 0xF4 and c1 > 0x8F then
                        ok = false
                    end
                end
            end
        end

        if ok then
            i = i + seq_len
        else
            if not out then out = {} end
            if i > run then
                n = n + 1
                out[n] = string_sub(s, run, i - 1)
            end
            -- Two backslashes on the wire so the decoded value reads \xc3.
            n = n + 1
            out[n] = string_format("\\\\x%02x", c)
            i = i + 1
            run = i
        end
    end

    if not out then
        return s        -- every high byte was well-formed UTF-8
    end

    if run <= len then
        n = n + 1
        out[n] = string_sub(s, run, len)
    end

    return table_concat(out, "", 1, n)
end

_M.write_auditlog = function(premature, json_log, auditlog_path, timestamp, worker_id)
    if premature then return end

    local cjson = require "cjson"

    -- One file per worker per minute, appended as JSON Lines. The filename
    -- carries the UTC minute, so rotation is implicit: when the minute rolls
    -- over the computed name changes and writes land in a fresh file. Each
    -- Kong worker is a separate process and owns its file via <worker_id>, so
    -- there is no cross-process append to the same file and no lock is needed.
    local minute = os.date("!%Y%m%d%H%M", timestamp)
    local wid = worker_id or 0
    local filename = auditlog_path.."/karna_auditlog_"..wid.."_"..minute..".jsonl"
    kong.log.debug("Karna: writing audit log to file: ", filename)
    local file = io.open(filename, "a")
    if file then
        -- One record per physical line, terminated by a single newline: the
        -- JSON Lines (NDJSON) convention log collectors expect — Filebeat /
        -- Fluent Bit / Vector / Promtail split on newline and parse one object
        -- per line. cjson already escapes every CR/LF (and every other control
        -- character, keys included), so the encoded record can never contain a
        -- raw newline; what it CAN contain is a byte that is not valid UTF-8,
        -- which sanitize_utf8 rewrites as text. This is the single choke point
        -- for both invariants: nothing reaches disk without passing here.
        local line = _M.sanitize_utf8(cjson.encode(json_log))
        file:write(line, "\n")
        file:close()
    else
        kong.log.err("Karna: failed to write audit log to file: ", filename)
    end
end

-- Per-service Redis connection settings, read once from the plugin config.
-- One shape for every Redis operation Karna performs on behalf of a rule: the
-- `redis.<key>` inspection reads, the write actions, the counters behind
-- `redis_incr_key` and `rate_limit`, and the temporary bans. The engine pins
-- one per request in kong.ctx.plugin (ka_engine.get_redis_conf).
_M.redis_conf = function(self, plugin_conf)
    plugin_conf = plugin_conf or {}
    return {
        host                = plugin_conf.redis_host,
        port                = plugin_conf.redis_port,
        password            = plugin_conf.redis_password,
        database            = plugin_conf.redis_database,
        timeout_ms          = plugin_conf.redis_timeout_ms,
        keepalive_pool_size = plugin_conf.redis_keepalive_pool_size,
        keepalive_idle_ms   = plugin_conf.redis_keepalive_idle_ms,
        on_error            = plugin_conf.redis_on_error,
    }
end

-- A kept-alive socket stays SELECTed into the database it last used, and a
-- SELECT is only issued for a database other than 0. Naming the pool per
-- host:port:database keeps a pooled connection from ever being reused across
-- databases by two plugin instances on the same worker.
local function redis_pool_name(conf)
    return tostring(conf and conf.host or "localhost") .. ":"
        .. tostring(conf and conf.port or 6379) .. ":"
        .. tostring(tonumber(conf and conf.database) or 0)
end

-- Open a connection with the settings in `conf` (see `redis_conf`): the
-- configured timeouts on connect / send / read, AUTH when a password is set,
-- SELECT when the database is not 0. Returns the client, or nil plus the stage
-- that failed and its error. On success the caller hands the client back to
-- the pool with `redis_release`; on a command error it closes it, so a possibly
-- broken socket is never pooled.
local function redis_open(conf)
    local red = require("resty.redis"):new()
    if not red then return nil, "init", "client init failed" end

    local t = tonumber(conf and conf.timeout_ms) or 50
    red:set_timeouts(t, t, t)

    local ok, err = red:connect(conf and conf.host or "localhost",
                                conf and conf.port or 6379,
                                { pool = redis_pool_name(conf) })
    if not ok then return nil, "connect", err end

    if conf and conf.password and conf.password ~= "" then
        ok, err = red:auth(conf.password)
        if not ok then
            pcall(function() red:close() end)
            return nil, "auth", err
        end
    end

    local db = tonumber(conf and conf.database) or 0
    if db > 0 then
        ok, err = red:select(db)
        if not ok then
            pcall(function() red:close() end)
            return nil, "select", err
        end
    end

    return red
end

local function redis_release(conf, red)
    local pool = tonumber(conf and conf.keepalive_pool_size) or 64
    local idle = tonumber(conf and conf.keepalive_idle_ms) or 60000
    if not red:set_keepalive(idle, pool) then
        pcall(function() red:close() end)
    end
end

-- Fixed-window counter: increment, and arm the window TTL when this call is
-- the one that opened the window. Both halves run inside a single server-side
-- script, so nothing can interleave between them and it costs one round trip.
--
-- The previous shape was GET (does the key exist?) → INCR → EXPIRE only when
-- the GET had seen nothing. If the key expired BETWEEN the GET and the INCR,
-- the INCR recreated it while the GET result still said "present", the EXPIRE
-- was skipped, and the counter lived on with `TTL -1`: it never reset, climbed
-- past the limit and stayed there. The shorter the window the likelier the
-- race. For the native `rate_limit` action that is an availability bug — every
-- request matching the rule gets the terminal 429 forever, until the key is
-- deleted by hand.
--
-- Two branches arm the TTL:
--   * `v == 1` — the INCR itself created the key, so this is a fresh window.
--     This is the only signal that means "created", and it is read from the
--     increment's own return value, which is why the GET is gone.
--   * `TTL < 0` — the key exists with no expiry (`-1`). A counter already
--     stuck by the old race, or by a worker dying between INCR and EXPIRE,
--     re-arms its window on the next hit instead of leaking forever, so a
--     deployment carrying a stuck key recovers on its own.
--
-- EVAL, not EVALSHA: Redis caches the script body server-side on first use
-- anyway, and EVALSHA would add a NOSCRIPT fallback path (and its own failure
-- modes) to save a couple hundred bytes on the wire per increment.
local INCR_EXPIRE_LUA = [[
local v = redis.call('INCR', KEYS[1])
local ttl = tonumber(ARGV[1])
if ttl and ttl > 0 and (v == 1 or redis.call('TTL', KEYS[1]) < 0) then
  redis.call('EXPIRE', KEYS[1], ttl)
end
return v
]]

local function incr_with_expire(redis_client, key, expire_time)
    local res, err = redis_client:eval(INCR_EXPIRE_LUA, 1, key,
                                       tostring(tonumber(expire_time) or 0))
    if not res or res == ngx.null then
        kong.log.err("Karna: failed to increment key: ", err)
        return nil
    end
    return tonumber(res)
end

-- Escalation, ban creation and counter reset happen atomically. NX preserves
-- the deadline under concurrent exceedances; the reset gives the client a
-- fresh window after the ban expires.
local INCR_EXPIRE_BAN_LUA = [[
if redis.call('EXISTS', KEYS[2]) == 1 then
  return {0, 0, redis.call('TTL', KEYS[2]), 1}
end
local v = redis.call('INCR', KEYS[1])
if v == 1 or redis.call('TTL', KEYS[1]) < 0 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
end
local created = 0
local ttl = 0
if v >= tonumber(ARGV[2]) + tonumber(ARGV[4]) then
  if redis.call('SET', KEYS[2], '1', 'EX', ARGV[3], 'NX') then
    created = 1
    redis.call('DEL', KEYS[1])
  end
  ttl = redis.call('TTL', KEYS[2])
end
return {v, created, ttl, created}
]]

-- Called only with validated positive integer arguments and blocking enabled.
-- Same connection settings as every other Redis operation a rule performs
-- (`conf`, see `redis_conf`), the counter store included.
_M.redis_incr_key_with_ban = function(self, conf, key, window, ban_key, limit, seconds, excess)
    local red, stage, err = redis_open(conf)
    if not red then
        kong.log.err("Karna: rate-limit/ban ", stage, " failed: ", tostring(err))
        return nil
    end
    local res, eerr = red:eval(INCR_EXPIRE_BAN_LUA, 2, key, ban_key,
                              tostring(window), tostring(limit), tostring(seconds), tostring(excess))
    if type(res) ~= "table" then
        pcall(function() red:close() end)
        kong.log.err("Karna: rate-limit/ban increment failed: ", tostring(eerr))
        return nil
    end
    redis_release(conf, red)
    return tonumber(res[1]), res[2] == 1, tonumber(res[3]), res[4] == 1
end

local FIRST_ACTIVE_BAN_LUA = [[
for i, key in ipairs(KEYS) do
  local ttl = redis.call('TTL', key)
  if ttl > 0 then return {i, ttl} end
end
return {0, 0}
]]

_M.redis_first_active_ban = function(self, conf, keys)
    if not keys or #keys == 0 then return nil end
    local red, stage, err = redis_open(conf)
    if not red then
        kong.log.err("Karna: ban lookup ", stage, " failed: ", tostring(err))
        return nil
    end
    local res, eerr = red:eval(FIRST_ACTIVE_BAN_LUA, #keys, (table.unpack or unpack)(keys))
    if type(res) ~= "table" then
        pcall(function() red:close() end)
        kong.log.err("Karna: ban lookup failed: ", tostring(eerr))
        return nil
    end
    redis_release(conf, red)
    local index = tonumber(res[1])
    if index and index > 0 then return index, tonumber(res[2]) end
end

-- Increment a Redis counter and keep its fixed window armed (see
-- `incr_with_expire` above), on a connection opened with `conf` (see
-- `redis_conf`): the configured timeouts, database and keepalive pool, the
-- same as every other Redis operation a rule performs. Returns the new counter
-- value on success, or nil if Redis is unreachable / the increment failed;
-- callers (notably the `rate_limit` rule action) treat nil as "counter
-- unavailable, fail open".
_M.redis_incr_key = function(self, conf, key, expire_time)
    local red, stage, err = redis_open(conf)
    if not red then
        kong.log.err("Karna: redis ", stage, " (counter): ", tostring(err))
        return nil
    end
    local count = incr_with_expire(red, key, expire_time)
    if count == nil then
        -- network / protocol error: do not pool a possibly-broken connection
        pcall(function() red:close() end)
        return nil
    end
    redis_release(conf, red)
    return count
end

-- Deferred variant (0-delay timer), used when the `redis_incr_key` action
-- fires outside `access` and the cosocket API is not available inline. Same
-- counter semantics and the same connection settings as the synchronous path;
-- cosocket pools are per worker, so the timer reuses the request-phase
-- connections too.
_M.redis_incr_key_async = function(premature, self, conf, key, expire_time)
    if premature then return end
    self:redis_incr_key(conf, key, expire_time)
end

-- Read-only Redis command whitelist for rule inspection. Deny by default:
-- anything not listed is rejected before it reaches Redis, so a rule can never
-- mutate state or run an admin / blocking / keyspace-scan command.
local REDIS_INSPECT_READ_CMDS = {
    get = true, strlen = true, exists = true, ttl = true, pttl = true,
    type = true, sismember = true, smismember = true, scard = true,
    hget = true, hexists = true, hlen = true, hstrlen = true,
    llen = true, lindex = true, zscore = true, zrank = true, zcard = true,
}

-- Run a single read-only Redis command for rule inspection. `conf` carries the
-- per-request connection settings (host/port/password/database/timeout/keepalive)
-- so we never mutate shared module state across concurrent requests on a worker.
-- Returns:
--   value, nil   on success (value may be `ngx.null` when the key/member is absent)
--   nil, err     on a disallowed command, connection/auth/select failure, or Redis error
-- The caller (engine) decides the on_error posture (skip / fail_open / fail_closed).
_M.redis_inspect_read = function(self, conf, cmd, ...)
    if not REDIS_INSPECT_READ_CMDS[cmd] then
        return nil, "redis command not allowed for inspection: " .. tostring(cmd)
    end

    local redis_client = require "resty.redis"
    local red = redis_client:new()
    if not red then return nil, "redis: client init failed" end
    if type(red[cmd]) ~= "function" then
        return nil, "redis command unsupported by client: " .. tostring(cmd)
    end

    local t = tonumber(conf and conf.timeout_ms) or 50
    red:set_timeouts(t, t, t)

    local ok, err = red:connect(conf and conf.host or "localhost",
                                conf and conf.port or 6379,
                                { pool = redis_pool_name(conf) })
    if not ok then return nil, "redis connect: " .. tostring(err) end

    if conf and conf.password and conf.password ~= "" then
        local auth_ok, aerr = red:auth(conf.password)
        if not auth_ok then
            pcall(function() red:close() end)
            return nil, "redis auth: " .. tostring(aerr)
        end
    end

    local db = tonumber(conf and conf.database) or 0
    if db > 0 then
        local sel_ok, serr = red:select(db)
        if not sel_ok then
            pcall(function() red:close() end)
            return nil, "redis select: " .. tostring(serr)
        end
    end

    local res, cerr = red[cmd](red, ...)
    if res == nil then
        -- network / protocol error: do not pool a possibly-broken connection
        pcall(function() red:close() end)
        return nil, cerr or "redis command failed"
    end

    -- Success (res may be ngx.null for an absent key/member): return the
    -- connection to the per-worker pool. A fresh TCP + auth handshake per
    -- request would be unacceptable on the hot path.
    local pool = tonumber(conf and conf.keepalive_pool_size) or 64
    local idle = tonumber(conf and conf.keepalive_idle_ms) or 60000
    if not red:set_keepalive(idle, pool) then
        pcall(function() red:close() end)
    end

    return res, nil
end

-- Write commands Karna may issue as a rule ACTION side effect (auto-ban /
-- distributed denylist). Separate from the read whitelist; never reachable
-- from the read-inspection path.
local REDIS_WRITE_CMDS = { set = true, sadd = true, srem = true, del = true, expire = true }

-- Run a single write command, fire-and-forget. `conf` carries the per-request
-- connection settings. Usage:
--   redis_write(conf, "set",  key, value, ttl) -> SET key value [EX ttl]
--   redis_write(conf, "set",  key, value, ttl, true)
--                                              -> SET key value [EX ttl] NX
--   redis_write(conf, "sadd", key, member, ttl)-> SADD key member; EXPIRE key ttl (if ttl)
--   redis_write(conf, "srem", key, member)     -> SREM key member
--   redis_write(conf, "del",  key)             -> DEL key
-- Fail-soft: a disallowed command / connection / Redis error is logged and
-- returns nil; it never propagates to block the request.
_M.redis_write = function(self, conf, op, key, arg, ttl, nx)
    if not REDIS_WRITE_CMDS[op] then
        kong.log.err("Karna: redis write command not allowed: ", tostring(op))
        return nil
    end
    local redis_client = require "resty.redis"
    local red = redis_client:new()
    if not red then return nil end

    local t = tonumber(conf and conf.timeout_ms) or 50
    red:set_timeouts(t, t, t)

    local ok, err = red:connect(conf and conf.host or "localhost", conf and conf.port or 6379,
                                { pool = redis_pool_name(conf) })
    if not ok then kong.log.err("Karna: redis connect (write): ", tostring(err)); return nil end

    if conf and conf.password and conf.password ~= "" then
        local aok, aerr = red:auth(conf.password)
        if not aok then
            pcall(function() red:close() end)
            kong.log.err("Karna: redis auth (write): ", tostring(aerr)); return nil
        end
    end

    local db = tonumber(conf and conf.database) or 0
    if db > 0 then red:select(db) end

    ttl = tonumber(ttl)
    local res, cerr
    if op == "set" then
        -- NX: only the write that creates the key lands; a later one leaves
        -- the value and the TTL alone (Redis answers nil, which is not an
        -- error here).
        if nx == true then
            if ttl and ttl > 0 then res, cerr = red:set(key, arg, "EX", ttl, "NX")
            else res, cerr = red:set(key, arg, "NX") end
        elseif ttl and ttl > 0 then res, cerr = red:set(key, arg, "EX", ttl)
        else res, cerr = red:set(key, arg) end
    elseif op == "sadd" then
        res, cerr = red:sadd(key, arg)
        if res and ttl and ttl > 0 then red:expire(key, ttl) end
    elseif op == "srem" then
        res, cerr = red:srem(key, arg)
    elseif op == "del" then
        res, cerr = red:del(key)
    elseif op == "expire" then
        res, cerr = red:expire(key, ttl or 0)
    end

    if res == nil then
        pcall(function() red:close() end)
        kong.log.err("Karna: redis " .. op .. " failed: ", tostring(cerr))
        return nil
    end

    local pool = tonumber(conf and conf.keepalive_pool_size) or 64
    local idle = tonumber(conf and conf.keepalive_idle_ms) or 60000
    if not red:set_keepalive(idle, pool) then pcall(function() red:close() end) end
    return res
end

-- Async wrapper for ngx.timer.at in non-access phases (cosocket unavailable inline).
_M.redis_write_async = function(premature, self, conf, op, key, arg, ttl, nx)
    if premature then return end
    self:redis_write(conf, op, key, arg, ttl, nx)
end

return _M
