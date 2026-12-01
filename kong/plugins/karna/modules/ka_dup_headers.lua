-- ka_dup_headers — which repeated request headers the header gate lets through.
--
-- The always-on header gate (ka_engine.check_request_headers_allowed) blocks a
-- request that carries the same header name twice. Some legitimate clients do
-- exactly that (a webhook sender repeating a vendor header, an HTTP client that
-- sets Content-Type twice). Three sources can admit a repeated name:
--
--   1. `request_headers_duplicate_allowed`            (schema, whole service)
--   2. `request_headers_duplicate_allowed_overrides`  (schema, per path/method,
--      compiled by ka_arg_limits.compile with kind "headers")
--   3. the rule control `allow_duplicate_header`      (a pre-body control rule
--      in rules_request or the global pack, see handler.lua:access)
--
-- Two classes of names are treated specially, whatever the source says:
--
--   NEVER       content-length, transfer-encoding, host. Repeating them is the
--               request-smuggling / routing-confusion toolbox. The schema
--               refuses them; a rule control naming them is ignored.
--   SAME_VALUE  content-type, authorization. Karna reads the FIRST value
--               (kong.request.get_header) while a backend may read the last or
--               join them: two different Content-Types mean Karna parses the
--               body one way and the backend another (an inspection bypass);
--               two different Authorization values mean the WAF and the backend
--               may disagree on who the caller is. These are admitted only when
--               every copy is byte-identical.
--
-- Pure Lua: no kong / ngx globals, so ka-unittest/duplicate_header_allow.lua
-- requires it directly.

local type         = type
local ipairs       = ipairs
local tostring     = tostring
local string_lower = string.lower
local string_find  = string.find

local _M = {}

_M.NEVER = {
    ["content-length"]    = true,
    ["transfer-encoding"] = true,
    ["host"]              = true,
}

_M.SAME_VALUE = {
    ["content-type"]  = true,
    ["authorization"] = true,
}

-- Schema custom_validator for one header name: an RFC 9110 token, and not a
-- NEVER name.
_M.validate_header_name = function(name)
    if type(name) ~= "string" or name == "" then
        return nil, "header name must be a non-empty string"
    end
    if not string_find(name, "^[%w!#%$%%&'%*%+%-%.%^_`|~]+$") then
        return nil, "invalid header name '" .. name .. "'"
    end
    local lname = string_lower(name)
    if _M.NEVER[lname] then
        return nil, "'" .. lname .. "' can never be allowed more than once"
            .. " (request smuggling / routing confusion)"
    end
    return true
end

-- True when every value of a repeated header is the same string.
_M.values_identical = function(values)
    if type(values) ~= "table" then return true end
    local first = values[1]
    for i = 2, #values do
        if values[i] ~= first then return false end
    end
    return true
end

-- Source that admits a repeated header, or nil.
--   name        lowercase header name
--   values      the array of its values, as kong.request.get_headers returns it
--   conf_list   plugin_conf.request_headers_duplicate_allowed (any case)
--   override    the matching compiled overrides entry, or nil (its `headers`
--               is a lowercase set, see ka_arg_limits.compile)
--   rule_allow  rule_controls.duplicate_headers_allowed: name -> rule id
-- The returned string names the source for the audit log.
_M.allowed_by = function(name, values, conf_list, override, rule_allow)
    if _M.NEVER[name] then return nil end
    if _M.SAME_VALUE[name] and not _M.values_identical(values) then return nil end
    if type(conf_list) == "table" then
        for _, h in ipairs(conf_list) do
            if type(h) == "string" and string_lower(h) == name then
                return "request_headers_duplicate_allowed"
            end
        end
    end
    if type(override) == "table" and type(override.headers) == "table"
       and override.headers[name] then
        return "request_headers_duplicate_allowed_overrides " .. tostring(override.path_rx)
    end
    if type(rule_allow) == "table" and rule_allow[name] ~= nil then
        return "rule " .. tostring(rule_allow[name])
    end
    return nil
end

return _M
