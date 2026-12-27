-- Loaded only for bearer mechanisms. Never log the token or database credentials.
local auth = dovecot.auth
local json = require "cjson.safe"

local function check_profile(token, user)
  local url = os.getenv("OAUTH_PROFILE_URL") or ("https://" .. os.getenv("MAILCOW_HOSTNAME") .. "/oauth/profile")
  local http = dovecot.http.client {
    request_timeout_msecs = 10000,
    no_auto_redirect = true,
    max_attempts = 1
  }
  local req = http:request { method = "GET", url = url }
  req:add_header("Authorization", "Bearer " .. token)
  local res = req:submit()
  local status = res:status()
  if status == 401 or status == 403 then return false end
  if status ~= 200 then return nil end

  local profile = json.decode(res:payload())
  if type(profile) ~= "table" then return nil end
  return profile.success == true and type(profile.email) == "string" and profile.email:lower() == user
end

local function allowed_clients()
  -- An explicitly empty or invalid list must not fall back to the legacy ID.
  local ids = os.getenv("OAUTH_CLIENT_IDS")
  if not ids then
    local id = os.getenv("OAUTH_CLIENT_ID")
    if not id or not id:match("^%x+$") then return nil end
    return { [id:lower()] = true }
  end

  local clients = {}
  for id in (ids .. ","):gmatch("([^,]*),") do
    if not id:match("^%x+$") then return nil end
    clients[id:lower()] = true
  end
  return clients
end

local function check_access(token, clients, service, user)
  -- Reuse Mailcow's generated credentials without exporting DBPASS to child processes.
  local file = io.open("/etc/dovecot/sql/dovecot-dict-sql-userdb.conf", "r")
  if not file then return nil end
  local config = file:read("*a")
  file:close()
  local db, username, password = config:match('dbname=(%S+) user=(%S+) password=([^\n]*)"')
  if not db then return nil end

  -- LuaSQL uses the mounted MariaDB Unix socket for localhost.
  local env = require("luasql.mysql").mysql()
  local conn = env:connect(db, username, password, "localhost")
  if not conn then
    env:close()
    return nil
  end

  -- Only a validated hex token and a whitelisted protocol are interpolated.
  local cursor = conn:execute(([[
    SELECT m.username, t.client_id
      FROM oauth_access_tokens t
      JOIN oauth_clients c ON c.client_id = t.client_id
      JOIN mailbox m ON m.username = t.user_id
      JOIN domain d ON d.domain = m.domain
     WHERE t.access_token = '%s' AND BINARY t.access_token = '%s'
       AND t.scope = 'profile' AND t.expires > NOW()
       AND m.active = 1 AND d.active = 1 AND m.kind NOT REGEXP 'location|thing|group'
       AND COALESCE(JSON_VALUE(m.attributes, '$.shared'), '0') <> '1'
       AND JSON_VALUE(m.attributes, '$.%s_access') = '1'
  ]]):format(token, token, service))
  local mailbox, client_id
  if cursor then
    mailbox, client_id = cursor:fetch()
    cursor:close()
  end
  conn:close()
  env:close()
  if not cursor then return nil end
  return client_id ~= nil and clients[client_id:lower()] == true and mailbox:lower() == user
end

function auth_password_verify(request, token)
  local clients = allowed_clients()
  if not clients then
    return auth.PASSDB_RESULT_INTERNAL_FAILURE, "Missing or invalid OAuth client IDs"
  end
  local service = request.service
  if (service ~= "imap" and service ~= "smtp") or type(token) ~= "string"
    or #token ~= 40 or not token:match("^%x+$") then
    return auth.PASSDB_RESULT_PASSWORD_MISMATCH, "Invalid OAuth credentials"
  end

  local user = request.user:lower()
  local allowed = check_access(token, clients, service, user)
  if allowed then allowed = check_profile(token, user) end
  if allowed == nil then
    return auth.PASSDB_RESULT_INTERNAL_FAILURE, "OAuth backend unavailable"
  end
  if not allowed then
    return auth.PASSDB_RESULT_PASSWORD_MISMATCH, "OAuth access denied"
  end
  return auth.PASSDB_RESULT_OK, ""
end

function auth_passdb_lookup(request)
  return dovecot.auth.PASSDB_RESULT_USER_UNKNOWN, ""
end
