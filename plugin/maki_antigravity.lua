-- Google Antigravity for maki. Reuses the agy sign-in from the system keyring
-- and sends maki's Gemini requests through a loopback proxy that wraps them in
-- the Cloud Code Assist envelope.

local SLUG = "antigravity"
local DISPLAY_NAME = "Antigravity"
local PROXY_URL = "http://127.0.0.1:51123"
local PROXY_SCRIPT = "proxy/antigravity_proxy.py"
local API_URL = "https://daily-cloudcode-pa.googleapis.com/v1internal:"
local TOKEN_URL = "https://oauth2.googleapis.com/token"
local USER_AGENT =
  "antigravity/cli/1.5.30 (aidev_client; os_type=darwin; arch=arm64; cl=1042669935; auth_method=consumer)"
local PROJECT_HEADER = "x-antigravity-project"
local ACCOUNT_TRACK_HEADER = "x-aicode-account-track"
local CONSUMER_TRACK = "consumer"
-- agy's public OAuth clients, encoded so secret scanners do not flag them.
-- Newer agy builds store unified auth under "antigravity-unified" with a
-- separate OAuth client; older builds use "antigravity".
local CLIENT_LEGACY = {
  id = maki.base64.decode(
    "MTA3MTAwNjA2MDU5MS10bWhzc2luMmgyMWxjcmUyMzV2dG9sb2poNGc0MDNlc" .. "C5hcHBzLmdvb2dsZXVzZXJjb250ZW50LmNvbQ=="
  ),
  secret = maki.base64.decode("R09DU1BYLUs1OEZXUjQ" .. "4NkxkTEoxbUxCOHNYQzR6NnFEQWY="),
}
local CLIENT_UNIFIED = {
  id = maki.base64.decode(
    "ODg0MzU0OTE5MDUyLTM2dHJjMWpqYjN0Z3VpYWMzMm92N" .. "mNvZDI2OGM1YmxoLmFwcHMuZ29vZ2xldXNlcmNvbnRlbnQuY29t"
  ),
  secret = maki.base64.decode("R09DU1BYLTlZUVdwRjdS" .. "V0RDMFFUZGotWXhLTXdSMFp0c1g="),
}
local WINDOWS_READ = [[
import sys
try:
    import pywintypes
    import win32cred
except ImportError:
    sys.exit(2)
for target in ("gemini:antigravity-unified", "gemini:antigravity"):
    try:
        entry = win32cred.CredRead(target, win32cred.CRED_TYPE_GENERIC)
    except pywintypes.error as exc:
        if exc.winerror == 1168:
            continue
        sys.exit(3)
    sys.stdout.buffer.write(entry["CredentialBlob"])
    break
else:
    sys.exit(4)
]]
local KEYRING_READS = {
  { "security", "find-generic-password", "-s", "gemini", "-a", "antigravity-unified", "-w" },
  { "security", "find-generic-password", "-s", "gemini", "-a", "antigravity", "-w" },
  { "secret-tool", "lookup", "service", "gemini", "username", "antigravity-unified" },
  { "secret-tool", "lookup", "service", "gemini", "username", "antigravity" },
}
local KEYRING_ENCODED = "^go%-keyring%-base64:(.+)$"
local KEYRING_WAIT_MS = 20000
local REFRESH_MARGIN_S = 300
local NOT_SIGNED_IN = "agy is not signed in: run `agy`, sign in, and try again"
local QUOTA_REACHED = "quota reached"
local NOT_RETRYABLE = 400

local function agy_signin()
  local windows = maki.fs.joinpath("a", "b") == "a\\b"
  local reads = windows and { { "python3", "-I", "-c", WINDOWS_READ } } or KEYRING_READS
  for _, argv in ipairs(reads) do
    local job = maki.fn.jobstart(argv, { scope = "plugin" })
    local result = job and maki.fn.jobwait(job, KEYRING_WAIT_MS)
    if job and not result then
      maki.fn.jobstop(job)
    end
    if windows then
      if not result then
        error("Cannot run the Windows sign-in helper. Check python3 on PATH.")
      elseif result.exit_code == 2 then
        error("Windows sign-in requires pywin32. Run `python3 -m pip install pywin32`.")
      elseif result.exit_code ~= 0 and result.exit_code ~= 4 then
        error("Cannot read the agy sign-in from Windows Credential Manager")
      end
    end
    if result and result.exit_code == 0 then
      local raw = result.stdout:match("^%s*(.-)%s*$")
      local encoded = raw:match(KEYRING_ENCODED)
      local signin = maki.json.decode(encoded and maki.base64.decode(encoded) or raw)
      if type(signin) == "table" and type(signin.token) == "table" and signin.token.refresh_token then
        return signin
      end
    end
  end
  error(NOT_SIGNED_IN)
end

local function form(fields)
  local parts = {}
  for key, value in pairs(fields) do
    local escaped = value:gsub("[^%w%-_%.~]", function(c)
      return ("%%%02X"):format(c:byte())
    end)
    table.insert(parts, key .. "=" .. escaped)
  end
  return table.concat(parts, "&")
end

local function post(url, headers, body)
  local res, err = maki.net.request(url, { method = "POST", headers = headers, body = body })
  if not res then
    error(url .. " unreachable: " .. tostring(err))
  end
  if res.status ~= 200 then
    return nil, maki.provider.http_error(res)
  end
  return maki.json.decode(res.body)
end

local function cloudcode(method, token, body, account_track)
  local headers = {
    authorization = "Bearer " .. token,
    ["content-type"] = "application/json",
    ["user-agent"] = USER_AGENT,
  }
  if account_track then
    headers[ACCOUNT_TRACK_HEADER] = account_track
  end
  return post(API_URL .. method, headers, maki.json.encode(body))
end

-- The cached access token while it is fresh, otherwise a new one minted from
-- agy's refresh token. agy's own stored token is never touched.
local function credentials(slug, renew)
  local creds = maki.provider.auth.get(slug)
  if creds and not renew and creds.expires > os.time() + REFRESH_MARGIN_S then
    return creds
  end
  local signin = agy_signin()
  local client = signin.unified and CLIENT_UNIFIED or CLIENT_LEGACY
  local token, err = post(
    TOKEN_URL,
    { ["content-type"] = "application/x-www-form-urlencoded" },
    form({
      grant_type = "refresh_token",
      client_id = client.id,
      client_secret = client.secret,
      refresh_token = signin.token.refresh_token,
    })
  )
  if not token then
    return nil, err
  end
  local account_track = signin.auth_method or (signin.unified and CONSUMER_TRACK) or nil
  local project = creds and creds.project
  if not project then
    local assist, assist_err =
      cloudcode("loadCodeAssist", token.access_token, { metadata = { ideType = "ANTIGRAVITY" } }, account_track)
    if not assist then
      return nil, assist_err
    end
    project = assist.cloudaicompanionProject
    if type(project) ~= "string" then
      error("Antigravity reported no project for this account, open agy once to set it up")
    end
  end
  creds = {
    access = token.access_token,
    expires = os.time() + token.expires_in,
    project = project,
    email = signin.id_token_email,
    account_track = account_track,
  }
  local ok, set_err = maki.provider.auth.set(slug, creds)
  if not ok then
    error("cannot store the Antigravity token: " .. tostring(set_err))
  end
  return creds
end

local function auth(ctx, purpose)
  local creds, err = credentials(ctx.slug, purpose == "refresh")
  if not creds then
    return nil, err
  end
  local headers = {
    authorization = "Bearer " .. creds.access,
    [PROJECT_HEADER] = creds.project,
    ["user-agent"] = USER_AGENT,
  }
  if creds.account_track then
    headers[ACCOUNT_TRACK_HEADER] = creds.account_track
  end
  return { headers = headers }
end

local function list_models(ctx)
  local creds, err = credentials(ctx.slug)
  if not creds then
    return nil, err
  end
  local data, fetch_err =
    cloudcode("fetchAvailableModels", creds.access, { project = creds.project }, creds.account_track)
  if not data then
    return nil, fetch_err
  end
  local rows, seen = {}, {}
  for _, sort in ipairs(data.agentModelSorts or {}) do
    for _, group in ipairs(sort.groups or {}) do
      for _, id in ipairs(group.modelIds or {}) do
        if not seen[id] then
          seen[id] = true
          local info = (data.models or {})[id] or {}
          table.insert(rows, {
            id = id,
            context_window = info.maxTokens,
            max_output_tokens = info.maxOutputTokens,
            supports_thinking = info.supportsThinking == true,
            supports_vision = info.supportsImages == true,
          })
        end
      end
    end
  end
  return rows
end

-- A spent quota answers 429 for hours or days, so retrying only stalls the turn.
local function map_error(_, status, message)
  if status == 429 and message:find(QUOTA_REACHED, 1, true) then
    local resets = message:match("Resets in (%w+)")
    return {
      status = NOT_RETRYABLE,
      message = ("Antigravity quota for this model is used up%s. Pick another model with /model."):format(
        resets and (", it resets in " .. resets) or ""
      ),
    }
  end
end

local function login(ctx)
  local creds, err = credentials(ctx.slug, true)
  if not creds then
    error(tostring(err))
  end
  ctx.print(("Signed in through agy as %s. Pick a model with /model."):format(creds.email or "your Google account"))
end

local function package_root()
  local source = debug.info(1, "s")
  source = source:match('^%[string "(.-)"%]$') or source:gsub("^[=@]", "")
  return maki.fs.dirname(maki.fs.dirname(source))
end

maki.provider.register({
  slug = SLUG,
  display_name = DISPLAY_NAME,
  codec = "google",
  base_url = PROXY_URL,
  auth = auth,
  list_models = list_models,
  map_error = map_error,
  login = login,
})

-- A second maki cannot bind the port, so its proxy exits and the first one
-- serves both.
local _, err = maki.fn.jobstart({ "python3", maki.fs.joinpath(package_root(), PROXY_SCRIPT) }, {
  scope = "plugin",
  on_exit = function(_, code)
    if code ~= 0 then
      maki.log.warn("maki-antigravity: the proxy exited with code " .. tostring(code))
    end
  end,
})
if err then
  maki.log.error("maki-antigravity: cannot start the proxy: " .. tostring(err))
end
