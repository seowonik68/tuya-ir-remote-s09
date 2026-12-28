-- Tuya local protocol 3.5 client (TCP 6668, 6699 frames, AES-GCM session).
local socket = require "cosock.socket"
local json = require "dkjson"
local crypto = require "tuya.crypto"

local PORT = 6668
local PREFIX, FOOTER = "\x00\x00\x66\x99", "\x00\x00\x99\x66"
local CMD = { NEG_START = 0x03, NEG_RESP = 0x04, NEG_FINISH = 0x05, CONTROL_NEW = 0x0d, DP_QUERY_NEW = 0x10 }
local MAX_LENGTH = 16384 -- sanity limit for one frame
local MAX_FRAMES = 10    -- unrelated frames tolerated while waiting for a reply

math.randomseed(math.floor(socket.gettime() * 1000))

local function random_bytes(n)
  local t = {}
  for i = 1, n do t[i] = string.char(math.random(0, 255)) end
  return table.concat(t)
end

local Session = {}
Session.__index = Session

function Session:send(cmd, payload)
  self.seq = self.seq + 1
  local iv = random_bytes(12)
  local header = string.pack(">I2I4I4I4", 0, self.seq, cmd, 12 + #payload + 16)
  local ciphertext, tag = crypto.gcm_encrypt(self.key, iv, payload, header)
  local ok, err = self.sock:send(PREFIX .. header .. iv .. ciphertext .. tag .. FOOTER)
  if not ok then return nil, "send failed: " .. tostring(err) end
  return true
end

-- returns cmd, payload (return code removed), return code; or nil, err
function Session:receive()
  local head, err = self.sock:receive(18)
  if not head then return nil, "receive failed: " .. tostring(err) end
  if head:sub(1, 4) ~= PREFIX then return nil, "unexpected frame (not protocol 3.5)" end
  local _, _, cmd, length = string.unpack(">I2I4I4I4", head, 5)
  if length < 28 or length > MAX_LENGTH then return nil, "invalid frame length" end
  local body
  body, err = self.sock:receive(length + 4)
  if not body then return nil, "receive failed: " .. tostring(err) end
  if body:sub(-4) ~= FOOTER then return nil, "invalid frame footer" end
  local plain = crypto.gcm_decrypt(self.key, body:sub(1, 12), body:sub(13, length - 16),
    body:sub(length - 15, length), head:sub(5))
  if not plain then return nil, "authentication failed (check local key)" end
  local retcode = 0
  -- Device frames start with a 4-byte return code; JSON and "3.5" never start with NUL.
  if cmd == CMD.NEG_RESP then
    if #plain == 52 then plain = plain:sub(5) end
  elseif #plain >= 4 and plain:byte(1) == 0 then
    retcode = string.unpack(">I4", plain)
    plain = plain:sub(5)
  end
  return cmd, plain, retcode
end

function Session:negotiate()
  local local_key, client_nonce = self.key, random_bytes(16)
  local ok, err = self:send(CMD.NEG_START, client_nonce)
  if not ok then return nil, err end
  local cmd, payload = self:receive()
  if not cmd then return nil, "handshake: " .. payload end
  if cmd ~= CMD.NEG_RESP or #payload ~= 48 then return nil, "handshake: unexpected reply" end
  local device_nonce = payload:sub(1, 16)
  if not crypto.equal(payload:sub(17), crypto.hmac_sha256(local_key, client_nonce)) then
    return nil, "handshake: authentication failed (check local key)"
  end
  ok, err = self:send(CMD.NEG_FINISH, crypto.hmac_sha256(local_key, device_nonce))
  if not ok then return nil, err end
  self.key = crypto.gcm_encrypt(local_key, client_nonce:sub(1, 12), crypto.xor(client_nonce, device_nonce))
  return true
end

-- returns the dps table or nil, err
function Session:query()
  local ok, err = self:send(CMD.DP_QUERY_NEW, "{}")
  if not ok then return nil, err end
  for _ = 1, MAX_FRAMES do
    local cmd, payload = self:receive()
    if not cmd then return nil, payload end
    if payload:sub(1, 3) == "3.5" then payload = payload:sub(16) end
    local data = json.decode(payload)
    if type(data) == "table" then
      local dps = data.dps or (type(data.data) == "table" and data.data.dps)
      if type(dps) == "table" then return dps end
    end
  end
  return nil, "no status in reply"
end

-- Sets one string DP. Returns true once the device acknowledged it, or nil, err.
function Session:control(dp, value)
  local escaped = value:gsub('[\\"]', "\\%0")
  local payload = string.format('{"protocol":5,"t":%d,"data":{"dps":{"%s":"%s"}}}', os.time(), dp, escaped)
  local ok, err = self:send(CMD.CONTROL_NEW, "3.5" .. string.rep("\0", 12) .. payload)
  if not ok then return nil, err end
  for _ = 1, MAX_FRAMES do
    local cmd, reply, retcode = self:receive()
    if not cmd then return nil, "no acknowledgement: " .. reply end
    if cmd == CMD.CONTROL_NEW then
      if retcode ~= 0 then return nil, "command rejected: " .. retcode end
      return true
    end
  end
  return nil, "no acknowledgement"
end

-- Transmits a learned IR code (base64).
function Session:send_ir(code)
  return self:control("201", '{"control":"send_ir","type":0,"head":"","key1":"1' .. code .. '"}')
end

function Session:close()
  self.sock:close()
end

local client = {}

-- returns an authenticated session or nil, err
function client.connect(ip, local_key, timeout)
  local sock, err = socket.tcp()
  if not sock then return nil, "socket failed: " .. tostring(err) end
  sock:settimeout(timeout or 5)
  local ok
  ok, err = sock:connect(ip, PORT)
  if not ok then
    sock:close()
    return nil, "connect failed: " .. tostring(err)
  end
  local session = setmetatable({ sock = sock, key = local_key, seq = 0 }, Session)
  ok, err = session:negotiate()
  if not ok then
    session:close()
    return nil, err
  end
  return session
end

-- one-shot status read: returns dps table or nil, err
function client.read_status(ip, local_key, timeout)
  local session, err = client.connect(ip, local_key, timeout)
  if not session then return nil, err end
  local dps
  dps, err = session:query()
  session:close()
  return dps, err
end

-- Sends one learned IR code: returns true or nil, err.
-- Only the connection is retried: repeating a sent toggle code would undo it.
function client.send_ir(ip, local_key, code, timeout)
  local session, err = client.connect(ip, local_key, timeout)
  if not session then session, err = client.connect(ip, local_key, timeout) end
  if not session then return nil, err end
  local ok
  ok, err = session:send_ir(code)
  session:close()
  return ok, err
end

return client
