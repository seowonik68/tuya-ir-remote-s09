-- Pure Lua 5.3 crypto needed by Tuya local protocol 3.5:
-- AES-128-GCM (96-bit IV) and HMAC-SHA256.
local crypto = {}

local char, byte, rep, pack, unpack = string.char, string.byte, string.rep, string.pack, string.unpack

---------------------------------------------------------------- AES-128
local SBOX = {}
do
  local function rotl8(x, n) return ((x << n) | (x >> (8 - n))) & 0xff end
  local p, q = 1, 1
  repeat
    p = (p ~ (p << 1) ~ ((p & 0x80) ~= 0 and 0x11b or 0)) & 0xff
    q = q ~ (q << 1)
    q = q ~ (q << 2)
    q = (q ~ (q << 4)) & 0xff
    if q & 0x80 ~= 0 then q = q ~ 0x09 end
    SBOX[p] = q ~ rotl8(q, 1) ~ rotl8(q, 2) ~ rotl8(q, 3) ~ rotl8(q, 4) ~ 0x63
  until p == 1
  SBOX[0] = 0x63
end

local function xtime(x)
  x = x << 1
  if x > 0xff then x = x ~ 0x11b end
  return x
end

local function expand_key(key)
  assert(#key == 16, "AES-128 key must be 16 bytes")
  local w = { byte(key, 1, 16) }
  local rcon = 1
  for i = 17, 176, 4 do
    local a, b, c, d = w[i - 4], w[i - 3], w[i - 2], w[i - 1]
    if (i - 1) % 16 == 0 then
      a, b, c, d = SBOX[b] ~ rcon, SBOX[c], SBOX[d], SBOX[a]
      rcon = xtime(rcon)
    end
    w[i], w[i + 1], w[i + 2], w[i + 3] = w[i - 16] ~ a, w[i - 15] ~ b, w[i - 14] ~ c, w[i - 13] ~ d
  end
  return w
end

local function encrypt_block(w, block)
  local s = { byte(block, 1, 16) }
  for i = 1, 16 do s[i] = s[i] ~ w[i] end
  for round = 1, 10 do
    local t = {}
    -- SubBytes + ShiftRows
    for col = 0, 3 do
      for row = 0, 3 do
        t[col * 4 + row + 1] = SBOX[s[((col + row) % 4) * 4 + row + 1]]
      end
    end
    if round < 10 then -- MixColumns
      for c = 1, 13, 4 do
        local a, b, d, e = t[c], t[c + 1], t[c + 2], t[c + 3]
        local all = a ~ b ~ d ~ e
        t[c] = a ~ all ~ xtime(a ~ b)
        t[c + 1] = b ~ all ~ xtime(b ~ d)
        t[c + 2] = d ~ all ~ xtime(d ~ e)
        t[c + 3] = e ~ all ~ xtime(e ~ a)
      end
    end
    for i = 1, 16 do t[i] = t[i] ~ w[round * 16 + i] end
    s = t
  end
  return char(table.unpack(s))
end

---------------------------------------------------------------- GCM
local function gf_mul(xh, xl, hh, hl)
  local zh, zl = 0, 0
  for i = 0, 127 do
    local bit = i < 64 and (xh >> (63 - i)) & 1 or (xl >> (127 - i)) & 1
    if bit == 1 then zh, zl = zh ~ hh, zl ~ hl end
    local lsb = hl & 1
    hl = (hl >> 1) | (hh << 63)
    hh = hh >> 1
    if lsb == 1 then hh = hh ~ 0xE100000000000000 end
  end
  return zh, zl
end

local function pad16(s) return s .. rep("\0", -#s % 16) end

local function xor_bytes(a, b)
  local out = {}
  for i = 1, #a do out[i] = char(byte(a, i) ~ byte(b, i)) end
  return table.concat(out)
end
crypto.xor = xor_bytes

local function gcm_ctr(w, iv, data)
  local out, counter = {}, 2
  for i = 1, #data, 16 do
    out[#out + 1] = xor_bytes(data:sub(i, i + 15), encrypt_block(w, iv .. pack(">I4", counter)))
    counter = counter + 1
  end
  return table.concat(out)
end

local function gcm_tag(w, iv, aad, ciphertext)
  local hh, hl = unpack(">i8i8", encrypt_block(w, rep("\0", 16)))
  local data = pad16(aad) .. pad16(ciphertext) .. pack(">I8I8", #aad * 8, #ciphertext * 8)
  local yh, yl = 0, 0
  for i = 1, #data, 16 do
    local bh, bl = unpack(">i8i8", data, i)
    yh, yl = gf_mul(yh ~ bh, yl ~ bl, hh, hl)
  end
  return xor_bytes(pack(">i8i8", yh, yl), encrypt_block(w, iv .. "\0\0\0\1"))
end

function crypto.equal(a, b)
  if #a ~= #b then return false end
  local diff = 0
  for i = 1, #a do diff = diff | (byte(a, i) ~ byte(b, i)) end
  return diff == 0
end

-- returns ciphertext, tag
function crypto.gcm_encrypt(key, iv, plaintext, aad)
  assert(#iv == 12, "GCM IV must be 12 bytes")
  local w = expand_key(key)
  local ciphertext = gcm_ctr(w, iv, plaintext)
  return ciphertext, gcm_tag(w, iv, aad or "", ciphertext)
end

-- returns plaintext, or nil when authentication fails
function crypto.gcm_decrypt(key, iv, ciphertext, tag, aad)
  assert(#iv == 12, "GCM IV must be 12 bytes")
  local w = expand_key(key)
  if not crypto.equal(tag, gcm_tag(w, iv, aad or "", ciphertext)) then return nil end
  return gcm_ctr(w, iv, ciphertext)
end

---------------------------------------------------------------- SHA-256
local K = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

local function rotr(x, n) return ((x >> n) | (x << (32 - n))) & 0xffffffff end

function crypto.sha256(msg)
  local h = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }
  local data = msg .. "\x80" .. rep("\0", (55 - #msg) % 64) .. pack(">I8", #msg * 8)
  for chunk = 1, #data, 64 do
    local w = { unpack(">" .. rep("I4", 16), data, chunk) }
    for i = 17, 64 do
      local x, y = w[i - 15], w[i - 2]
      local s0 = rotr(x, 7) ~ rotr(x, 18) ~ (x >> 3)
      local s1 = rotr(y, 17) ~ rotr(y, 19) ~ (y >> 10)
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff
    end
    local a, b, c, d, e, f, g, hh = table.unpack(h)
    for i = 1, 64 do
      local s1 = rotr(e, 6) ~ rotr(e, 11) ~ rotr(e, 25)
      local t1 = hh + s1 + ((e & f) ~ (~e & g)) + K[i] + w[i]
      local s0 = rotr(a, 2) ~ rotr(a, 13) ~ rotr(a, 22)
      local t2 = s0 + ((a & b) ~ (a & c) ~ (b & c))
      hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xffffffff, c, b, a, (t1 + t2) & 0xffffffff
    end
    local v = { a, b, c, d, e, f, g, hh }
    for i = 1, 8 do h[i] = (h[i] + v[i]) & 0xffffffff end
  end
  return pack(">" .. rep("I4", 8), table.unpack(h))
end

function crypto.hmac_sha256(key, msg)
  if #key > 64 then key = crypto.sha256(key) end
  key = key .. rep("\0", 64 - #key)
  return crypto.sha256(xor_bytes(key, rep("\x5c", 64)) .. crypto.sha256(xor_bytes(key, rep("\x36", 64)) .. msg))
end

return crypto
