-- Samsung wind-free stand air conditioner over IR. Every signal carries the complete
-- state (mode, temperature, fan, wind-free), so the shown state is what was last sent.
local capabilities = require "st.capabilities"
local log = require "log"

local ac = { PANELS = "monthdream41487.acPanels" }
local SUMMARY = "monthdream41487.climateSummary" -- text shown on the app card

local MODES = { auto = 0, cool = 1, dry = 2, wind = 3 }
local FANS = { auto = 0, medium = 4, high = 5, turbo = 7 }
local FAN_IN_AUTO_MODE = 6 -- the auto mode has its own fan value
local PANELS = { top = 1, middle = 2, bottom = 3 }
local MIN, MAX = 16, 30

---------------------------------------------------------------- signal
local function ones(x)
  local n = 0
  while x > 0 do n, x = n + (x & 1), x >> 1 end
  return n
end

local function checksum(s)
  local c = ones(s[1]) + ones(s[2] & 15) + ones(s[3] >> 4)
  for i = 4, 7 do c = c + ones(s[i]) end
  c = c ~ 0xFF
  s[2], s[3] = (c & 15) << 4 | s[2] & 15, s[3] & 0xF0 | c >> 4
  return s
end

local function base64(data)
  local set = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  local out = {}
  for i = 1, #data, 3 do
    local a, b, c = data:byte(i, i + 2)
    local n = a << 16 | (b or 0) << 8 | (c or 0)
    for k = 0, 3 do
      local v = (n >> (18 - 6 * k)) & 63
      out[#out + 1] = (k == 2 and not b or k == 3 and not c) and "=" or set:sub(v + 1, v + 1)
    end
  end
  return table.concat(out)
end

-- s: { power, mode, temp, fan, windfree }. full: the longer form used for power on/off.
-- panel: moves that one panel (closes it when open, opens it when closed).
function ac.code(s, full, panel)
  local p = s.power and 0xF0 or 0xC0
  local fan = s.mode == "auto" and FAN_IN_AUTO_MODE or FANS[s.fan]
  local sections = { { 2, 2, 0, 0, 0, 0, p | (PANELS[panel] or 0) << 2 } }
  if full then sections[2] = { 1, 2, 0, 0, 0, 0, 0 } end
  sections[#sections + 1] = { 1, 2, 0, s.windfree and 0x0A or 0, (s.temp - 16) << 4,
                              MODES[s.mode] << 4 | fan << 1 | 1, p }
  local t = { 514, 17687 }
  for _, section in ipairs(sections) do
    t[#t + 1] = 2987; t[#t + 1] = 8927
    for _, byte in ipairs(checksum(section)) do
      for i = 0, 7 do
        t[#t + 1] = 514
        t[#t + 1] = (byte >> i & 1) == 1 and 1477 or 465
      end
    end
    t[#t + 1] = 514; t[#t + 1] = 2987
  end
  t[#t] = 64464
  for i, v in ipairs(t) do t[i] = string.pack("<I2", v) end
  return base64(table.concat(t))
end

---------------------------------------------------------------- state
local DEFAULT = { power = false, mode = "cool", temp = 24, fan = "auto", windfree = false,
                  top = false, middle = false, bottom = false } -- panels: true = open

local function get(device)
  local saved, s = device:get_field("ac") or {}, {}
  for k, v in pairs(DEFAULT) do
    if saved[k] ~= nil then s[k] = saved[k] else s[k] = v end
  end
  return s
end

local function set_panels(s, open) s.top, s.middle, s.bottom = open, open, open end

-- Card text: power and the room temperature measured by the S09 (in 0.1 C).
function ac.show_card(device, temperature)
  if temperature then device:set_field("room", temperature) else temperature = device:get_field("room") end
  local text = get(device).power and "켜짐" or "꺼짐"
  if temperature then text = string.format("%s · %.1f°C", text, temperature / 10) end
  local ok, err = pcall(function() device:emit_event(capabilities[SUMMARY].summary({ value = text })) end)
  if not ok then log.warn("AC: card text not updated: " .. tostring(err)) end
end

-- state_change: repeated values must reach the app too, to end its "waiting" display.
function ac.show(device)
  local s, again = get(device), { state_change = true }
  device:emit_event(capabilities.switch.switch({ value = s.power and "on" or "off" }, again))
  device:emit_event(capabilities.airConditionerMode.airConditionerMode({ value = s.mode }, again))
  device:emit_event(capabilities.airConditionerFanMode.fanMode({ value = s.fan }, again))
  device:emit_event(capabilities.thermostatCoolingSetpoint.coolingSetpoint({ value = s.temp, unit = "C" }, again))
  ac.show_card(device)
  local ok, err = pcall(function()
    local panels = capabilities[ac.PANELS]
    for name in pairs(PANELS) do
      device:emit_event(panels[name]({ value = s[name] and "open" or "closed" }, again))
    end
    device:emit_event(panels.windFree({ value = s.windfree and "on" or "off" }, again))
    device:emit_event(panels.openAll({ value = "active" }, again))
  end)
  if not ok then log.warn("AC: panel state not updated: " .. tostring(err)) end
end

function ac.init(device)
  device:emit_event(capabilities.airConditionerMode.supportedAcModes({ "auto", "cool", "dry", "wind" }))
  device:emit_event(capabilities.airConditionerFanMode.supportedAcFanModes({ "auto", "medium", "high", "turbo" }))
  ac.show(device)
end

-- Sends the state and keeps it only when the S09 accepted it.
local function apply(device, send, s, full, panel)
  if send(device, ac.code(s, full, panel), "AC") then device:set_field("ac", s, { persist = true }) end
  ac.show(device)
end

function ac.power(device, send, on)
  local s = get(device)
  s.power, s.windfree = on, false
  set_panels(s, on) -- all three open at power on
  apply(device, send, s, true)
end

-- key: mode, temp or fan. While off it is only remembered and sent at the next power on.
function ac.set(device, send, key, value)
  local s = get(device)
  if key == "temp" then
    value = tonumber(value)
    if not value then return ac.show(device) end
    if value > 45 then value = (value - 32) * 5 / 9 end -- Fahrenheit from the app
    value = math.max(MIN, math.min(MAX, math.floor(value + 0.5)))
  elseif not (key == "mode" and MODES or FANS)[value] then
    log.warn("AC: unsupported " .. key .. " " .. tostring(value))
    return ac.show(device)
  end
  s[key] = value
  if not s.power then
    device:set_field("ac", s, { persist = true })
    return ac.show(device)
  end
  -- This signal is the same as "wind-free off", which opens closed panels.
  if not s.windfree then set_panels(s, true) end
  apply(device, send, s)
end

ac.ACTIONS = { "topOpen", "topClose", "middleOpen", "middleClose", "bottomOpen", "bottomClose",
               "windFreeOn", "windFreeOff", "openAll" }

function ac.action(device, send, action)
  local s = get(device)
  if not s.power then return ac.show(device) end
  if action == "windFreeOn" then
    s.windfree = true
    set_panels(s, false)
    return apply(device, send, s)
  elseif action == "windFreeOff" or action == "openAll" then
    s.windfree = false
    set_panels(s, true)
    return apply(device, send, s)
  end
  local panel, verb = tostring(action):match("^(%l+)(%u%l+)$")
  local open = verb == "Open"
  -- The panel signal is a toggle: skip it when the panel is already there.
  if not PANELS[panel] or s.windfree or s[panel] == open then return ac.show(device) end
  s[panel] = open
  apply(device, send, s, false, panel)
end

return ac
