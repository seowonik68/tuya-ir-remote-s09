-- Tuya S09 Wi-Fi IR remote: temperature, humidity and IR appliances over the
-- local network. Each appliance is a child device of the S09.
local capabilities = require "st.capabilities"
local Driver = require "st.driver"
local socket = require "cosock.socket"
local log = require "log"
local client = require "tuya.client"
local fan_codes = require "fan_codes"
local ac = require "ac"

local PROFILE = "s09-main"
local FAN, AC = "fan", "ac" -- child keys
local FAN_BUTTONS = "monthdream41487.fanButtons" -- coloured button rows of the fan
local BUTTONS = { "speed", "swing", "mode", "timer", "sync" }
local SUMMARY = "monthdream41487.climateSummary" -- text shown on the app card
local DP_TEMPERATURE, DP_HUMIDITY = "101", "102" -- temperature is in 0.1 C
local MAX_FAILURES = 3 -- consecutive failed reads before the device is shown offline

local function settings(device)
  local ip = (device.preferences.deviceIp or ""):match("^%s*(%d+%.%d+%.%d+%.%d+)%s*$")
  local key = device.preferences.localKey or ""
  if not ip or #key ~= 16 then return nil end
  return ip, key
end

-- One connection to the S09 at a time; fn returns result, err.
local busy = false
local function exclusive(fn, ...)
  local deadline = socket.gettime() + 15
  while busy do
    if socket.gettime() > deadline then return nil, "S09 is busy" end
    socket.sleep(0.1)
  end
  busy = true
  local called, result, err = pcall(fn, ...)
  busy = false
  if not called then return nil, result end
  return result, err
end

local function find_child(driver, key)
  for _, d in ipairs(driver:get_devices()) do
    if d.parent_assigned_child_key == key then return d end
  end
end

local function set_online(driver, device, online)
  for _, d in pairs({ device, find_child(driver, FAN), find_child(driver, AC) }) do
    if online then d:online() else d:offline() end
  end
end

-- The app card shows a single value, so both readings are combined into one text.
local function show_summary(device, temperature, humidity)
  local ok, err = pcall(function()
    device:emit_event(capabilities[SUMMARY].summary({
      value = string.format("%.1f°C · %d%%", temperature / 10, math.floor(humidity + 0.5)),
    }))
  end)
  if not ok then log.warn("S09: card text not updated: " .. tostring(err)) end
end

local function poll(driver, device)
  local ip, key = settings(device)
  if not ip then
    log.warn("S09: enter the IP address and the 16-character local key in the device settings")
    return
  end
  local dps, err = exclusive(client.read_status, ip, key)
  if not dps then
    local failures = (device:get_field("failures") or 0) + 1
    device:set_field("failures", failures)
    log.error(string.format("S09: read failed (%d): %s", failures, tostring(err)))
    if failures >= MAX_FAILURES then set_online(driver, device, false) end
    return
  end

  device:set_field("failures", 0)
  set_online(driver, device, true)
  local temperature, humidity = tonumber(dps[DP_TEMPERATURE]), tonumber(dps[DP_HUMIDITY])
  log.info(string.format("S09: temperature=%s humidity=%s", tostring(temperature), tostring(humidity)))
  if temperature then
    device:emit_event(capabilities.temperatureMeasurement.temperature({ value = temperature / 10, unit = "C" }))
  end
  if humidity then
    device:emit_event(capabilities.relativeHumidityMeasurement.humidity(
      math.max(0, math.min(100, math.floor(humidity + 0.5)))))
  end
  local air_conditioner = find_child(driver, AC)
  if temperature and air_conditioner then ac.show_card(air_conditioner, temperature) end
  if temperature and humidity then show_summary(device, temperature, humidity) end
end

local function start_polling(driver, device)
  local timer = device:get_field("timer")
  if timer then device.thread:cancel_timer(timer) end
  local minutes = tonumber(device.preferences.pollMinutes) or 5
  device:set_field("timer", device.thread:call_on_schedule(minutes * 60, function() poll(driver, device) end, "S09 poll"))
  device.thread:call_with_delay(1, function() poll(driver, device) end, "S09 first poll")
end

local CHILDREN = {
  { key = FAN, pref = "useFan", label = "선풍기", profile = "s09-fan", name = "S09 Fan" },
  { key = AC, pref = "useAc", label = "에어컨 (IR)", profile = "s09-ac", name = "S09 Air Conditioner" },
}

local function ensure_children(driver, device)
  for _, c in ipairs(CHILDREN) do
    if device.preferences[c.pref] ~= false and not find_child(driver, c.key) then
      log.info("S09: adding " .. c.name)
      driver:try_create_device({
        type = "EDGE_CHILD",
        label = c.label,
        profile = c.profile,
        parent_device_id = device.id,
        parent_assigned_child_key = c.key,
        vendor_provided_label = c.name,
      })
    end
  end
end

-- Sends one IR code through the S09 that the child belongs to; true when accepted.
local function send_code(child, code, what)
  local ip, key = settings(child:get_parent_device())
  if not ip then
    log.warn(what .. ": the S09 has no IP address or local key yet")
    return false
  end
  local ok, err = exclusive(client.send_ir, ip, key, code)
  if ok then log.info(what .. ": sent") else log.error(what .. ": failed: " .. tostring(err)) end
  return ok
end

---------------------------------------------------------------- fan
-- The remote has one power toggle and IR has no feedback, so the shown state is
-- the last one we caused. It is kept across hub restarts.
local function show_power(fan, on)
  fan:set_field("power", on, { persist = true })
  fan:emit_event(on and capabilities.switch.switch.on() or capabilities.switch.switch.off())
end

local function press(fan, button)
  return send_code(fan, fan_codes[button], "Fan " .. button)
end

local function set_power(fan, on)
  local current = fan:get_field("power") == true
  -- Already in that state: sending the toggle would do the opposite.
  if current ~= on and press(fan, "power") then current = on end
  show_power(fan, current)
end

-- A button row always rests at "active" (shown in colour). Reporting it again after a
-- press tells the app that the press is finished.
local function show_active(fan, button)
  local ok, err = pcall(function()
    fan:emit_event(capabilities[FAN_BUTTONS][button]({ value = "active" }, { state_change = true }))
  end)
  if not ok then log.warn("Fan: button state not updated: " .. tostring(err)) end
end

local function press_button(fan, button)
  if button == "sync" then
    show_power(fan, not fan:get_field("power"))
  elseif button ~= "power" and fan_codes[button] then
    press(fan, button)
  else
    return
  end
  show_active(fan, button)
end

---------------------------------------------------------------- lifecycle
local function device_init(driver, device)
  if device.parent_assigned_child_key == AC then
    device:online()
    return ac.init(device)
  elseif device.parent_assigned_child_key then
    device:online()
    show_power(device, device:get_field("power") == true)
    for _, button in ipairs(BUTTONS) do show_active(device, button) end
    return
  end
  start_polling(driver, device)
  -- Delayed so that existing children are loaded first after a restart.
  device.thread:call_with_delay(5, function() ensure_children(driver, device) end, "S09 add children")
end

local function device_info_changed(driver, device, _, args)
  if device.parent_assigned_child_key then return end
  local old = args.old_st_store.preferences or {}
  local new = device.preferences
  if old.deviceIp ~= new.deviceIp or old.localKey ~= new.localKey or old.pollMinutes ~= new.pollMinutes then
    device:set_field("failures", 0)
    start_polling(driver, device)
  end
  if old.useFan ~= new.useFan or old.useAc ~= new.useAc then ensure_children(driver, device) end
end

-- "Scan nearby" creates the S09 once; its address and key are then entered in the settings.
local function discovery(driver)
  if #driver:get_devices() > 0 then return end
  assert(driver:try_create_device({
    type = "LAN",
    device_network_id = "tuya-ir-remote-s09",
    label = "S09",
    profile = PROFILE,
    manufacturer = "Tuya",
    model = "S09",
    vendor_provided_label = "Tuya S09 IR Remote",
  }))
end

-- One command per button row, plus press(button) for routines.
local button_handlers = {
  press = function(_, fan, command) press_button(fan, command.args.button) end,
}
for _, button in ipairs(BUTTONS) do
  button_handlers[button] = function(_, fan) press_button(fan, button) end
end

local ac_handlers = {
  press = function(_, device, command) ac.action(device, send_code, command.args.button) end,
}
for _, action in ipairs(ac.ACTIONS) do
  ac_handlers[action] = function(_, device) ac.action(device, send_code, action) end
end

local function switch_handler(on)
  return function(_, device)
    if device.parent_assigned_child_key == AC then ac.power(device, send_code, on) else set_power(device, on) end
  end
end

local function ac_setter(key, argument)
  return function(_, device, command) ac.set(device, send_code, key, command.args[argument]) end
end

local driver = Driver("tuya-ir-remote-s09", {
  discovery = discovery,
  lifecycle_handlers = { init = device_init, infoChanged = device_info_changed },
  supported_capabilities = {
    capabilities.temperatureMeasurement,
    capabilities.relativeHumidityMeasurement,
    capabilities.refresh,
    capabilities.switch,
    capabilities.airConditionerMode,
    capabilities.airConditionerFanMode,
    capabilities.thermostatCoolingSetpoint,
  },
  capability_handlers = {
    [capabilities.refresh.ID] = {
      [capabilities.refresh.commands.refresh.NAME] = poll,
    },
    [capabilities.switch.ID] = {
      [capabilities.switch.commands.on.NAME] = switch_handler(true),
      [capabilities.switch.commands.off.NAME] = switch_handler(false),
    },
    [FAN_BUTTONS] = button_handlers,
    [ac.PANELS] = ac_handlers,
    [capabilities.airConditionerMode.ID] = {
      [capabilities.airConditionerMode.commands.setAirConditionerMode.NAME] = ac_setter("mode", "mode"),
    },
    [capabilities.airConditionerFanMode.ID] = {
      [capabilities.airConditionerFanMode.commands.setFanMode.NAME] = ac_setter("fan", "fanMode"),
    },
    [capabilities.thermostatCoolingSetpoint.ID] = {
      [capabilities.thermostatCoolingSetpoint.commands.setCoolingSetpoint.NAME] = ac_setter("temp", "setpoint"),
    },
  },
})

driver:run()
