"""PC tests for the S09 Edge driver, run on an embedded Lua 5.3.
  python tests/test_driver.py          crypto, simulated device, driver logic
  python tests/test_driver.py --live   the same plus one status read from the real S09
"""
import hashlib, hmac, json, os, struct, sys, time
from pathlib import Path
import socket as pysocket
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lupa.lua53 import LuaRuntime

ROOT = Path(__file__).resolve().parent.parent
L1 = "latin-1"
KEY = b"'<&k$y0123456789"   # starts with a special character, like the real key
assert len(KEY) == 16

class FakeS09:
    """Protocol 3.5 device; crypto comes from Python, independent of the Lua code."""
    def __init__(self, key=KEY, mode="ok"):
        self.key, self.mode, self.out, self.session = key, mode, b"", None
        self.controls = []
    def frame(self, key, cmd, plain):
        iv = os.urandom(12)
        hdr = struct.pack(">HIII", 0, 77, cmd, 28 + len(plain))
        ct = AESGCM(key).encrypt(iv, plain, hdr)
        if self.mode == "tamper" and cmd == 0x10:
            ct = bytes([ct[0] ^ 1]) + ct[1:]
        return b"\0\0\x66\x99" + hdr + iv + ct + b"\0\0\x99\x66"
    def send(self, data):
        assert data[:4] == b"\0\0\x66\x99" and data[-4:] == b"\0\0\x99\x66"
        hdr, iv, body = data[4:18], data[18:30], data[30:-4]
        _, _, cmd, length = struct.unpack(">HIII", hdr)
        assert length == len(data) - 22
        try:
            plain = AESGCM(self.session or self.key).decrypt(iv, body, hdr)
        except Exception:
            return  # real devices stay silent on a wrong key
        if cmd == 3:
            self.cn, self.dn = plain, os.urandom(16)
            mac = hmac.new(self.key, plain, hashlib.sha256).digest()
            self.out += self.frame(self.key, 4, b"\0\0\0\0" + self.dn + mac)
        elif cmd == 5:
            assert plain == hmac.new(self.key, self.dn, hashlib.sha256).digest()
            x = bytes(a ^ b for a, b in zip(self.cn, self.dn))
            self.session = AESGCM(self.key).encrypt(self.cn[:12], x, None)[:16]
        elif cmd == 0x0d:
            assert plain[:15] == b"3.5" + bytes(12)
            self.controls.append(json.loads(plain[15:]))
            self.out += self.frame(self.session, 8, b'\0\0\0\0{"dps":{"101":1}}')
            if self.mode != "no-ack":
                self.out += self.frame(self.session, 0x0d, b"\0\0\0\1" if self.mode == "reject" else bytes(4))
        elif cmd == 0x10:
            hdr35 = b"3.5" + bytes(12)
            self.out += self.frame(self.session, 9, b"\0\0\0\0")
            self.out += self.frame(self.session, 8, b"\0\0\0\0" + hdr35 + b'{"protocol":4,"t":1}')
            self.out += self.frame(self.session, 0x10, b'\0\0\0\0{"dps":{"101":-15,"102":61}}')
    def recv(self, n):
        if len(self.out) < n: return None, "timeout"
        r, self.out = self.out[:n], self.out[n:]
        return r, None

class RealSocket:
    def __init__(self, ip): self.s = pysocket.create_connection((ip, 6668), 5)
    def send(self, data): self.s.sendall(data)
    def recv(self, n):
        buf = b""
        try:
            while len(buf) < n:
                part = self.s.recv(n - len(buf))
                if not part: return None, "closed"
                buf += part
        except OSError as e: return None, str(e)
        return buf, None

def runtime(open_socket):
    lua = LuaRuntime(encoding=L1, unpack_returned_tuples=True)
    lua.globals().package.path = str(ROOT / "driver/src").replace("\\", "/") + "/?.lua"
    state = {"open": 0}
    def tcp():
        box = {}
        def connect(_, ip, port):
            assert port == 6668
            c = open_socket(ip)
            if c is None: return None, "connection refused"
            box["c"] = c; return 1, None
        def send(_, d): box["c"].send(d.encode(L1)); return len(d), None
        def receive(_, n):
            r, e = box["c"].recv(n)
            return (r.decode(L1) if r is not None else None), e
        def close(_): state["open"] -= 1
        state["open"] += 1
        return lua.table_from({"connect": connect, "send": send, "receive": receive,
                               "close": close, "settimeout": lambda _, t: None})
    def decode(s):
        try: v = json.loads(s)
        except ValueError: return None
        conv = lambda x: lua.table_from({k: conv(i) for k, i in x.items()}) if isinstance(x, dict) else x
        return conv(v)
    loaded = lua.globals().package.loaded
    loaded["cosock.socket"] = lua.table_from({"tcp": tcp, "gettime": time.time, "sleep": time.sleep})
    loaded["dkjson"] = lua.table_from({"decode": decode})
    return lua, state

def test_crypto():
    lua, _ = runtime(lambda ip: None)
    c = lua.require("tuya.crypto")
    c = c[0] if isinstance(c, tuple) else c
    s = lambda b: b.decode(L1)
    for n in list(range(0, 50)) + [55, 56, 63, 64, 65, 119, 120, 300]:
        key, iv, aad, data = os.urandom(16), os.urandom(12), os.urandom(n % 37), os.urandom(n)
        ct, tag = c.gcm_encrypt(s(key), s(iv), s(data), s(aad))
        assert (ct + tag).encode(L1) == AESGCM(key).encrypt(iv, data, aad), n
        assert c.gcm_decrypt(s(key), s(iv), ct, tag, s(aad)).encode(L1) == data
        bad = chr(ord(tag[0]) ^ 1) + tag[1:]
        assert c.gcm_decrypt(s(key), s(iv), ct, bad, s(aad)) is None
        assert c.sha256(s(data)).encode(L1) == hashlib.sha256(data).digest(), n
        assert c.hmac_sha256(s(data), s(aad)).encode(L1) == hmac.new(data, aad, hashlib.sha256).digest(), n

def read(open_socket, key=KEY, ip="192.0.2.1"):
    lua, state = runtime(open_socket)
    f = lua.eval('function(ip, key) local d, e = require("tuya.client").read_status(ip, key);'
                 ' return d and d["101"], d and d["102"], e end')
    r = f(ip, key.decode(L1))
    assert state["open"] == 0, "socket leaked"
    return r

def test_client():
    assert read(lambda ip: FakeS09()) == (-15, 61, None)
    for sock, text in ((lambda ip: FakeS09(key=b"another-key-0000"), "timeout"),
                       (lambda ip: FakeS09(mode="tamper"), "authentication failed"),
                       (lambda ip: None, "refused")):
        t, h, err = read(sock)
        assert t is None and text in err, err

ST_STUBS = r'''
events, status, created, timers, delayed, logs = {}, nil, {}, {}, {}, {}
local function cap(id, attr)
  return { ID = id, commands = { refresh = { NAME = "refresh" } },
           [attr] = function(v) return { attr = attr, value = v } end }
end
active = {}
local function active_event(b) return function(v, o)
  assert(v.value == "active" and o.state_change); return { active = b } end end
package.loaded["st.capabilities"] = {
  ["monthdream41487.fanButtons"] = { speed = active_event("speed"), swing = active_event("swing"),
    mode = active_event("mode"), timer = active_event("timer"), sync = active_event("sync") },
  temperatureMeasurement = cap("temperatureMeasurement", "temperature"),
  relativeHumidityMeasurement = cap("relativeHumidityMeasurement", "humidity"),
  refresh = cap("refresh", "_"),
  ["monthdream41487.climateSummary"] = cap("monthdream41487.climateSummary", "summary"),
  switch = { ID = "switch", commands = { on = { NAME = "on" }, off = { NAME = "off" } },
    switch = { on = function() return "on" end, off = function() return "off" end } },
}
local function logger(_, m) logs[#logs + 1] = tostring(m or _) end
package.loaded["log"] = { info = logger, warn = logger, error = logger }
devices = {}
package.loaded["st.driver"] = setmetatable({}, { __call = function(_, name, t)
  t.run = function() end
  t.get_devices = function() return devices end
  t.try_create_device = function(_, m) 
    created[#created + 1] = m
    if m.type == "LAN" then devices[1] = device else devices[2] = fan end
    return true
  end
  drv = t
  return t
end })
local fields = {}
device = {
  preferences = { pollMinutes = 5 },
  get_field = function(_, k) return fields[k] end,
  set_field = function(_, k, v) fields[k] = v end,
  online = function() status = "online" end,
  offline = function() status = "offline" end,
  emit_event = function(_, e) events[#events + 1] = e end,
  thread = {
    call_on_schedule = function(_, s, f) local t = { s = s, f = f }; timers[t] = true; return t end,
    cancel_timer = function(_, t) timers[t] = nil end,
    call_with_delay = function(_, s, f) delayed[#delayed + 1] = f end,
  },
}
local fan_fields = {}
fan_shown = {}
fan = {
  parent_assigned_child_key = "fan",
  get_parent_device = function() return device end,
  get_field = function(_, k) return fan_fields[k] end,
  set_field = function(_, k, v) fan_fields[k] = v end,
  online = function() fan_status = "online" end,
  offline = function() fan_status = "offline" end,
  emit_event = function(_, e)
    if type(e) == "table" then active[#active + 1] = e.active else fan_shown[#fan_shown + 1] = e end
  end,
}
function fan_switch(c) drv.capability_handlers.switch[c](drv, fan, { component = "main" }); return fan_shown[#fan_shown] end
function fan_tap(c) drv.capability_handlers["monthdream41487.fanButtons"][c](drv, fan, { component = "main", args = {} }) end
function fan_push(c) drv.capability_handlers["monthdream41487.fanButtons"].press(drv, fan, { component = "main", args = { button = c } }); return fan_shown[#fan_shown] end
function run_delayed() local d = delayed; delayed = {}; for _, f in ipairs(d) do f() end end
function timer_info() local n, s = 0; for t in pairs(timers) do n, s = n + 1, t.s end; return n, s end
function refresh() drv.capability_handlers.refresh.refresh(drv, device, {}) end
'''

def test_driver_logic():
    link = {"dev": lambda ip: FakeS09()}
    lua, _ = runtime(lambda ip: link["dev"](ip))
    g = lua.globals()
    lua.execute(ST_STUBS)
    lua.execute((ROOT / "driver/src/init.lua").read_bytes().decode(L1))
    lua.execute("drv.discovery(drv); drv.discovery(drv)")
    assert len(g.created) == 1 and g.created[1].profile == "s09-main"
    lua.execute("drv.lifecycle_handlers.init(drv, device); run_delayed()")
    assert len(g.events) == 0 and g.status is None          # no settings yet: only a warning
    g.device.preferences.deviceIp = "192.0.2.1"
    g.device.preferences.localKey = KEY.decode(L1)
    g.device.preferences.pollMinutes = 2
    lua.execute("drv.lifecycle_handlers.infoChanged(drv, device, nil,"
                " { old_st_store = { preferences = { pollMinutes = 5 } } }); run_delayed()")
    assert g.timer_info() == (1, 120)                       # old timer replaced
    assert g.status == "online"
    assert g.events[1].value.value == -1.5 and g.events[1].value.unit == "C"
    assert g.events[2].value == 61
    assert g.events[3].value.value.encode(L1).decode() == "-1.5°C · 61%"
    link["dev"] = lambda ip: None
    g.refresh(); g.refresh(); assert g.status == "online"
    g.refresh(); assert g.status == "offline"
    link["dev"] = lambda ip: FakeS09()
    g.refresh(); assert g.status == "online" and len(g.events) == 6
    lua.execute('package.loaded["st.capabilities"]["monthdream41487.climateSummary"] = nil')
    g.refresh(); assert g.status == "online" and len(g.events) == 8  # card text is optional
    assert not any(KEY.decode(L1) in l for l in g.logs.values()), "local key leaked to log"

def test_fan():
    codes = json.loads((ROOT / "ir_codes.json").read_text(encoding="utf-8"))
    sent, link = [], {"mode": "ok"}
    def dev(ip):
        if link["mode"] == "down": return None
        d = FakeS09(mode=link["mode"]); d.controls = sent; return d
    lua, state = runtime(dev)
    g = lua.globals()
    lua.execute(ST_STUBS)
    lua.execute((ROOT / "driver/src/init.lua").read_bytes().decode(L1))
    g.device.preferences.deviceIp, g.device.preferences.localKey = "192.0.2.1", KEY.decode(L1)
    lua.execute("devices[1] = device; device.id = 'parent-id'; drv.lifecycle_handlers.init(drv, device); run_delayed()")
    assert len(g.created) == 1 and g.created[1].type == "EDGE_CHILD"
    assert g.created[1].parent_device_id == "parent-id" and g.created[1].profile == "s09-fan"
    lua.execute("drv.lifecycle_handlers.init(drv, device); run_delayed(); drv.lifecycle_handlers.init(drv, fan)")
    assert len(g.created) == 1 and g.fan_shown[1] == "off"  # no duplicate fan
    assert list(g.active.values()) == ["speed", "swing", "mode", "timer", "sync"]
    def last(button):
        # the message must match what tinytuya sends (that one turned the real fan on)
        from tinytuya.Contrib import IRRemoteControlDevice
        seen = {}
        ir = IRRemoteControlDevice("x" * 22, "192.0.2.1", KEY.decode(), version=3.5, control_type=1)
        ir._send_receive = lambda p, **k: seen.update(json.loads(p.payload))
        ir.send_button(codes["fan_" + button]["base64"])
        ours = dict(sent[-1]); ours.pop("t"); seen.pop("t")
        inner = lambda m: json.loads(m["data"]["dps"].pop("201"))
        ours = json.loads(json.dumps(ours))
        assert inner(ours) == inner(seen) and ours == seen, (ours, seen)
    assert g.fan_switch("on") == "on" and len(sent) == 1; last("power")
    assert g.fan_switch("on") == "on" and len(sent) == 1    # already on: no toggle
    assert g.fan_switch("off") == "off" and len(sent) == 2; last("power")
    for n, b in enumerate(("speed", "swing", "mode", "timer"), 3):
        (g.fan_tap if n % 2 else g.fan_push)(b); assert len(sent) == n; last(b)
        assert len(g.active) == n + 3 and g.active[n + 3] == b
    g.fan_push("power"); g.fan_push("unknown"); assert len(sent) == 6  # only panel buttons
    assert g.fan_push("sync") == "on" and len(sent) == 6    # display only
    for mode in ("down", "reject", "no-ack"):
        link["mode"] = mode
        assert g.fan_switch("off") == "on", mode            # failed: keep the shown state
    assert len(sent) == 8                                   # sent codes are never repeated
    assert state["open"] == 0

def test_live():
    d = json.loads((ROOT / "tuyadevices.json").read_text(encoding="utf-8-sig"))[0]
    t0 = time.time()
    t, h, err = read(RealSocket, d["local_key"].encode(), d["ip"])
    assert err is None, err
    lua, _ = runtime(RealSocket)   # harmless command: leaves learning mode, emits no IR
    ack = lua.eval('function(ip, key) local s = assert(require("tuya.client").connect(ip, key));'
                   ' local ok, e = s:control("201", [[{"control":"study_exit"}]]); s:close(); return ok, e end')
    r = ack(d["ip"], d["local_key"])
    print("  REAL S09 acknowledgement:", r)
    assert r is True or r[0] is True, r
    print(f"  REAL S09: {t / 10} C, {h} %  ({time.time() - t0:.2f} s)")

tests = [test_crypto, test_client, test_driver_logic, test_fan] + ([test_live] if "--live" in sys.argv else [])
failed = 0
for t in tests:
    try: t(); print("PASS", t.__name__)
    except Exception as e:
        failed += 1; print("FAIL", t.__name__, type(e).__name__, e)
sys.exit(bool(failed))
