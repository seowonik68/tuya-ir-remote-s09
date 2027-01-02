"""Send AC signals one by one, 30 s apart: on, close top/middle/bottom, wind-free off, off."""
import json, sys, time
from pathlib import Path
from tinytuya.Contrib import IRRemoteControlDevice
from ir_ac import encode

ROOT = Path(__file__).resolve().parent.parent
d = json.loads((ROOT / "tuyadevices.json").read_text(encoding="utf-8-sig"))[0]
S = ("wind", 24, "auto")
STEPS = [("on", encode(True, *S, full=True)), ("top", encode(True, *S, panel="top")),
         ("middle", encode(True, *S, panel="middle")), ("bottom", encode(True, *S, panel="bottom")),
         ("windfree off", encode(True, *S)), ("off", encode(False, *S, full=True))]

def send(name, code, at):
    for attempt in range(3):  # only the connection is retried, a signal goes out once
        ir = IRRemoteControlDevice(d["id"], d["ip"], d["local_key"], version=3.5, persist=True, control_type=1)
        ir.set_socketTimeout(2)
        st = ir.status()
        if st and "dps" in st: break
        ir.close()
    else:
        print(time.strftime("%H:%M:%S"), "NOT CONNECTED, not sent:", name, flush=True)
        return False
    time.sleep(max(0, at - time.time()))
    ir.send_button(code)
    print(time.strftime("%H:%M:%S"), "sent:", name, flush=True)
    ir.receive()
    ir.close()
    return True

start = time.time() + float(sys.argv[1])
print("start at", time.strftime("%H:%M:%S", time.localtime(start)), flush=True)
for i, (name, code) in enumerate(STEPS):
    time.sleep(max(0, start + 30 * i - 8 - time.time()))
    if not send(name, code, start + 30 * i):
        if i: send("off (after failure)", STEPS[-1][1], time.time())
        sys.exit(1)
