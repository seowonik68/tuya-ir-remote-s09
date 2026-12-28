"""Learn one IR button from the S09. Usage: ir_learn.py <button_name> [seconds]
Exits as soon as a code arrives. Codes are saved in ir_codes.json."""
import json, sys, time
from pathlib import Path
from tinytuya.Contrib import IRRemoteControlDevice

ROOT = Path(__file__).resolve().parent.parent
name = sys.argv[1]
limit = int(sys.argv[2]) if len(sys.argv) > 2 else 60
REARM = 25  # seconds between study-mode refreshes

def say(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)

d = json.loads((ROOT / "tuyadevices.json").read_text(encoding="utf-8-sig"))[0]
ir = IRRemoteControlDevice(d["id"], d["ip"], d["local_key"], version=3.5, persist=True, control_type=1)
ir.set_socketTimeout(2)

code = None
end = time.time() + limit
armed = 0
try:
    while time.time() < end and not code:
        if time.time() - armed > REARM:
            ir.study_end()
            ir.study_start()
            armed = time.time()
            say("ARMED")
        r = ir.receive()
        if not r:
            continue
        if "dps" not in r:
            say("unexpected:", {k: r[k] for k in ("Error", "Err") if k in r})
            armed = 0
            time.sleep(1)
            continue
        say("dps:", json.dumps(r["dps"])[:300])
        code = r["dps"].get("202") or r["dps"].get("2")
finally:
    ir.study_end()
    ir.close()

if not code:
    say("NO CODE")
    sys.exit(1)
pulses = ir.base64_to_pulses(code)
out = ROOT / "ir_codes.json"
codes = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
codes[name] = {"control_type": ir.control_type, "base64": code}
out.write_text(json.dumps(codes, indent=2, ensure_ascii=False), encoding="utf-8")
say("SAVED", name, "pulses:", len(pulses))
# Fan remote: long mark = 1, short mark = 0, frames separated by a gap > 5 ms
frames, bits = [], ""
for mark, gap in zip(pulses[::2], pulses[1::2]):
    bits += "1" if mark > 800 else "0"
    if gap > 5000:
        frames.append(bits)
        bits = ""
print("frames:", {f: frames.count(f) for f in frames})
