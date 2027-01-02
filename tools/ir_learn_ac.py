"""Record several air conditioner button presses in a row.
Usage: ir_learn_ac.py <output.json> <count> <seconds>"""
import json, sys, time
from pathlib import Path
from tinytuya.Contrib import IRRemoteControlDevice as IR
from ir_ac import _checksum

ROOT = Path(__file__).resolve().parent.parent
out, count, limit = ROOT / sys.argv[1], int(sys.argv[2]), int(sys.argv[3])

def sections(p):
    res = []
    for mark, gap in zip(p[::2], p[1::2]):
        if mark > 2000: res.append([])
        elif res and len(res[-1]) < 56: res[-1].append(int(gap > 1000))
    return [[sum(b << j for j, b in enumerate(s[k:k + 8])) for k in range(0, len(s), 8)] for s in res]

def say(*a): print(time.strftime("%H:%M:%S"), *a, flush=True)

d = json.loads((ROOT / "tuyadevices.json").read_text(encoding="utf-8-sig"))[0]
ir = IR(d["id"], d["ip"], d["local_key"], version=3.5, persist=True, control_type=1)
ir.set_socketTimeout(2)
found, armed, end = [], 0, time.time() + limit
try:
    while time.time() < end and len(found) < count:
        if time.time() - armed > 25:
            ir.study_end(); ir.study_start()
            if not armed: say("READY")
            armed = time.time()
        r = ir.receive()
        if not r: continue
        if "dps" not in r:
            armed = 1; time.sleep(1); continue
        code = r["dps"].get("202")
        if not code: continue
        secs = sections(IR.base64_to_pulses(code))
        ok = bool(secs) and all(len(s) == 7 and s == _checksum(s) for s in secs)
        found.append({"base64": code, "ok": ok})
        out.write_text(json.dumps(found, indent=1), encoding="utf-8")
        say(f"#{len(found)}", "OK " if ok else "BAD", " | ".join(" ".join(f"{b:02X}" for b in s) for s in secs))
        armed = 1  # learning stops after each code: start it again
finally:
    ir.study_end(); ir.close()
say("DONE", len(found))
