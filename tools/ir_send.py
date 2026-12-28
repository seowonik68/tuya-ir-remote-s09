"""Send one learned IR button through the S09. Usage: ir_send.py <button_name>"""
import json, sys, time
from pathlib import Path
from tinytuya.Contrib import IRRemoteControlDevice

ROOT = Path(__file__).resolve().parent.parent
name = sys.argv[1]
entry = json.loads((ROOT / "ir_codes.json").read_text(encoding="utf-8"))[name]
d = json.loads((ROOT / "tuyadevices.json").read_text(encoding="utf-8-sig"))[0]
ir = IRRemoteControlDevice(d["id"], d["ip"], d["local_key"], version=3.5,
                           persist=True, control_type=entry["control_type"])
ir.set_socketTimeout(2)
st = ir.status()
print("connected:", bool(st and "dps" in st), st if st and "Error" in st else "")
if not (st and "dps" in st):
    sys.exit("not connected, nothing sent")
ir.send_button(entry["base64"])
print(time.strftime("%H:%M:%S"), "SENT once:", name)
for _ in range(2):
    r = ir.receive()
    if r:
        print("reply:", json.dumps({k: r[k] for k in ("dps", "Error", "Err") if k in r})[:200])
ir.close()
