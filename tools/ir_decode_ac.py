"""Show a learned Samsung AC code as bytes. Usage: ir_decode_ac.py <name> [...]"""
import json, sys
from pathlib import Path
from tinytuya.Contrib import IRRemoteControlDevice as IR

codes = json.loads((Path(__file__).resolve().parent.parent / "ir_codes.json").read_text(encoding="utf-8"))
for name in sys.argv[1:]:
    p = IR.base64_to_pulses(codes[name]["base64"])
    print(f"{name}: {len(p)} pulses, first {p[:6]}, gaps > 2 ms: {[(i, g) for i, g in enumerate(p) if i % 2 and g > 2000]}")
    section, sections = "", []
    for mark, gap in zip(p[::2], p[1::2]):
        if mark > 2000:                     # section header
            if section: sections.append(section)
            section = ""
        elif mark < 1000 and gap < 2000:    # data bit: long gap = 1
            section += "1" if gap > 1000 else "0"
    if section: sections.append(section)
    for s in sections:                      # least significant bit first
        data = [int(s[i:i + 8][::-1], 2) for i in range(0, len(s), 8)]
        print(f"  {len(s)} bits:", " ".join(f"{b:02X}" for b in data))
