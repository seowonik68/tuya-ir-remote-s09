"""Build Samsung air conditioner IR signals (protocol as in IRremoteESP8266's ir_Samsung)."""
from tinytuya.Contrib import IRRemoteControlDevice as IR

MODES = {"auto": 0, "cool": 1, "dry": 2, "wind": 3}
PANELS = {None: 0, "top": 1, "middle": 2, "bottom": 3}  # toggles one round panel
WINDFREE = 0x0A
FANS = {"auto": 0, "low": 2, "medium": 4, "high": 5, "turbo": 7}

def _checksum(s):
    ones = lambda x: bin(x).count("1")
    c = (ones(s[0]) + ones(s[1] & 15) + ones(s[2] >> 4) + sum(map(ones, s[3:]))) ^ 0xFF
    return [s[0], (c & 15) << 4 | s[1] & 15, s[2] & 0xF0 | c >> 4, *s[3:]]

def build(power, mode, temp, fan, full=False, windfree=False, panel=None):
    """Sections of 7 bytes. full=True is the longer form the remote uses for power on/off."""
    assert 16 <= temp <= 30
    p = 0xF0 if power else 0xC0
    out = [[0x02, 0x02, 0, 0, 0, 0, p | PANELS[panel] << 2]]
    if full: out.append([0x01, 0x02, 0, 0, 0, 0, 0])
    out.append([0x01, 0x02, 0, WINDFREE if windfree else 0, (temp - 16) << 4, MODES[mode] << 4 | FANS[fan] << 1 | 1, p])
    return [_checksum(s) for s in out]

def pulses(sections):
    out = [514, 17687]
    for s in sections:
        out += [2987, 8927]
        for byte in s:
            for i in range(8): out += [514, 1477 if byte >> i & 1 else 465]
        out += [514, 2987]
    out[-1] = 64464
    return out

def encode(*args, **kwargs): return IR.pulses_to_base64(pulses(build(*args, **kwargs)))

