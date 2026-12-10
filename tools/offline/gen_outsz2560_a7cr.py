#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Derived work: GPL-3.0-only + NOTICE; credit Arcane Lantern <https://github.com/ArcaneLantern> and the NOTICE contributors.
"""Generate / verify the A7CR outsz2560 candidate design from the local firmware image.

Offline only: reads analysis/a7cr_tar/cpapp-b.bin, emulates the constructor 0x4B7570 in Unicorn and
compares the resulting 3840x2160 class-3 entry with the candidate design's old bytes and guards.

Design structure and the semantic slot follow ArcaneLantern/a7cii-open-gate-test outsz2560_c2_v1
(GPL-3.0-only, Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>); the A7CR
addresses and values are derived here (this repo's work, GPL-3.0-only + NOTICE).
"""
import json
import os
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import arm_const as A

ROOT = Path(__file__).resolve().parents[2]
IMG = Path(os.environ.get("A7CR_CPAPP", ROOT / "analysis/a7cr_tar/cpapp-b.bin"))
DESIGN = ROOT / "designs/outsz2560_a7cr_candidate_v1.json"
BASE, RET = 0x00108000, 0x02400000
FN, SIZE = 0x004B7570, 0x600
IMAGE_END = 0x012474A0


def fill_table(struct_base):
    img = IMG.read_bytes()
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x00100000, 0x02500000)
    uc.mem_write(BASE, img)

    def on_code(u, addr, sz, _):
        if addr == RET:
            u.emu_stop()
        elif not (FN <= addr < FN + SIZE):
            u.reg_write(A.UC_ARM_REG_R0, 0)
            u.reg_write(A.UC_ARM_REG_PC, u.reg_read(A.UC_ARM_REG_LR))

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.reg_write(A.UC_ARM_REG_SP, 0x02300000)
    uc.reg_write(A.UC_ARM_REG_LR, RET | 1)
    uc.emu_start(FN | 1, RET, count=200000)
    return bytes(uc.mem_read(struct_base, 0x140))


def main():
    d = json.loads(DESIGN.read_text())
    site = d["sites"][0]
    addr = int(site["ram_address"], 16)
    old = site["old"]
    guard_bases = [int(g["ram_address"], 16) for g in d["guards"]]
    base, off = min(guard_bases), None
    # struct base = guard1 - 0x90 (both guards sit in the same 26-entry table)
    struct_base = int(d["guards"][0]["ram_address"], 16) - 0x90
    table = fill_table(struct_base)
    got_old = table[addr - struct_base:addr - struct_base + 4].hex()
    ok = got_old == old
    print(f"struct base 0x{struct_base:08x}; site 0x{addr:08x}: emulated {got_old} vs design old {old} -> {'OK' if ok else 'MISMATCH'}")
    for g in d["guards"]:
        ga = int(g["ram_address"], 16)
        got = table[ga - struct_base:ga - struct_base + len(g["bytes"]) // 2].hex()
        print(f"  guard 0x{ga:08x}: emulated {got} vs design {g['bytes']} -> {'OK' if got == g['bytes'] else 'MISMATCH'}")
    w, h = struct.unpack_from("<HH", bytes.fromhex(site["new"]), 0)
    print(f"  new entry decodes to {w}x{h}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
