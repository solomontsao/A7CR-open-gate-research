#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Derived work: GPL-3.0-only + NOTICE; credit Arcane Lantern <https://github.com/ArcaneLantern> and the NOTICE contributors.
# Compare drive-parameter records: stock vs a design's file patches (adapted emu_drvparam;
# upstream tool by Arcane Lantern GPL-3.0-only, A7CR constants derived this session). Offline only.
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("emu_drvparam_a7cr", HERE / "emu_drvparam_a7cr.py")
emu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(emu)

BASE = 0x108000
IMAGES = emu.IMAGES


def design_patches(design_path, check_image=None):
    d = json.loads(Path(design_path).read_text())
    items = d.get("patches") or d.get("sites") or []
    out, checked = [], 0
    img = IMAGES[check_image].read_bytes() if check_image else None
    for p in items:
        if not (p.get("old") and p.get("new")):
            continue
        if p.get("va"):
            va = int(p["va"], 16)
        elif p.get("file_off"):
            va = int(p["file_off"], 16) + BASE
        elif p.get("file"):
            va = int(p["file"], 16) + BASE
        elif p.get("addr"):
            va = int(p["addr"], 16)          # upstream designs: addr is a VA
        else:
            continue
        old = bytes.fromhex(p["old"]); new = bytes.fromhex(p["new"])
        if img is not None:
            got = img[va - BASE: va - BASE + len(old)]
            if got != old:
                print(f"  WARNING: old mismatch at {va:#x}: image {got.hex()} vs design {old.hex()}", file=sys.stderr)
            else:
                checked += 1
        out.append((va, new))
    return out, checked


def records_for(build, design_path=None, modes=None):
    p = design_patches(design_path, build)[0] if design_path else []
    recs, log = emu.records(build, p)
    if modes:
        recs = {m: v for m, v in recs.items() if m in modes}
    return recs, log


def diff_record(a_hex, b_hex):
    a, b = bytes.fromhex(a_hex), bytes.fromhex(b_hex)
    return [(i, a[i], b[i]) for i in range(min(len(a), len(b))) if a[i] != b[i]]


if __name__ == "__main__":
    build = sys.argv[1]
    design = sys.argv[2] if len(sys.argv) > 2 else None
    mode = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x8C0
    stock, _ = records_for(build, None, [mode])
    so = stock[mode][1].hex()
    if design:
        new, _ = records_for(build, design, [mode])
        no = new[mode][1].hex()
        diffs = diff_record(so, no)
        print(f"{build} mode {mode:#x}: record {len(so)//2} B, {len(diffs)} differing bytes")
        for off, a, b in diffs:
            print(f"  +0x{off:03x}: {a:02x} -> {b:02x}")
    else:
        print(f"{build} mode {mode:#x}: {so}")
