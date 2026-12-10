#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Derived work: GPL-3.0-only + NOTICE; credit Arcane Lantern <https://github.com/ArcaneLantern> and the NOTICE contributors.
# Build the A7CR sensor-layer candidate designs (test0/test5/L5) from
#  - the sensor candidates (tools/offline/data/sensor_candidates.json, ported from Arcane Lantern designs)
#  - the picture-record deltas (R5 -> A7CR applied in this session)
#  - the stored drive-parameter record deltas computed with the adapted emu_drvparam (A7CR constants derived this session)
# Offline only; nothing here is written to a camera.
import importlib.util
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
BASE = 0x108000
IMG = Path(os.environ.get("A7CR_CPAPP", ROOT / "analysis/a7cr_tar/cpapp-b.bin")).read_bytes()
REC_BASE = 0x25DBE2C      # records array base (from the A7CR constructor caller: movt r3,#0x25d / movw r3,#0xbe2c)
REC = 0x170
IDX = {0x880: 23, 0x8C0: 24}

spec = importlib.util.spec_from_file_location("emu", HERE / "emu_drvparam_a7cr.py")
emu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(emu)


def design_sites(name):
    d = json.loads((HERE / "data/designs_from_sensor" / (name + ".json")).read_text())
    out = []
    for p in d.get("sites") or d.get("patches") or []:
        if not (p.get("old") and p.get("new")):
            continue
        va = int(p["va"], 16) if p.get("va") else int(p["file"], 16) + BASE
        out.append({"va": va, "file": int(p["file"], 16) if p.get("file") else va - BASE,
                    "old": p["old"], "new": p["new"], "len": len(p["old"]) // 2})
    return out


def picture_record_patches(name):
    """Apply a picture-record delta (R5 offsets/values) to the A7CR stock record bytes; return per-byte patches."""
    d = json.loads((HERE / "data/designs_from_sensor" / (name + ".json")).read_text())
    patches, mism = [], []
    for site in d["sites"]:
        base_va = int(site["va"], 16)
        stock = IMG[base_va - BASE: base_va - BASE + site["len"]]
        for e in site["delta"]:
            off = int(e["off"], 16)
            new = int(e["new"], 16)
            old_r5 = int(e["old_r5"], 16)
            old = stock[off]
            if old != old_r5:
                mism.append((site["record"], hex(off), hex(old), hex(old_r5)))
            patches.append({"record": site["record"], "va": base_va + off, "file": base_va + off - BASE,
                            "old": f"{old:02x}", "new": f"{new:02x}"})
    return patches, mism


def emu_records(design_sites_list):
    patches = [(s["va"], bytes.fromhex(s["new"])) for s in design_sites_list]
    recs, log = emu.records("a7cr_201", patches)
    return {m: recs[m][1].hex() for m in recs}


def record_delta(stock_hex, design_hex):
    a, b = bytes.fromhex(stock_hex), bytes.fromhex(design_hex)
    return [(i, a[i], b[i]) for i in range(len(a)) if a[i] != b[i]]


def main():
    stock = emu_records([])
    out = {"camera": "Sony A7CR (ILCE-7CR) 2.01", "records_base": hex(REC_BASE), "record_size": REC,
           "mode_index": {hex(k): v for k, v in IDX.items()}, "designs": {}, "picture_record_mismatches": {}}

    specs = {
        "fhband_a7cr_candidate_v2": ("A7CR_test0_sensor_band", None),
        "ogbb_a7cr_candidate_v1": ("A7CR_test5_bottom_band", "A7CR_picture_records_ogbb"),
        "ogsq_a7cr_candidate_v1": ("A7CR_L5_sensor_open_gate", "A7CR_picture_records_ogsq"),
    }
    for out_name, (sensor_name, pic_name) in specs.items():
        sites = design_sites(sensor_name)
        pic, mism = (picture_record_patches(pic_name) if pic_name else ([], []))
        design = emu_records(sites)          # picture records do not enter the drive-parameter calculator
        recs = {}
        for mid, idx in IDX.items():
            sd = record_delta(stock[mid], design[mid])
            recs[hex(mid)] = {
                "index": idx, "address": hex(REC_BASE + idx * REC),
                "stock_record": stock[mid], "design_record": design[mid],
                "offsets_that_differ": [f"0x{o:03x}" for o, a, b in sd],
                "changed_bytes": [{"offset": f"0x{o:03x}", "address": hex(REC_BASE + idx * REC + o),
                                   "old": f"{a:02x}", "new": f"{b:02x}"} for o, a, b in sd],
            }
        extra = []
        if out_name.startswith("ogsq"):
            extra = [{"offset": "0x006", "address": hex(REC_BASE + IDX[0x880] * REC + 6), "old": "02", "new": "1b",
                      "note": "vertical sampling ratio numerator (R5 ogsq stored_record_extra; same for both modes)"},
                     {"offset": "0x007", "address": hex(REC_BASE + IDX[0x880] * REC + 7), "old": "01", "new": "10",
                      "note": "vertical sampling ratio denominator"}]
        out["designs"][out_name] = {"sensor_sites": sites, "picture_record_patches": pic,
                                    "stored_records": recs, "stored_record_extra": extra}
        out["picture_record_mismatches"][out_name] = mism

    p = HERE / "data/record_deltas.json"
    p.write_text(json.dumps(out, indent=1))
    print("wrote", p)
    for name, d in out["designs"].items():
        print(name, "sensor sites", len(d["sensor_sites"]), "picture record patches", len(d["picture_record_patches"]))
        for mid, r in d["stored_records"].items():
            print("  mode", mid, "record offset", r["address"], "changed", len(r["offsets_that_differ"]))
        print("  mismatches", out["picture_record_mismatches"][name][:5])


if __name__ == "__main__":
    main()
