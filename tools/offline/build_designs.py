#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Assemble the A7CR sensor-layer design JSONs from record_deltas.json (this session) +
# sensor candidates. Derived from Arcane Lantern designs (GPL-3.0-only + NOTICE); A7CR
# addresses/values derived in this session. Offline only.
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
src = json.loads((HERE / "record_deltas.json").read_text())
OUT = ROOT / "open-gate/designs"

CREDIT = ("Ported from ArcaneLantern/a7rv-open-gate-test design ogsq_a7r5_v1 / ogbb_a7r5_v1 / fhband_a7r5_v1 "
          "(GPL-3.0-only, Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>); "
          "A7CR addresses, bytes and drive-parameter records derived in this session (2026-12-10).")
CHAIN = {
    "IMAGER": "0x18AD93C", "CTRL_DRVPARAM": "0x684", "REC": "0x170",
    "records_array_base": "0x25DBE2C",
    "chain": "p = *(u32*)IMAGER; ctrl = *(u32*)p; obj = *(u32*)(ctrl + 0x684); count = *(u32*)(obj+4); ids = *(u32*)(obj+8); base = *(u32*)(obj+0x10); record(index) = base + index*0x170",
    "note": "constants from the A7CR's own code: getter 0x989F0A returns 0x18AD93C; constructor 0x98CD72 (vtable 0xDED3EC); caller 0x98BE9E (33 modes, ids 0xDEBFA4, base 0x25DBE2C); init block 0x98BF34-0x98C074 stores the drive-parameter pointer at control+0x684; accessor 0x98CE12: mla r0, r1, #0x170, r0"
}


def rec_section(d):
    recs = {}
    for mid, r in d["stored_records"].items():
        recs[mid] = {
            "index": r["index"],
            "record_address": r["address"],
            "offsets_that_differ": r["offsets_that_differ"],
            "changed_bytes": r["changed_bytes"],
            "stock_record_sha256_note": "full stock/design record hex is in open-gate/work/root/record_deltas.json",
        }
    return recs


def make(name, title, sensor_d, pic_d, extra):
    d = src["designs"][sensor_d]
    patches = []
    for s in d["sensor_sites"]:
        patches.append({"kind": "S", "file_off": hex(s["file"]), "va": hex(s["va"]),
                        "old": s["old"], "new": s["new"], "where": "file"})
    for p in d["picture_record_patches"]:
        patches.append({"kind": "R", "record": p["record"], "file_off": hex(p["file"]), "va": hex(p["va"]),
                        "old": p["old"], "new": p["new"], "where": "file",
                        "note": "picture record byte (first-stage window / stage geometry)"})
    rec = rec_section(d)
    if extra:
        for mid in rec:
            rec[mid]["changed_bytes"] = rec[mid]["changed_bytes"] + [
                {"offset": e["offset"], "address": hex(int(rec[mid]["record_address"], 16) + int(e["offset"], 16)),
                 "old": e["old"], "new": e["new"], "note": e["note"]} for e in extra]
            rec[mid]["offsets_that_differ"] = rec[mid]["offsets_that_differ"] + [e["offset"] for e in extra]
    return {
        "design": name, "build": "a7cr_201", "camera": "Sony A7CR (ILCE-7CR), firmware 2.01",
        "title": title, "kind": "file+ram_bytes", "artifact": "cpapp-b.bin (in-image data) + coprocessor RAM records",
        "spdx": "GPL-3.0-only", "credit": CREDIT,
        "generated_by": "open-gate/work/root/build_record_layer.py (this session)",
        "ported_from": {"sensor": sensor_d, "upstream": ["ogsq_a7r5_v1", "ogbb_a7r5_v1", "fhband_a7r5_v1"]},
        "status": "OFFLINE-DERIVED CANDIDATE. Never written to a camera. Needs G0 read-back and G1 diagnostic before any write.",
        "drive_parameter_chain": CHAIN,
        "patches": patches,
        "stored_records": rec,
        "stored_record_extra": extra,
        "notes": [
            "File patches are in-image bytes (VA = file_off + 0x108000); how the live write library reaches them is the live-path task.",
            "Stored-record bytes are RAM (records array 0x25DBE2C + index*0x170); the camera fills these records at start-up, so they must be written after a cold boot / in the same session.",
            "The stored-record values were computed by running the A7CR's own drive-parameter calculator in Unicorn (adapted Arcane Lantern emu_drvparam). Method self-check on the A7C II 2.01 build reproduces 29 of the 31 published C2 ogsq record offsets (the missing two are the vertical-sampling-ratio bytes that the upstream emulator also does not model).",
            "The emulator does not model the NTSC/PAL timing-variant fields; per-variant record bytes must be read from the camera in G0 before writing.",
        ],
    }


def main():
    d0 = src["designs"]
    f = make("fhband_a7cr_candidate_v2", "A7CR diagnostic test0: sensor window at full height + read-out length (4 file sites + 2 stored-record bytes per mode)", "fhband_a7cr_candidate_v2", None, None)
    # fhband has no picture records
    out_files = {
        "fhband_a7cr_candidate_v2.json": f,
        "ogbb_a7cr_candidate_v1.json": make("ogbb_a7cr_candidate_v1", "A7CR diagnostic test5: full-height sensor and tables with the stock 2692-row first stage taken from active row 496", "ogbb_a7cr_candidate_v1", None, None),
        "ogsq_a7cr_candidate_v1.json": make("ogsq_a7cr_candidate_v1", "A7CR L5/L6 sensor design for open gate: full-height sensor, first stage 4764x3188, Lrc squeeze 27/32 into the stock front end", "ogsq_a7cr_candidate_v1", None, d0["ogsq_a7cr_candidate_v1"]["stored_record_extra"]),
    }
    for fn, d in out_files.items():
        (OUT / fn).write_text(json.dumps(d, indent=1) + "\n")
        print("wrote", fn, "patches", len(d["patches"]), "modes", list(d["stored_records"]))


if __name__ == "__main__":
    main()
