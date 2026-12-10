#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Derived work: GPL-3.0-only + NOTICE; credit Arcane Lantern <https://github.com/ArcaneLantern> and the NOTICE contributors.
"""Verify a design JSON whose patches are in-image ('where': 'file') against the A7CR cpapp-b.bin.

Offline only. For each patch: check the old bytes at file offset, report new bytes.
GPL-3.0-only + NOTICE; design structures credited to Arcane Lantern where derived from their work.
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IMG = Path(os.environ.get("A7CR_CPAPP", ROOT / "analysis/a7cr_tar/cpapp-b.bin"))


def main(paths):
    d = IMG.read_bytes()
    rc = 0
    for p in paths:
        design = json.loads(Path(p).read_text())
        print(f"== {design['design']} ==")
        for patch in design.get("patches", []) + design.get("sites", []):
            where = patch.get("where", "file")
            addr = patch.get("addr") or patch.get("file_off")
            if not addr or where != "file":
                continue
            off = int(addr, 16)
            old = bytes.fromhex(patch["old"])
            new = bytes.fromhex(patch["new"])
            got = d[off:off + len(old)]
            ok = got == old
            rc |= 0 if ok else 1
            print(f"  {addr}: old {old.hex()} vs image {got.hex()} -> {'OK' if ok else 'MISMATCH'}"
                  f"; new {new.hex()}")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
