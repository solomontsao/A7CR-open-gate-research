# A7CR Open-Gate Research

Independent, **read-only** firmware analysis of the Sony A7CR (ILCE-7CR, fw 2.01), compared against A7C II 2.01 and A7R V 4.00, to assess whether the "open gate" movie mode (a taller-than-16:9 sensor readout) is feasible on this body.

This repository contains **analysis, method and evidence** — it does not contain Sony firmware images or derived Sony binaries, decryption keys, or camera I/O code.

---


## Update 2026-12-10: port status, corrections, candidate records and live read-only results

The A7CR port work of 2026-12-10 added four things to the study:

- **docs/10_open_gate_port_status.md** - layer-by-layer status of the A7CR port:
  the settled 4K size-table record (site 0x01A51F78), the sensor-layer candidate
  records (test0/test5/L5), the drive-parameter chain constants, the NTSC/PAL
  record variant model, and the live read-only validation summary.
- **docs/11_corrections.md** - corrections to docs/01-09 with evidence: the 4K
  size-table slot is 0x01A51F78, not 0x01A51F72; the reader 0x004D44B4 does read
  the size class after its +0x58 branch, so the "+0x58 only" conclusion does not
  hold; the vwin from-values are the
  post-L5 state; the constructor write ledger and instruction counts; the sensor
  matrix semantics; the 28-item size struct; the encoder/container change
  statistics; and test0's two stored-record bytes.
- **designs/** - candidate patch records as data (offline research only; not a
  patch, not something to apply to a camera as-is; see designs/README.md).
- **docs/12_live_g0_readonly_results.md** - read-only validation on a real
  A7CR: U1 (USB returns to normal without a battery pull), U2 (coprocessor
  transfers work), U3 (av-cam physical base 0x401000000), U4 (/dev/mem read-only
  map), plus the read values that match the offline model and the confirmation
  that the camera held NTSC stock records.

Offline tools for reproducing the analysis are in tools/offline/; they do not
touch a camera and the firmware files they operate on are not distributed here.

## TL;DR

| Layer | Finding |
|---|---|
| `cpapp-b.bin` load base | `0x00108000` (proved from the entry trampoline, all three bodies) |
| Sensor register matrix | 92 records (1 header + 91); A7CR has **19 columns** vs R5's 20 — the removed one is the middle of three `B` slots, a near-duplicate variant |
| Window column | column **11** (row byte offset 15); A7CR cells `0xff4bd3` / `0xff4c4b` / `0xff4c63`; whole matrix is R5 minus `0x5920` |
| Movie size table | fixed global **`0x01A51EE0`** (28 items: the +0x50 pair plus the static 26, 8 B each); UHD entry `+0x98`; **no 5760/4752 entry exists** |
| Encoder `av-cam.bin` | A7C II's av-cam design sites hit **3016/3016** at identical offsets on A7CR |
| Container `libmpr.so` | **126/126** sites; 99.9985% identical to A7C II; `mp_lm` guard still reads 2160 |
| `model_id` | not a code immediate — inferred `0x344a`, **unconfirmed** |

Feasible envelope: **3840×2560 (3:2) at 23.98 / 25p**; 60p is physically impossible (row-rate margin), 5.7K would need a new table slot.

---

## Documents

| File | Content |
|---|---|
| `docs/01_full_report.md` | Full evidence chain (§1–§22), decision summary at the top |
| `docs/02_upstream_briefing.md` | One-page briefing for the upstream project author |
| `docs/03_conclusions_1page.md` | Load-bearing conclusions + every retraction, with evidence lines |
| `docs/04_base_addr.md` | Load-address derivation (entry trampoline + string-xref scan) |
| `docs/05_triage.md` | Stub table for emulation, with confidence levels |
| `docs/06_entry_checklist.md` | Pre-flight checklist for the two application entry points |
| `docs/07_consumer_hunt.md` | How the size-table reader/constructor was located |
| `docs/08_watch.md` | Write-ledger design: five states, phantom/real split, guard rules |
| `docs/09_emulation_report.md` | Unicorn harness log and results |
| `docs/10_open_gate_port_status.md` | A7CR port status: layer status, candidate records, chain constants, variant model, live validation |
| `docs/11_corrections.md` | Corrections to docs/01-09 with evidence |
| `docs/12_live_g0_readonly_results.md` | Live read-only validation on a real A7CR (U1-U4, values, limits) |
| `designs/` | Candidate patch records (offline research; see designs/README.md) |
| `tools/offline/` | Offline reproduction tools and their data (drive-parameter calculator port, record builder, verifiers) |

Tools: `tools/analysis/` (static scanning, table discovery, cross-body alignment) and `tools/emu/` (Unicorn harness, write ledger, stub triage).

---

## What is deliberately **not** here

- **Sony firmware**, in any form: the `BODYDATA.DAT` packages, decrypted `*.FDAT.plain` images, `appFw.so`, `libmpr.so`, `cpapp-b.bin`, `av-cam.bin`. These are Sony's copyrighted binaries; you must obtain them yourself from official update packages.
- **Decryption key material.** The scripts here assume you already have a working DAT extraction path (e.g. the public `fwtool` / CXD90057 tooling). Our decrypt wrappers are excluded because they embed key bytes.
- **Any camera I/O code.** The live read-only probe and session driver used for docs/12 are not published; docs/12 reports their results and constraints only.
- **Clean history.** Earlier commits contain local user paths from the research
  machine (docs/01 and tools/analysis). The current tree has them cleaned; they
  are kept in history rather than rewritten. The candidate design records under designs/ are offline research data and are not applicable to a camera as-is (see designs/README.md).

---

## Method notes worth reusing

1. **Alignment scanning needs the union of** the store point, every immediate definition point, and branch targets. Two findings here were missed by a 20-instruction look-back window while the relevant `movt` was `0x1D8` earlier.
2. **Never infer addresses across bodies from "same family".** R5's size table is `0x1915B30`, A7CR's is `0x01A51EE0` — a difference of `0x13C3B0`. Watching the wrong page for a long time produced a confident, wrong "no writes" conclusion.
3. **"No writes observed" is not evidence** unless the run provably reached the region. Report `unreached` / `reached-no-write` / `written` as distinct states, and split writes into zero / non-zero / phantom.
4. **Judge ISA by function entry + BL/BLX type, never by page.** Single pages here mix ARM and Thumb code.
5. **A symptom is not a cause.** Five of our ten retractions were "symptom mistaken for cause" (zero-page runaways, page-level ISA, T-bit, misaligned fetch, truncated write counts).

---

## Licence

This repository is released under the GNU General Public License, version 3 only
(SPDX: GPL-3.0-only); see LICENSE. Parts of docs/01-09, and the new material (docs/10-12, designs/, tools/offline/),
are based on Arcane Lantern's open-gate work
(https://github.com/ArcaneLantern) and keeps the credit and additional terms
required by that work; the full list of required credits is in NOTICE. No Sony
firmware, decryption key material or extracted Sony binaries are included, and
no camera I/O code is included.

## Disclaimer

This is **research documentation**, not a product, patch, or installer. Modifying camera firmware or memory voids warranty, can brick the device, and may violate local law or the manufacturer's terms. Nothing here is endorsed by Sony. No camera I/O is provided, and the authors accept no liability for use of this material.

If you are the upstream project author: `docs/02_upstream_briefing.md` is written for you, and `docs/03_conclusions_1page.md` lists which numbers were re-derived independently and which were retracted.
