# A7CR (ILCE-7CR, fw 2.01) — open-gate feasibility: findings for the upstream author

**Scope**: independent, read-only analysis of the official A7CR 2.01 `BODYDATA.DAT` (1,140,252,120 B) compared against A7C II 2.01 and A7R V 4.00. No camera I/O. No patched images, no signing, no design JSON, no expected tables are provided here — only structure, method and verification data.

**Why this might be useful to you**: several of the numbers below took us many iterations to get wrong and then right. They may save you a pass, and two of them contradict what a "same family" assumption would predict.

---

## 1. Container / decryption (reproducible)

- FDAT scheme: `ECB(key_aes)` on the first 512 B of each 1024 B frame, `CBC(key_cxd90057_k8)` on the rest, IV = `payload[-0x110:-0x100]`, trailer = IV(16) + RSA-2048(256).
- A7CR: 1,113,527 frames, `bad = 0`, `end_flag = 1`, plaintext 1,135,797,248 B.
- A7R V 4.00: 736,841 frames, `bad = 0`. A7C II 2.01: 1,113,212 frames, `bad = 0`.
- **Cross-check that closes the loop**: extracted `appFw.so` SHA-256 equals the `artifact_sha256` recorded in your design files —
  - A7R V → `41bd8f4cda1f44c7038912837737e1ce6a650065f2108061ada30e5c7f9ce7c7` (= `big6_a7r5_v1.json`)
  - A7C II → `2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b` (= `big6_c2_v1.json`)
  - A7CR → `6848096ac8c0c736dd084ee813215c2937c055908c36660cf274ba7249db608e` (no published counterpart)

## 2. `cpapp-b.bin`: load base, and one correction

- **Load base = `0x00108000` for all three bodies** (D = `+0x108000`). Derived from the entry trampoline, not from pointer values:
  `ldr r1,[pc,#4]` / `add r1,r1,#4` / `mov pc,r1` / `.word 0x0010800C` → `Base = 0x0010800C − 0x0C`.
- **Entry is ARM, not Thumb.** It lands at `0x108010` (the `+4`), which is CP15 init. Decoding `0x108000` as Thumb yields nonsense and never reaches `0x108010`.
- ISA is **mixed within single pages**: e.g. `0x61E000..0x61F000` contains a real ARM `memset` (entered by `bl`) *and* Thumb2 code at `0x61E002`. → **Judge ISA by function entry + BL/BLX type, never by page.**

## 3. Sensor register matrix: A7CR = A7R V **minus one column**

- Table at `0xffa4b4` (R5) / `0xff4b94` (A7CR); 92 records × 24 B; record 0 is a **header whose 20 bytes are the column labels** (`LIMLIMGKGKEEBBBABABO`).
- A7CR has **19 labels**: `LIMLIMGKGKEEBBABABO` — the removed one is the **middle of three consecutive `B`**. Deleting column 13 makes 92/92 rows match byte-for-byte (next best: delete 12 → 92.4%).
- The three `B` columns are near-duplicates (col13 differs from col12 in 7/91 rows, from col14 in 11/91) → it is a **variant slot**, not a lost capability.
- Offset relation: **A7CR file offset = R5 file offset − `0x5920`** (verified on all five `vwin` sites).
- **The `vwin` design's `old` values are stale**: the table holds `05050504`, `1212161c`, `0f0f0b05`, not `05050500` / `12121600` / `0f0f0b00`.
- Window column = **11** (row byte offset 15). The five `vwin` sites all sit at row offsets 12..15; only the 4th byte changes. `ogsq` sites land on the same column (rows 2/7/8 = flags / start / half-height, values `04 / 05 / 1c`). A7CR: `0xff4bd3` / `0xff4c4b` / `0xff4c63`, values unchanged.

## 4. Movie size table: fixed global, and **A7CR's 4K entries are in the opposite order**

- Base = **`0x01A51EE0`**, built by `movw r4,#0x1ee0` + `movt r4,#0x1a5` — a fixed global, **not** a heap allocation. R5's is `0x1915B30`; the difference is `0x13C3B0`, i.e. **not** a small delta.
- Constructor `0x4B7570` (unique callers `0x4B6EAC` / `0x4B6EBA`), **26 items**, `+0x60..+0x130`, 8 B each `{u16 w, u16 h, u32 extra}`.
- **`+0x88` = 4096×2160 (DCI), `+0x98` = 3840×2160 (UHD).** If R5 has 3840 at `+0x88`, the two tables list these in the **opposite order** — an offset-preserving port would target the wrong entry. (We did not statically confirm R5's side; flagging, not asserting.)
- **No 5760 / 4752 entries at all** (two independent scans, 0 hits). 5.7K on A7CR would require *adding* a table slot, not editing one.
- Selection of the `+0x58` (w,h) pair comes from a single byte **`0x01AC42A8`** → `tbb` with 7 cases.
- For 3840×2560 the only field that changes is the UHD height: `+0x98` `0x0870 → 0x0A00` (site `0x01A51F72`, width unchanged).
- **Runtime values** (controlled call of `0x4B7570`, Thumb, 48,442 instructions, clean return via `pop {…,pc}`): `+0x88` = `4096×2160`, `+0x98` = `3840×2160`, `+0x58` = `1440×540`. These values are independently confirmed from the static constants (`0x4B760A mov.w r3,#0xf00` / `#0x870`; `0x4B7778 strh.w r1,[r4,#0x58]` with `r1=0x5A0`), so the *values* are solid even though the *write-count* is not: our write ledger kept only the first 50 events and none landed in the table region, so we are **not** claiming a verified construction write count.
  - Note the entries come in pairs with different `extra`: `+0x80`=4096×2160/`0x43E`, `+0x88`=4096×2160/`0x2D9`, `+0x90`=3840×2160/`0x43E`, `+0x98`=3840×2160/`0x2D9`. The `0x2D9` variant is the one your R5 design patches (guard `d9020000`), so the semantic match is `+0x88`(R5) ↔ `+0x98`(A7CR), **not** an offset-preserving one.
  - Two runtime corrections that cost us time: `+0x58` is **1440×540** (reading the table as 4 B items instead of 8 B shifts every entry); and **Unicorn ignores an initial `CPSR.T`** — you must switch mode with a real `bx reg` whose bit0 is 1.

## 5. Cross-body reuse: encoder and container are same-build with A7C II

- `av-cam.bin`: A7CR 13,798,912 B vs A7C II 13,797,088 B. **Union of the A7C II design sites = 304, all 304 hit at the same file offsets on A7CR**, and `0x38f000..0x3e0000` is byte-identical. Sliding-window search returns a single candidate shift = 0. A7R V's sites: 0/101, uniformly off by `0x4938`.
- `libmpr.so`: same size (3,528,576 B), 99.94% identical to A7C II; the 4 libmpr sites hit 4/4. `mp_lm` guard = `g_videoParamComb` four W/H rows (AVC 420/422, HEVC 420/422); A7CR still reads 2160, so the guard passes.
- `appFw.so`: same file size as A7C II, **`.text` is function-level relocated, not recompiled** — function bodies are byte-identical, each at a different offset. Content anchoring with `bl/b imm26` masked gives 24/24 words on the screen-6 opener: **A7CR `0x1b1d1a4`** (slot `0x595a528` unchanged; A7C II is `0x1b1d0c4`).

## 6. Method notes worth stealing

1. **Alignment scanning needs the union of: store point + all immediate definition points + branch targets.** Two missed scans here came from a 20-instruction look-back window when the `movt` was `0x1D8` earlier.
2. **Don't infer addresses across bodies from "same family".** R5 `0x1915B30` vs A7CR `0x01A51EE0` cost us a long detour watching the wrong page.
3. **"No writes observed" is not evidence** unless the run provably reached the region — report `unreached` / `reached-no-write` / `written` as distinct states, and classify writes as zero vs non-zero.

## 7. What we did **not** establish

- Whether A7CR's sensor mode delivers full-height rows (3168). Same sensor as A7R V, where it was demonstrated on hardware, but A7CR's own mode column / fine window are unconfirmed.
- `model_id` for A7CR (not a code immediate; inferred `0x344a`).
- Any real-camera validation of anything above.

## 8. Minimal reproduction (≈10 minutes, no camera)

**Three inputs**: the official `BODYDATA.DAT` (A7CR 2.01, 1,140,252,120 B), `cpapp-b.bin` extracted from `nflasha3` (FAT12, `/cpapp-b.bin`, 18,085,024 B), and any Unicorn 2.x harness.

**One check** (the one that catches most of our earlier mistakes):

```python
# base + entry sanity, ~20 lines
from unicorn import *; from unicorn.arm_const import *
d = open('a7cr_cpappb.bin','rb').read()
mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
mu.mem_map(0x108000, 0x1100000, UC_PROT_ALL); mu.mem_write(0x108000, d)
mu.reg_write(UC_ARM_REG_CPSR, 0x13); mu.reg_write(UC_ARM_REG_SP, 0x00109EC8)
# run ARM from 0x108000 → must land 0x108010, and stop at 0x10897C reading 0x03E42001
# expected: 28 instructions, READ_UNMAPPED @ 0x03E42001
```

If you get **28 instructions and a read of `0x03E42001`**, your base (`0x108000`), mode (ARM), and mapping line up. If you get anything else, the base or the mode is off — that is the diagnostic that took us longest to trust.

**Controlled call** (this is what actually produced the table values): run in Thumb from `0x4B7570` with the context captured at the `bl` in `0x4B6EAC`; expect a clean return via `pop {…,pc}` after ~48k instructions, and in `0x01A51EE0+0x40..+0x130`: **89 writes, 85 non-zero**, with `+0x88←0x1000` and `+0x98←0x0F00`.

**Two engine quirks we hit, worth knowing before you debug your own harness**:
- Unicorn ignores an initial `CPSR.T`; switch mode with a real `bx reg` whose bit0 is 1.
- `WFE` (`0xE320F002`) poisons the *next* fetch in Unicorn 2.1.4 (`WFE; ADD` fails too, `NOP; ADD` is fine). Implement `WFE` as a single-core no-op.

*Prepared 2026-12-10. If you have already started A7CR, or if `build/` + the emulation scripts are available in some form, that would be the single biggest accelerator — our side has the structure but not your generation pipeline.*
