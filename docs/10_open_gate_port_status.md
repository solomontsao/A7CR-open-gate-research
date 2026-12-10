# A7CR open gate port: layer status and candidate patch set (2026-12-10)

This document is the current state of the A7CR open-gate port work that follows
from the rest of this repository. It is offline research: it lists candidate
patch records, the evidence behind them, and the live read-only results that
validated part of them. It is **not** a patch, an installer or a promise that a
camera will record the format.

Target: Sony A7CR (ILCE-7CR), firmware 2.01, movie mode 3840x2560 (3:2) at
23.98p / 25p, RAM-only changes (cold boot restores stock). Reference bodies:
A7C II 2.01 and A7R V 4.00, as described in docs/01 and the upstream kits (see
NOTICE).

## 1. Layer status

| Layer | Upstream design family | A7CR status | Evidence |
|---|---|---|---|
| movie size table (coprocessor RAM) | outsz2560_* | **candidate settled statically**: one 4-byte word; guards; runtime size-class selection not read live | A- (static + controlled emulation + live read of the stock values) |
| encoder av-cam.bin | ogfile2560_hs_s_* | file sites hit 3016/3016; live write path not tested | B+ |
| container libmpr.so | (same) | hits 126/126; guard rows still 2160; mapping base read live | B+ |
| sensor window / first stage | ogsq (A7R V family) | candidate complete incl. stored records | B (offline), live records matched |
| sensor fine window C16 | vwin (A7R V) | candidate; needs the L5 state first | B / inference |
| diagnostic test0 / test5 | fhband / ogbb | candidate complete incl. stored records | B |
| menu big6 | big6 (A7C II family) | candidate; not required for recording | B |
| DMM / write buffer | dmmwb | not needed for 3840x2560 in this model | A- |

Evidence levels: A = static analysis plus controlled emulation and/or live
read-back; B = byte-exact offline model, not yet written to a camera.

Site-count provenance: the 3016/3016 (av-cam) and 126/126 (libmpr) figures count
old-byte matches of every in-image site listed by the upstream kits (16 av-cam
design files and 2 libmpr design files from the A7C II / A7R V kits) against the
A7CR image; the site lists live in those kits, not in this repository.

## 2. Movie size table (A- level: static + controlled emulation; runtime class selection open)

- Reader at CP VA 0x004D44B4 (Thumb): reads the size class from [r6+0x94], then a
  13-entry tbh at 0x004D4588; **the case-3 branch loads [0x01A51EE0+0x98]** (ldr.w r0,[r0,#0x98] at
  0x004D45D4). That branch corresponds to the stock 4K entry, but the live session
  did not read the runtime size class at [r6+0x94], so "the camera runs class 3"
  remains an inference, not a live-observed fact.
- Constructor 0x004B7570 (Thumb): struct +0x90 = 3840x2160, id 0x43e;
  +0x98 = 3840x2160, id 0x2d9; +0x9c = 0x2d9.
- Candidate: RAM word at **0x01A51F78**, old 000f7008 -> new 000f000a
  (3840x2160 -> 3840x2560); height halfword at 0x01A51F7A.
  Guards: 0x01A51F70 = 000f70083e040000 (class 3 first entry, id 0x43e),
  0x01A51F7C = d9020000 (this entry's memory id 0x2d9).
- A7C II cross-check: its reader 0x004D4298 case 3 reads 0x1A531C8, which is the
  published outsz2560_c2_v1 site; the A7C II constructor table is item-by-item the
  same as the A7CR's.
- Live G0 read-back confirmed the stock values in the camera (see docs/12).
- Open item: the runtime size class ([r6+0x94]) was not read live; the candidate
  is consistent with the A7C II reader path and with the live stock values, but
  the class-selection question stays on the write-plan gate list (G2).
- The design file is designs/outsz2560_a7cr_candidate_v1.json; it reproduces with
  tools/offline/gen_outsz2560_a7cr.py (controlled call of the constructor plus
  guard check; set A7CR_CPAPP to your cpapp-b.bin - the firmware image is not
  distributed here).

## 3. Sensor layer: candidate records (B level, offline)

The A7CR's sensor pipeline is the A7C II code layout carrying A7R V sensor data.
The six sensor tables live at A7C II-style positions with their own shifts:
crop 0x00CE4028, stream0 0x00DD6FE2, stream1 0x00DD74C8, LC 0x00DD79AE,
read-out 0x00DD7B7C, geometry 0x00C93AC8 (file offsets in cpapp-b.bin; CP VA =
file + 0x00108000). Mode ids at 0x00CE3FA4 (33 entries); 0x880 and 0x8c0 are
indices 23 and 24; COLMAP at 0x00FF544C.

Candidate patch sets (all in designs/, with per-site file offsets, VA, old and
new bytes):

- fhband_a7cr_candidate_v2.json - diagnostic test0: read-out length 0x0571 ->
  0x0669 for rows 23/24, plus the three matrix bytes (flags/start/half height
  04/05/1c -> 0). 4 file sites + 2 stored-record bytes per mode.
- ogbb_a7cr_candidate_v1.json - diagnostic test5: 9 file sites plus 24 picture
  record bytes and 22 stored-record bytes per mode.
- ogsq_a7cr_candidate_v1.json - L5/L6: 9 file sites plus 698 picture record
  bytes and 24 stored-record bytes per mode (22 calculator changes plus the
  2-byte vertical sampling ratio 02->1b / 01->10 from the upstream design).

The picture-record delta was transplanted from the A7R V designs; the A7CR
record block differs from the A7R V's only in three 24-bit body pointers (9 bytes),
none of which the design changes, so the delta applies at the same record
offsets. The stored-record values were recomputed with the A7CR's own
drive-parameter calculator (see section 4) and then checked against live
read-back (docs/12).

## 4. Drive-parameter chain and stored records (O0/O1)

Constants derived by anchoring the A7C II 2.01 functions into the A7CR image
(A level):

| Item | A7CR 2.01 value |
|---|---|
| IMAGER global (getter 0x989F0A) | 0x18AD93C |
| control -> drive-param pointer offset | 0x684 |
| record size | 0x170 (accessor 0x98CE04: ldr r0,[r3,#0x10]; mov.w r2,#0x170; mla) |
| records array base (static guard) | 0x25DBE2C |
| mode count / mode ids | 33 / 0xDEBFA4 |
| vtable / calculator | 0xDED3EC / 0x39C65C |

Chain: ctrl = u32 at IMAGER; obj = u32 at ctrl+0x684; count = u32 at obj+4;
ids = u32 at obj+8; base = u32 at obj+0x10; record(i) = base + i*0x170.

A port of the upstream drive-parameter calculator (tools/offline/emu_drvparam_a7cr.py)
reproduces the published A7C II record changes (29 of 31 offsets; the two
missing ones are the vertical-ratio bytes the upstream emulator also does not
model) and produced the A7CR records. Live read-back then showed that record
0x8c0 equals the NTSC-stock model byte for byte (368/368), and record 0x880
differs only at +0xc5 and +0x131 (camera 0x10, model 0x00; the camera fills
these after start-up). Those two offsets are not changed by any design.

## 5. NTSC / PAL record variants

The stored record depends on the camera's 50 Hz or 60 Hz timing table:

- selector: byte +0xC of the drive-parameter object; 0 = table A (NTSC, CP VA
  0x00DEC7E4), 1 = table B (PAL, 0x00DECAFC = A + 0x318).
- variants and their change sets are in tools/offline/data/record_variants_ntsc_pal.json;
  the guards that identify the variant are four bytes at record offsets
  +0x28 / +0x2C / +0xB0 / +0x120.
- live read-back: the camera held **NTSC-stock** (guards and full record match
  the NTSC stock model; the PAL model differs).
- the camera-filled offsets +0xc5 / +0x131 are recorded in
  tools/offline/data/record_variants_g0_expectations.json and are normalised
  before the stock comparison.

## 6. Live read-only validation (2026-12-10)

A read-only session on a real A7CR (firmware 2.01, USB service mode, carrier
described in docs/12) produced a pass on every check of the read plan:
U1 (USB returns to normal without a battery pull), U2 (coprocessor transfers
work), U3 (av-cam physical base 0x401000000 confirmed by hashing the mapped
page against the file), U4 (/dev/mem read-only map works). The read values
match the offline model (size table, sensor matrix, read-out table, mode ids,
drive-parameter chain and records). Details in docs/12.

## 7. What is not done

- No write of any candidate patch to a camera has been performed. Before any
  write, the write plan gates (G1 test0 -> G2 size table -> G3 encoder ->
  G4 container) and the rollback rules must be followed; each gate needs its
  own authorisation.
- The encoder/container live write model (content-based page location, /dev/mem
  write) was not tested; only the read side was.
- The sensor question (does sensor mode 0x45 deliver the full 3168 rows on an
  A7CR) can only be answered by a camera write test.
- 29.97p, 5.7K, the rear screen and the menu layer are out of scope for this
  step.

## 8. Licence and provenance

The derived parts of this document and the candidate designs are based on
Arcane Lantern's work, are GPL-3.0-only with the upstream NOTICE terms and keep
that credit; see NOTICE (upstream project: https://github.com/ArcaneLantern). No
Sony firmware, keys or camera I/O code are included.
