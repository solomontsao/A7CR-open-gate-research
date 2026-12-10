# Corrections to the earlier reports in this repository

The documents 01-09 in this repository were written before the A7CR port work of
2026-12-10. The port work re-derived several of their numbers. This page lists
what changed and why; the evidence is in the candidate designs (designs/), the
offline tools and data (tools/offline/) and the live read-only results
(docs/12). Where a correction changes a number, the new number and the old one
are both given.

## 1. The 4K movie size table slot: 0x01A51F72 -> 0x01A51F78

docs/01 section 22.8/22.9 gives the A7CR target as CP VA 0x01A51F72 (the height
halfword of the first 3840x2160 entry). That is the wrong slot:

- the reader 0x004D44B4 reads the size class at [r6+0x94] and uses a 13-entry
  tbh at 0x004D4588; case 3 (the branch matching the stock 4K entry; the
  runtime class number itself was not read live) is at 0x004D45D4 and executes
  ldr.w r0,[0x01A51EE0+0x98], then stores the low and high halfwords as the
  output width and height (strh at 0x004D4648 / 0x004D464E);
- 0x01A51F72 = struct+0x92 is the height of the +0x90 entry (memory id 0x43e,
  the first/scaler entry), which this reader path does not load;
- the constructor 0x004B7570 writes +0x90 = 3840x2160/id 0x43e and
  +0x98 = 3840x2160/id 0x2d9; and the A7C II's corresponding reader
  0x004D4298 case 3 reads its +0x98 (0x1A531C8), which is the published
  upstream outsz2560_c2_v1 site.

Correct record: **site 0x01A51F78**, old 000f7008 -> new 000f000a; height at
0x01A51F7A; guards 0x01A51F70 = 000f70083e040000 and 0x01A51F7C = d9020000.
Section 22.9's own text ("the same-semantics entry, memory id 0x2D9, is at
+0x98") was right; the address next to it was not. The live read-back in
docs/12 confirms the stock values at these addresses.

## 2. "Reader reads +0x58, so it is not the encoder consumer"

Section 22.9 says the reader 0x4D44B4 reads +0x58 (1440x540) and therefore is
not the consumer for movie output. +0x58 is one branch, taken when
[r6+0x1c] is 1 or 2 (a stills/live-view path). The same function then reads
[r6+0x94] and switches on the size class via the tbh described above, with
class 3 loading +0x98. The conclusion based on "+0x58 only" does not hold.

## 3. Instruction counts and the constructor write ledger (section 22.8)

- "48,442 instructions and a normal return (pop {...pc})": a re-count gives 213
  instructions in the executed body, 223 when the ten skipped out-of-function
  call-entry instructions are counted, and 285 in the full static listing.
  48,440/48,442 is where the run stops at PC=0, not a pop return. The function's
  real end is 0x004B7908.
- "89 writes / 85 non-zero / PCs 0x4B75D2..0x4B781A": with the function
  boundary correct, the +0x40..+0x130 block has **90 writes / 85 non-zero**
  (105 writes in the whole block).
The table values are unaffected: the table stores (0x004B75D2..0x004B781A) all
happen before the fourth out-of-function call at 0x004B7822; the first such call
is at 0x004B7590, and the stores follow it.

## 4. The vwin design's "old" values are not stale

The A7R V fine-window design (vwin_a7r5_v2) is applied **on top of** the L5/L6
sensor design; its "from" values are the state after L5, not the stock state.
The A7CR stock 4-byte words are 05050504 / 0f0f0b05 / 1212161c; after L5's
three matrix bytes (04/05/1c -> 00) they become the design's from-values
05050500 / 0f0f0b00 / 12121600. So the order is L5 first, then C16; changing the
vwin from-values to the stock values would be wrong. (The upstream tests state
this too: "the from-state is L5's, not stock".)

## 5. The sensor matrix is the A7R V matrix minus a column, not a free re-derivation

The A7CR matrix (92 rows x 24 bytes at file 0xff4b94) has 19 columns against the
A7R V's 20: it is the A7R V reference matrix with the middle of the three near-
duplicate "B" columns removed, i.e. every row is the R5 row minus its 13th
column plus a trailing 0x00. Re-checked against the R5 reference, all 92 rows
match that construction byte for byte (row 0 starts 4c494d4c.. in both; the
row-0 first byte is therefore 0x4C on both bodies). The row pointers are not
word-aligned VAs. What the port re-uses is the column semantics (column 11 =
sensor mode 0x45; rows 2..8 = flags / fine start / fine size / block start /
half height) together with this derived construction; the earlier claim that the
matrix "is not the R5 matrix" was too strong, and the earlier claim that its
first byte differs from R5 was wrong. Old matrix base 0x010FCBAC is corrected
to 0x010FCB94.

## 6. The movie size struct is 28 items from +0x50, not 26 from +0x60

The struct at 0x01A51EE0 holds 14 pairs: +0x50/+0x58 is the pair filled by the
same constructor's tbb branch (1920x1080 / 1440x540), and +0x60..+0x12F holds
the static 26. The A7CR has one more pair than the A7R V (an 8192x4320 pair),
which is why the 3840x2160 pair sits at +0x90/+0x98 on the A7CR and at
+0x80/+0x88 on the A7R V. The offsets listed in section 22.2 are otherwise
correct.

## 7. Encoder/container change statistics

- av-cam.bin: A7CR 13,798,912 B vs A7C II 13,797,088 B; they are 99.5973%
  identical (55,571 differing bytes: a 1,824-byte insertion at 0xC00C2C -
  1,734 bytes 0xFF plus 90 non-FF bytes - plus ~53 KiB before it; the 1,211,060
  bytes after it are identical). The old "92.6% / 77 segments" figure could not be
  reproduced in this re-check.
- libmpr.so: 99.9985% identical (52 bytes in two regions); the earlier report's
  99.94% figure is superseded.
- g_videoParamComb: the four W/H rows begin 0x2CDB00: 14 rows of 0x18-byte
  stride (width at +0xC, height at +0xE), not stride 0x30.
  The four height sites are still 0x2CDB0E/3E/86/B6, all still 2160.
- live G0 confirmed the read side: the mapped libmpr is at base+0 with the
  mapping file offset 0 (docs/12).

## 8. test0 also writes two stored-record bytes

The upstream band diagnostic (fhband) is not a pure file patch: it also writes
the read-out length in the stored drive-parameter record (+0x142/+0x143 in the
352-byte A7R V record, 0x0571 -> 0x0669). On the A7CR (368-byte record) the same
two bytes are at **+0x148/+0x149**: 71 05 -> 69 06. Without them the sensor may
still read the stock 1393 line periods and the diagnostic shows the stock band.

## 9. New results added by the port work

- the drive-parameter chain constants for the A7CR (IMAGER 0x18AD93C,
  control+0x684, record 0x170, records base 0x25DBE2C) - docs/10 section 4;
- A7CR stored-record values for test0 / test5 / L5 (candidate designs);
- the NTSC/PAL variant model (selector at object+0xC, tables A/B, four guard
  bytes) and the live confirmation that the camera held NTSC-stock - docs/10
  section 5 and docs/12;
- the live read-only validation (U1-U4) - docs/12.

## Licence

The corrections above are part of this repository's derived work; they are
GPL-3.0-only with the upstream NOTICE terms and keep the Arcane Lantern credit
(see NOTICE; upstream project: https://github.com/ArcaneLantern).
