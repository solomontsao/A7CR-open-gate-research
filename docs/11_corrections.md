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
  tbh at 0x004D4588; case 3 (stock 4K) is at 0x004D45CC and executes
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

- "48,442 instructions and a normal return (pop {...pc})": the function body is
  223 instructions with the ten out-of-function calls skipped; 48,440/48,442
  is where the run stops at PC=0, not a pop return. The function's real end is
  0x004B7908.
- "89 writes / 85 non-zero / PCs 0x4B75D2..0x4B781A": with the function
  boundary correct, the +0x40..+0x130 block has **90 writes / 85 non-zero**
  (105 writes in the whole block).
The table values are unaffected: every table store happens before the first
out-of-function call at 0x004B7820.

## 4. The vwin design's "old" values are not stale

The A7R V fine-window design (vwin_a7r5_v2) is applied **on top of** the L5/L6
sensor design; its "from" values are the state after L5, not the stock state.
The A7CR stock 4-byte words are 05050504 / 0f0f0b05 / 1212161c; after L5's
three matrix bytes (04/05/1c -> 00) they become the design's from-values
05050500 / 0f0f0b00 / 12121600. So the order is L5 first, then C16; changing the
vwin from-values to the stock values would be wrong. (The upstream tests state
this too: "the from-state is L5's, not stock".)

## 5. The sensor matrix is not the A7R V matrix taken verbatim

The A7CR matrix (92 rows x 24 bytes at file 0xff4b94) has 19 columns against the
A7R V's 20, and its row 0 column 0 is 0x4C where the A7R V has 0x45; the row
pointers are not word-aligned VAs either. What transfers is the column
semantics (column 11 = sensor mode 0x45; rows 2..8 = flags / fine start / fine
size / block start / half height) and the byte offsets, not a whole-table copy.
"92 rows 100% hit" should be read as a semantic match, not a byte-identical
matrix.

## 6. The movie size struct is 28 items from +0x50, not 26 from +0x60

The struct at 0x01A51EE0 holds 14 pairs: +0x50/+0x58 is the pair filled by the
same constructor's tbb branch (1920x1080 / 1440x540), and +0x60..+0x12F holds
the static 26. The A7CR has one more pair than the A7R V (an 8192x4320 pair),
which is why the 3840x2160 pair sits at +0x90/+0x98 on the A7CR and at
+0x80/+0x88 on the A7R V. The offsets listed in section 22.2 are otherwise
correct.

## 7. Encoder/container change statistics

- av-cam.bin: A7CR 13,798,912 B vs A7C II 13,797,088 B; they are 99.5973%
  identical (55,571 differing bytes: a 1,824-byte 0xFF insertion at 0xC00C2C
  plus ~53 KiB before it; the 1,211,060 bytes after it are identical).
  The old "92.6% / 77 segments" figure was measured on a different pairing.
- libmpr.so: 99.9985% identical (52 bytes in two regions).
- g_videoParamComb: the four W/H rows are 14-byte-stride rows beginning
  0x2CDB00 (row stride 0x18, width at +0xC, height at +0xE), not stride 0x30.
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
(see NOTICE).
