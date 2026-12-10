# Live read-only validation on an A7CR (2026-12-10)

This page summarises a read-only session on a real A7CR (ILCE-7CR, firmware
2.01) that was used to check the offline model in docs/10 and to answer the
four open questions of the port plan. No persistent camera state was written; the session placed three temporary
files on the camera's service RAM disk (a staged preview copy of the probe, the
loaded probe library and its result file), all deleted and verified absent in
the same session.

## 1. Question and answers

| Question | Answer |
|---|---|
| U1: after the service session ends, does the camera return to normal USB mode without a battery pull? | **Yes**. The camera came back as 054C:0E86 at high speed (480 Mb/s) after both sessions; no physical restart was needed. |
| U2: can the service process resolve the coprocessor transfer symbols and read coprocessor RAM? | **Yes**. All 12 planned coprocessor reads returned status 0 (the probe's libsencore imports resolved and the coprocessor-to-buffer transfer direction worked). |
| U3: what is the av-cam.bin physical base? | **0x401000000**. A 64 KiB read-only map of 0x401000000+0x38F000 has the same SHA-256 as the file's bytes from 0x38F000 (12c656cd328fd0e7...). |
| U4: is /dev/mem readable for this? | **Yes**, a read-only open and map of the av-cam page both succeeded. |

Other observations from the session header: effective uid 0; product index 15
(the reviewed ILCE-7CR index); application base 0x7f4cb1d000 (varies with
address-space layout randomisation); libmpr mapping base 0x7f57e4b000 with file
offset 0; a normal-mode cacheable mapping of the application image; the main
processor's /proc/iomem documents 0x400000000-0x4ffffffff as System RAM.

## 2. What was read and how it compares with the offline model

### 2.1 Sensor register matrix (CP VA 0x010FCB94, 92 rows x 24 bytes)

- row 0 pointer 0x011F6E4E; row 2 4-byte word 05050504; row 7 0f0f0b05;
  row 8 1212161c - identical to the offline values.
- This confirms the matrix structure used by the candidate sensor designs
  (column 11 is sensor mode 0x45; rows 2..8 are flags / fine-window start /
  fine-window size / block start / half height).

### 2.2 Movie size struct (CP VA 0x01A51EE0, class 3 pair)

- 0x01A51F70 = 000f70083e040000 (first entry 3840x2160, memory id 0x43e);
- 0x01A51F78 = 000f7008 (the candidate patch target: 3840x2160);
- 0x01A51F7C = d9020000 (this entry's memory id 0x2d9).
This is the live confirmation of docs/10 section 2 and docs/11 correction 1.

### 2.3 Read-out table (CP VA 0x00EDFB7C, 18-byte rows)

Rows 23 and 24 read 08000a0042000c00e8030000000071057105 (field 7/8 = 0x0571 =
1393 line periods), matching the offline table and the test0 patch target
(file 0x00DD7D1A / 0x00DD7D2C; in CP RAM +0x00108000).

### 2.4 Drive-parameter chain and records

Live chain: IMAGER global 0x18AD93C held 0x018ADBCC; control+0x684 held
0x018AE258 (the drive-parameter object); at the object, +4 = 33 (mode count),
+8 = 0x00DEBFA4 (mode ids), +0x10 = 0x025DBE2C (records base), and the object's
vtable is 0x00DED3EC. The 33 ids are the offline list, with index 23 = 0x880 and
index 24 = 0x8c0. The 368-byte records were read from base + index*0x170.

**Record comparison with the model**

- record 0x8c0: the camera's 368 bytes equal the NTSC-stock model byte for byte.
- record 0x880: the camera's bytes equal the NTSC-stock model except
  **+0xc5 and +0x131** (camera 0x10, model 0x00). These two bytes are filled by
  the camera after start-up and are not modelled by the offline calculator;
  neither is changed by any candidate design, and the variant guards still
  select NTSC.
- variant guards at record offsets +0x28 / +0x2C / +0xB0 / +0x120 held NTSC values for
  both modes: 0x880 = ec / 88 / 31 / ad, 0x8c0 = ec / ea / 31 / ad (PAL would be
  ed / 68 / 44 / b3), so the camera held NTSC records.
Conclusion: the camera held **NTSC stock records**, and the offline record model
is validated on the read side (one mode exactly, the other up to the two
camera-filled bytes).

### 2.5 Program baseline

The session read the full-file hashes of the running application and
coprocessor programs: AP 10eee311fd2561c8..., CP 7ae3e7105cd6c641... . This is
the Studio 2.11 build pair the Studio tool reports; how that build relates to the
factory 2.01 build is not established here. It is one of the two build pairs the
port plan allows. The addresses in docs/10 are valid
for this baseline; a factory 2.01 body must re-check the same guards before any
write.

## 3. Method (summary only)

The read was done with a read-only probe executed inside the camera's service
process through the vendor's own service-session mechanism, and it wrote its
report to the service RAM disk. The report contained: the coprocessor reads
listed above, the main-process mapping information, full-file hashes of the
application and coprocessor programs, and a read-only /dev/mem comparison of the
av-cam page. The session had pre-flight checks (no leftover temporary files, no
preload hooks), staged and verified the probe, read back the report, deleted
every temporary file and verified each deletion, and recorded the post-session
USB state. The probe's only write was its own report file; its coprocessor
transfers were of direction coprocessor-to-buffer only; its /dev/mem maps were
read-only.

The probe and the session driver are camera I/O code and are deliberately not
published in this repository (same policy as the rest of it); this page reports
their results and the checks that constrain them.

## 4. Limits of this validation

- One camera, one firmware baseline (Studio 2.11), two sessions.
- Read side only: no candidate patch was written; the encoder/container write
  path and the sensor read-out question are untouched.
- The two camera-filled record bytes were seen on this body/config; they are
  recorded as such rather than promoted to a general rule.
- The /dev/mem result is about reading; writing to /dev/mem was not attempted.

## 5. Licence

This document is part of the repository's derived work: GPL-3.0-only with the
upstream NOTICE terms, keeping the Arcane Lantern credit (see NOTICE; upstream
project: https://github.com/ArcaneLantern).
