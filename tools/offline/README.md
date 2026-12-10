# Offline tools for the A7CR open-gate port research

These scripts reproduce the offline (no camera) parts of the port work described
in docs/10, docs/11 and the candidate designs in designs/. They are analysis
tools, not camera I/O code: none of them opens a camera or writes to one.

What the scripts expect on disk (not included here; obtain them yourself from
official Sony update packages as described in docs/01):

- A7CR cpapp-b.bin (18,085,024 bytes, 2.01)
- A7CR appFw.so (99,960,744 bytes, 2.01)
- optionally the A7C II / A7R V equivalents for cross-checks
- optionally the extracted av-cam.bin / libmpr.so for the encoder/container
  side computations

The scripts in this snapshot use the workspace paths of the research run
(analysis/a7cr_tar/cpapp-b.bin etc. and open-gate/work/root/...). Adjust the
paths at the top of each script to your layout.

| Script | Purpose |
|---|---|
| gen_outsz2560_a7cr.py | runs the A7CR movie-size constructor in unicorn and checks the 0x1A51F78 candidate word and its guards against the candidate design |
| verify_file_design.py | checks the old bytes of a candidate design's in-image sites against a cpapp-b.bin image |
| emu_drvparam_a7cr.py | adapted port of the upstream drive-parameter calculator (Arcane Lantern emu_drvparam.py) with the A7CR constants; prints the 368-byte stored record of every drive mode |
| emu_records_compare.py | compares stock vs a candidate design's records and prints the per-offset changes |
| build_record_layer.py | turns candidate designs plus the calculator results into the record-level data used by the designs |
| build_designs.py | assembles the candidate design JSON files from the sensor and record layers |

Data in data/: the record deltas (record_deltas.json), the NTSC/PAL variant model
(record_variants_ntsc_pal.json) and the frozen G0 expectations from the live
read-only session (record_variants_g0_expectations.json). The live results
themselves are summarised in docs/12.

Licence: GPL-3.0-only with the upstream NOTICE terms; the drive-parameter
calculator is a port of Arcane Lantern's tool (Copyright (C) 2026 Arcane
Lantern, https://github.com/ArcaneLantern) and keeps that credit. No Sony
firmware or key material is included.
