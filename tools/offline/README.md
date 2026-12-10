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

Published layout: the input JSONs used by the builders are in data/ (the
record deltas, the NTSC/PAL variant model, the sensor-layer candidate inputs in
data/designs_from_sensor/ and the sensor candidate table in
data/sensor_candidates.json). The firmware image is not included: point the
scripts at your own cpapp-b.bin with

    export A7CR_CPAPP=/path/to/cpapp-b.bin
    export A7C2_CPAPP=/path/to/a7c2/cpapp-b.bin   (optional, cross-checks)

The builders write their candidate design JSONs to designs/; if you run them on
the published tree, back up designs/ first (the published files also carry the
publication metadata fields and the stored-record variant fields, which
build_designs.py does not emit). build_designs.py reads data/record_deltas.json and
data/designs_from_sensor/; build_record_layer.py needs the firmware image for
the stock-record verification.

The scripts were written for the 2026-12-10 research run; a few of them take
paths from the workspace era, so the ones documented below as reproducible
(gen_outsz2560_a7cr.py, verify_file_design.py, build_designs.py,
build_record_layer.py) are the ones updated for the published layout.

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
