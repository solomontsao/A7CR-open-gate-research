# Candidate patch records for the A7CR port (offline research)

These files are candidate patch records derived from the A7R V / A7C II open-gate
designs of Arcane Lantern (see NOTICE), re-derived for the A7CR (ILCE-7CR,
firmware 2.01) in this research. They are here as data and evidence. **They are
not a patch, an installer, or something to apply to a camera as-is.**

Each file states its sites with file offsets (cpapp-b.bin, VA = file + 0x00108000),
old and new bytes, guards, and the drive-parameter records where applicable.
Status and open gates are described in docs/10 and docs/12. Before any camera
write, follow the write-plan gates in docs/10 section 7 and the safety rules in
the upstream kits. These are RAM-only candidates: a cold boot (battery pull)
discards them, so the rollback is a power cycle, and nothing here may be written
to persistent storage.

| File | Layer | What it claims |
|---|---|---|
| outsz2560_a7cr_candidate_v1.json | movie size table | one RAM word 0x01A51F78: 3840x2160 -> 3840x2560, with guards |
| fhband_a7cr_candidate_v2.json | diagnostic test0 | read-out rows 23/24 and three matrix window bytes, plus 2 stored-record bytes per mode |
| ogbb_a7cr_candidate_v1.json | diagnostic test5 | sensor tables + picture records + 22 stored-record bytes per mode |
| ogsq_a7cr_candidate_v1.json | L5/L6 sensor design | sensor tables + picture records + stored records incl. the 2-byte sampling ratio |
| vwin_a7cr_candidate_v1.json | C16 fine window | five matrix words applied after L5; the file carries guidance guards only - their values must be recomputed from the post-L5 state before any write |

The stored-record parts depend on the camera's NTSC/PAL timing table; the variant
model and its guards are in tools/offline/data/record_variants_ntsc_pal.json and
tools/offline/data/record_variants_g0_expectations.json.

Licence: GPL-3.0-only with the upstream NOTICE terms; the designs are based on
Arcane Lantern's work and keep that credit. No Sony firmware or keys are
included; the firmware files the offsets refer to must be obtained separately
from official update packages.
