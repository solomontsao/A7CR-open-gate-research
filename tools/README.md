# Tools

These scripts assume you already have the extracted modules on disk (`appFw.so`, `libmpr.so`, `cpapp-b.bin`, `av-cam.bin`). They do **not** decrypt or extract anything themselves.

## `analysis/`

| Script | Purpose |
|---|---|
| `nf8fat.py`, `fat12.py` | parse the FAT12 CP/system partitions inside `nflasha3` / `nflasha8` |
| `cpappb_extract.py`, `ext_cpapp.py` | pull `cpapp-b.bin` out of those partitions |
| `avcam_extract.py` | pull `av-cam.bin` out of the FAT12 `/system` partition |
| `dmmcfg2.py` | parse `DmmCfg.bin` id/unit tables |
| `sweep_table.py`, `find_table2.py` | locate the custom-key table by record-shape fingerprints |
| `compare_shape.py` | structural shape-match between bodies |
| `align_cpapp.py`, `align_metrics.py` | cross-body alignment / delta profiling |
| `find_vwin.py`, `vwin_census.py` | locate and census the sensor register matrix |

## `emu/`

| Script | Purpose |
|---|---|
| `emu_core.py` | Unicorn harness: mapping, ARM/Thumb switching, stop criteria |
| `static_triage.py` | static stub plan with confidence levels (`static_triage.json`) |
| `watch.py` | write ledger: five states, real/phantom split, guard rules |
| `entry_check.py` | entry-point mode determination and reachability scan |

Dependencies: `unicorn`, `capstone`, `pycryptodomex` (only if you extend the extraction path), `pyelftools`.

```bash
python tools/emu/watch.py --engine builtin --layer precise --limit 100000
# expected: ABORTED, instrs=28, fault %0x10897c (reads 0x03E42001)
```

That single run is the cheapest sanity check: it proves your load base (`0x108000`), mode (ARM) and mapping are consistent. If it does not reproduce, something upstream is off.
