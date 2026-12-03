# DIAG.8p reproducibility amendment — unified three-mode runner

2026-12-04; additive evidence to REPORT_DIAG8P.md, original commit bc98886573d5558bbc305ff961ac7245cb0109a6. No source modification, new device operation or changed release disposition. After initial 8p validation, **all three exact-site experimental profiles** were rerun with the **same already-committed** `native_reconnect_8p.py` blob 4b0a7bf2a12ae3a775542d04e5a9aa649f11b8cc, avoiding any dependence on the previously used scratch-only intermediate classifier. Exact pinned `scoped_sfr_probe_8p.py` was used to reconstruct each profile and rebuild the native ABI15 library. Original stock image and EMU CPU source pins unchanged.

| Mode | Completed reconnect | Strict refusals | Timer-prefix follow-ups | Result SHA256 |
| --- | ---: | ---: | ---: | --- |
| `none` | 0 | 512; DD2C:8D=256, DDCB:8D=256 | 0 | `542c499fe1971faaa3808a8f2f4800d1373874521417e87164c0b77774323bff` |
| `th1-only` | 256 | 256; 0031:E8 | 256 | `3ab204812bb112d37f5a768cf07e2915786294efa5493b71ad6fd9ffa0864c1e` |
| `two-site` | 512 | 0 | 512 | `c5d3224f204a4c3de4e2030c0c1d74160036f44987c7abf59b02703d6843160b` |

Reproduction in the disposable DIAG scratch only (from pinned EMU source plus separately verified owner original ZIP):
```sh
for mode in none th1-only two-site; do
  python3 -B scoped_sfr_probe_8p.py cpu_before.c emulator/core/cpu.c --mode "$mode"
  python3 -B -m emulator.tools.build
  python3 -B native_reconnect_8p.py ORIGINAL_ARCHIVE > "unified_$mode.json"
done
python3 -B native_sfr_guard_8p.py ORIGINAL_ARCHIVE
python3 -B native_reconnect_8p.py ORIGINAL_ARCHIVE --wrong-report-oracle # expected fail; after two-site build
```
`cpu_before.c` is the immutable pinned original EMU cpu.c, and `emulator/core/cpu.c` is a private copied scratch file, never a shared worktree file. All three profiles have same original input and case matrix; original normal event timing and actual peripheral behavior remain outside proof. Existing F03/F05 and EQ gates unchanged.
