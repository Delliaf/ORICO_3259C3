# HANDOFF — W01 phase 2

Existing PR #14 / research/W01-mptool-deep. Parent 5e1702fc9f35f3be493f3bc24366a643d1872d34. Baseline hash 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Read REPORT_PHASE2_RU.md, named_functions.csv, vendor_fields.csv, selected_pseudo.c first. Previous phase artifacts preserved. Never flash or run vendor binaries; generated proprietary code/decoded blobs remain local.

Reproduce from archive root (Python 3.13.5; environment paths replace with actual locations):

```
python phase2/w1_flow.py phase2/audit.py local_only/decoded_bank0.bin local_only/decoded_bank1.bin phase2/out
python phase2/supplemental_maps.py phase2/audit.py local_only/decoded_bank0.bin local_only/decoded_bank1.bin phase2/out
PYTHONPATH=research/tools python phase2/vendor_compare.py /path/binaries_only.zip /path/FwUpdateTool_v1_19_17_6.zip /path/JMMassProd2_v1_16_14_1.exe /path/JMS56x-main/firmware phase2/audit.py phase2/out --extra-donor /path/jms561b_v8.1.3.6.bin
W01_AUDIT=phase2/audit.py W01_PHASE2_OUT=phase2/out PYTHONPATH=research/tools python phase2/test_phase2.py
```

7/7 tests passed. Vendor zip and original proprietary binaries not distributed in repo. Archive uses local input copies from owner, not public downloads. For GitHub reproduction use tools/audit.py and research/boot/window1_codec.py. No new F IDs.

Next: independently verify callback structure and every derived call edge; add table targets for 7CE6 only after proving code boundary, including return-continuation flow. Resolve indirect jumps in bank0 7CCB/93EB/A51A/A766/A87C/AB37/AB49/AB5B/AC2B/AC3A/AC58/AD4B and bank1 listed stops. Compare MFG code with W2 by normalized routines; map shared MMIO across stages. Trace DLL 10011640/1000FFA0/10002620 + GUI dynamic binding, identify actual 56x NVRAM field locations, not generic offsets. For donor acquire intact independent dump; never fill missing first KiB of pages. Coordinate W05/W06 for physical rail/GPIO proof; do not infer polarity or disable safety. Map CPU/ROM/active-bank behavior remains unresolved. Full C reconstruction not complete; low-level local pseudo listing + manual semantic sketches provided.
