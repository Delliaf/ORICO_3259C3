# W01 phase3 HANDOFF

Existing PR #14, branch research/W01-mptool-deep, parent 547bf0124fdd5fb8ab8578b2b963fdf95a481b12. Baseline hash 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Read REPORT_PHASE3_RU.md; selected_pseudo.c; out/summary.json and tests.txt. No changes to firmware or device. Prior research preserved.

Run from full archive root using owner-local inputs, Python 3.13.5:
```
PYTHONPATH=phase2:research/tools python phase3/phase3.py phase2/audit.py /path/binaries_only.zip /path/FwUpdateTool_v1_19_17_6.zip /path/JMMassProd2_v1_16_14_1.exe phase3/out
PYTHONPATH=phase2:research/tools python phase3/phase3_checks.py phase2/audit.py /path/binaries_only.zip phase3/out
```
For repository root use PYTHONPATH=research/boot/phase2:research/boot, tools/audit.py, research/boot/phase3 scripts and owner-local output. 8 tests passed, including original instruction fragment execution; 602 synthetic combinations, not hardware. Full listings and decoded binaries remain local. Previous phase2 script unchanged.

Next bounded work: trace 95A5 caller; resolve 96/97 selector semantics before assigning SFR A2/A3 or B2/B3 to specific ports; remaining 7CE6 callsites and interrupt-mediated paths; use short factory diagnostic strings to establish additional symbols. W05: explicit W2 B899, D903, D2DB, D53F, D735, DDB8, DA38, D8C3 and 0002 bit4 candidate; trace to actual error/recovery behavior. W06: board rail control proof, polarity and physical measurements under approved isolated tests. Compare MFG deeper (370 instructions per vector-only sample, not exhaustive). W1 vs W2 CPU/ROM mapping, complete power paths, GPIO direction, Mask ROM, full NVRAM and host update path unresolved. Do not treat host/device power label as proof of physical HDD rail; no patch. No new F IDs. Independent review before integration.
