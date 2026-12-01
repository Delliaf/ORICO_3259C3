# W01 phase6 HANDOFF

Existing PR #14 / research/W01-mptool-deep. Parent 7f6f33fdc6839a1b19aeda96844911160537d336, baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Read REPORT_PHASE6_RU.md and selected_pseudo.c. W1 decoded offsets only, W2 CPU. No firmware/hardware modifications or new F IDs. No full SoC simulation or release.

Reproduce from archive root, Python 3.13.5, using owner-local binaries_only.zip (not distributed here):
```
PYTHONPATH=phase5/completion:phase5:phase4:phase3:phase2:research/tools python phase6/interrupts.py /path/binaries_only.zip phase2/audit.py phase6/out
```
Repo root: PYTHONPATH=research/boot/phase5/completion:research/boot/phase5:research/boot/phase4:research/boot/phase3:research/boot/phase2:research/boot; script research/boot/phase6/interrupts.py and tools/audit.py. Output outside Git. Expected 10 tests, 203607 bounded cases, 15 vector entries, graph unchanged (10922/3988/28562); compare CSV/JSON; duration may differ. `selector_refs_local.csv` is full mnemonic/byte evidence, owner-local only; no raw firmware committed. Alias control test is a negative survey, not disproof of all mapping schemes.

Handoff W05: W2 DCA2/DA0E (3422/3423, bit15), D2DB (resume or BB21), D53F→DF21→DC55/C09B, D5DA→D4EF→CC4F conditional + CD42→91F8, C428, BB21→002E; preserve command error/status behavior. W1 b0 9012 and b1 1CBF select 96 via port event registers (ordering proven with stubbed helpers); 59D3/0FB3 trace next. W06: physical reset/rail tests only by approval, preserve hardware protections. W01 next: determine hardware data channel and context semantics; compare W1/MFG/W2 around command descriptors, inspect 59D3/0FB3 and W2 7391/6E5D/8721 and remaining indirect paths, not infer physical mapping from shifted addresses. Full ROM and actual HDD rail mapping open. Review independently before integration.
