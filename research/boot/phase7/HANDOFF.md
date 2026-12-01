# W01 phase7 HANDOFF

Existing PR #14, branch research/W01-mptool-deep, parent b932e6e0ac91b2db5ce2c963fc8f6e19e3904dd6. Baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Read REPORT_PHASE7_RU.md, selected_pseudo.c, semantic_map.csv. No new F IDs, firmware or device changes. Original binary remains owner-local.

Reproduce from archive root with Python 3.13.5:
```
PYTHONPATH=phase5/completion:phase5:phase4:phase3:phase2:research/tools python phase7/transport.py /path/binaries_only.zip phase2/audit.py phase7/out
```
Repo: PYTHONPATH=research/boot/phase5/completion:research/boot/phase5:research/boot/phase4:research/boot/phase3:research/boot/phase2:research/boot; script research/boot/phase7/transport.py and tools/audit.py. Output outside Git. Expected 11/11 tests, 62051 bounded cases; same summary and two CSV tables. Runtime may differ. Tests are partial original instruction VM, not hardware simulation. 4608 record-selection cases include alternate slot occupied; no second occupancy check in fragment, but do not assert a real bug.

Next W01/W04: trace all 64 records' consumers, release and bounds, 4B00..03 bitmap and 4B04..05 status consumers, ATA command/taskfile path incl 4C07 and 6318/638C, 5040/0100, wait/completion via 6387/7094/7096/7097/7043; follow B781 and CBAD to real success/error. Verify FUA/NCQ ordering through actual protocol descriptors, not just response construction. W05: 6E5D,7391,8721, 35B2/B3→721D/7F5D, FDDD/FDDC selection in W1; preserve recovery. W06: actual GPIO/rail, board/chip marking, isolated physical proof, no live operations without approval. Window1/2 physical CPU map, ROM and cross-block communication remain unresolved. No new build, no merge. Independent review required.
