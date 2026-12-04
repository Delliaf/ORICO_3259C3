# Phase 13 handoff — Window 1 machine-level reconstruction

Existing PR #14, W01 issue #1, parent b3e4d8abbb05e61953be84ea01ef5f5a4d0d159d. See REPORT_PHASE13_RU.md for scope and acceptance. Owner-local archive root:

```sh
export PYTHONPATH=phase12:phase10:phase5/completion:phase5:phase4:phase3:phase2:research/tools
python phase13/window1_closure.py /path/binaries_only.zip phase2/audit.py /new/output
PYTHONPATH=phase2:research/tools python phase13/test_assembler.py phase2/audit.py
PYTHONPATH=research/tools python phase13/assemble_w1.py phase2/audit.py /path/binaries_only.zip /new/output
```

Repo root: prepend research/boot/ to phase paths; replace research/tools with research/boot; use tools/audit.py. Baseline archive must be the two matching original backups/header, SHA 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. The CLI verifies the original in memory, intentionally writes no firmware image. Full instruction/data-bearing listings and IR stay owner-local. For a second run use empty directory; compare all 12 generated outputs. No hardware commands, no vendor executable invocation. Prior complete reproduction instructions in consolidated/REPRODUCE.md and reproduce_phase12.py. Final full archive preserves all historical files; latest manifest SHA256SUMS_PHASE13_UNIFIED.txt.

Machine-level closure: 25181 instructions re-encoded; all 54776 payload bytes plus two CRC words represented. Candidate CFG coverage unchanged; 18 orphan procedures with no established external incoming edge, 23 isolated RET bytes. 25 indirect JMP sites indexed, dynamic target sets incomplete. 4318 MOVX sites, 3139 local constant addresses, 1179 unresolved; SFR map explicit operands only. All 138534 bounded scenarios pass; assembler 16320 synthetic encodings + 7 rejection checks; roundtrip of both text files exact. No claim independent hardware semantics or standalone replacement. W05/W06/W04/W08 retain gates. Future work should target remaining hardware/ROM interface, dynamic address provenance and end-to-end verification, not artificially increase disassembly coverage.
