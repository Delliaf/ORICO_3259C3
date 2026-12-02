# E2b-RESET / differential — 2026-12-02

Issue #15; PR #16; parent 93fe73f7deeaf423430eb3cf163f443cbf5d94bb; source/test checkpoint ef0369ab30bd92377507984786d2bbb5bf0b2584. PR base db5264c15f0b27717d10fb68461862c2f5b2a668. Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Current main AGENTS blob 619c9bf636c4dd3d06ae2ca2b6f1546baf87fb0b, WORKSTREAMS blob 394a280d790e486bbf1863985281138f84828276; W01 PR14 head ef13b3b33b6c2e66b54626c4b31a0d10b224c133 and Phase16 handoff unchanged. No new physical reset evidence. No owner-local SPI available.

## Model
Explicit ResetPolicy uses the snapshot/restore validation path, so invalid profile values fail before state modification. Synthetic COLD clears IRAM and resets mapped XDATA to each region's configured reset value; synthetic WARM preserves both. Both reset PC and SFRs to specified values (SP=7 by default), recompute accumulator parity, clear pending bus events, disable and clear IRQ state. Instruction tick, event serial, trace and CODE identity persist; reset logged. Custom reset values and PC permitted; unknown target faults at fetch. These are deliberately configurable synthetic policies, not claims of silicon retention, hardware reset values, power domains or timing. ABI remains 4. No physical I/O.

## Validation
ATL temporal-dev-server, isolated /workspace/orico-lab/e2b-reset copied from e2b-code. GCC 14.2.0, Python 3.13.5, uCsim 0.8.15. 
- python3 -m emulator.tools.build --test: exit 0, 35/35 Python tests (14.537s), 9 C groups / 567644 checks.
- python3 -m emulator.tools.differential: exit 0, 264 independently executed synthetic one-instruction cases. 6 immediate ALU opcodes, 9 accumulator opcodes, explicit initial A/carry/parity, seed 565, PC/A/PSW mask 0xc5 compared to uCsim. First output parser counted 142/264 due to interleaved command echo; corrected to extract step register display; all 264 matched. No CPU source changes needed. Not a complete ISA/IRQ/timing comparison.
- gcc -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu_san && emulator/build/test_cpu_san: exit 0, 567644 C checks. Not Python callback sanitizer coverage.
- SDCC compiled-program comparison and original SPI NOT RUN. All fixtures synthetic.
Tested blob hashes: runner.py 106453c3bf63dffd62721134968c656f1d65c84c; hardware/reset.py 2663e4ab168427c251584c275d6b46f0afd8b647; tests/test_reset.py 95d4f8d795346f8f44c1b7bd9779cb719a07b38c; tools/differential.py d5f6af92fbe08bf40883885a0e9bc1a0288dfa41.

## Handoff
Next E3 storage primitive: isolated virtual media, sector bounds, explicit volatile cache, FUA/FLUSH and power loss, fault propagation, two independent instances. Still open: real CPU extensions/timers, JMicron MMIO/ROM/bank switch, USB/SATA/DMA integration, real SPI boot and scenario acceptance. No firmware changes, no merge/release, no CI config edits. Rollback by reverting the bounded source/docs commits.
