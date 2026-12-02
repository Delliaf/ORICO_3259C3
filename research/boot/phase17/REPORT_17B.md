# Phase 17B — independent C lifecycle projections and native SDCC validation

Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Both original 524288-byte backups match; header and W2 copies agree. Parent 682b36db0fefeef1ba820d9e365f38467e865b56. PR #14. Main coordination rules reviewed, pinned W04 7054865681ff33fa59e364786c3957a1742c7557, W05 787f7075db9b2cf72ec6f4cabb891ec4d00784ed, W07 ef0369ab30bd92377507984786d2bbb5bf0b2584 (E2B_CODE handoff read). No dependency implementation imported. Original data remained local.

## A — bounded original W2 machine behavior
All PC ranges are CPU addresses, flash +0x10000/+0x30000. Phase8 lifecycle VM, ordered XDATA trace; re-read actual original instructions, no replacement of the oracle. 
- A178..A1D0 with CCAC: priority of status bits 7/5/0 and error bits 7..1; bit02 selects 15/23 for bit6. CCAC writes 3488+IRAM40 only if IRAM40<15, but sets IRAM41=3/42=1 for nonzero code even if index invalid. D16B..D182 calls CCAC(0) only if IRAM42=0; DC01 clears IRAM46, XDATA3456/3508; clears bits14/11/16, continuation DF5E. Independent C keeps these effects.
- C685..C6AB stops at first nonzero 4B00..03; FF if none.
- B781..B7B9: type 34 -> 4C06=0; otherwise bit7C -> 4C06=1 and 3415 OR04; otherwise 7E19 zero -> 4C06=2 and 3415 OR10; nonzero wait leaves continuation intact. In first three cases continuation D883. No implication of successful ATA command.
- 77E0..7855: starting primary index 0..31 with derived pointer, state=3 and event bit absent; writes 3FE0/1 and 4B08/09, reads back byte index and record pointer, clears primary fields 0/1, reads +4, copies eight bytes from secondary only if marker nonzero, writes 78E5=80. Event mask and secondary not cleared. Uses independent Phase16 sequential copy. Exact local trace for bounded initial state, not asynchronous hardware/IRQ proof. No GOOD response emitted by these projections.
- Bus failure stops further accesses and returns diagnostic error; completed earlier writes not rolled back; negative fixtures are new host contract, not claims about original hardware.

Host: GCC strict warnings, 131072 status/error/bit02 cases (incl. invalid LUN and nonzero error flag), 256 event scans, 3072 FIS gate, 4800 guarded release = 139200 positive cases; 50 negative. Two independent output runs byte-identical. Tests verify ordered bus accesses, memory, selected IRAM/bit state and IE. Model is not whole CPU equivalence.

## Native target validation
SDCC 4.5.0 model-small compile-only backend: jm_lifecycle compiled (35 warnings), jm_status_code and test fixture zero warnings. Only pure status mapper linked and executed, not hardware modules. 633 byte isolated fixture, 131072 exhaustive target cases in uCsim C52; marker A5 and counter 00020000 at breakpoint 013B. First byte argument/result DPL; arguments 2/3 are static IRAM 10/11 at this link, stack starts 15. Original A178 instead reads R7/R5 and bit02 and calls CCAC; do not treat compiler function as binary-compatible entry. Reentrancy/IRQ preservation and real stack reservation remain unproved. Prior compile-only MOVX backend optimizes away failure checks; no use in real firmware.

Ghidra 12.2 headless on own generated synthetic target fixture: 49 instructions at 01F1; default decompiler produces void/single-parameter signature despite actual 3 args and byte return. Thus successful decompilation is not ABI proof. Native disassembly/linker and execution establish compiler probe behavior. Original firmware not imported into ATL; vendor original analyzed in local VM. No original/Ghidra binary upload or target firmware output.

## Reproduce / limits
From extracted owner-local archive root:
`python phase17/test_lifecycle.py . /path/binaries_only.zip /new/out`
`python3 phase17/verify_target.py . /new/out`
`python3 phase17/verify_native.py . /new/out --ghidra /path/to/analyzeHeadless`
Last two need SDCC and uCsim; optional Ghidra needs objcopy and Java. ATL staged Phase15/16 project files at pinned PR14 head. Temporary native executables deleted by scripts. No hardware commands, release, original image change, new F IDs or root coordination changes. W04/W05 retain ownership of durability/port isolation. Next: context-aware adapters for original calling convention and stack/IRQ constraints; independent 6841/event dispatch fragments; Ghidra original analysis only with authorized local input; remaining 362 W1 address domains, W2 286 unknown bytes and 842 orphan candidates and Mask ROM ABI remain open.
