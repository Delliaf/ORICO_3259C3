# W01 Phase16 handoff

Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Continue existing PR14; Phase16A 602248a66470dca2801feb81d30418b21a7256c4. Read REPORT_16A_RU.md and REPORT_16B_RU.md. Original inputs remain local, no new firmware image, no hardware operations.

From complete archive root:

```
python phase16/reproduce.py . /path/binaries_only.zip /new/empty/out --previous
make -C phase16/project host BUILD=/path/to/temp/host
make -C phase16/project target-probe BUILD=/path/to/temp/probe
```

First command includes Phase15 original-only assembly and Phase16 host tests. Omit --previous for Phase16 only. Third command is isolated prior ABI probe, currently BLOCKED by missing SDCC and sdas8051; no target firmware. Host projections deliberately separate from machine C reference. Never use successful FIS staging as proof of SATA completion. Nested D4B3/D724 guard behavior preserved, W05 should establish admissible entries and IRQ semantics.

Remaining: 362 global W1 unresolved (20 conditional orphan addresses separately established), W2 286 unknown bytes and 842 orphan candidates without proven entries; generic FE page source/Mask ROM and hardware ABI unresolved. Next: context-sensitive call/return summaries with pointer provenance and verified stack bounds; use new orphan catalog to search explicit producers, not arbitrary entry seeds; acquire verified SDCC+sdas8051 toolchain offline and test C/ASM calling convention and linker map; continue independent C for event mask, queue release, error paths with W04/W05. Preserve original UASP/BOT, SATA, SMART, TRIM, NCQ and error semantics. No new F IDs, release claims or deployment. W06/W08 validation gates remain mandatory.
