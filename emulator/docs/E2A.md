# E2a — 2026-12-02 — explicit XDATA, experimental dual DPTR, replay

Issue #15; PR #16; parent checkpoint 6ab7d4cb0694b6f20b6ebdfb25b438fabdfa9f94; source/test checkpoint 86700f5c139ec2dd489e1814e0f81dd9d6d1c272. Base main db5264c15f0b27717d10fb68461862c2f5b2a668.
Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. No firmware changes, hardware I/O or proprietary images.

## Evidence and implementation

- Phase15 W2 fixed-pair hypothesis, [w2_cpu.h](https://github.com/Delliaf/ORICO_3259C3/blob/ef13b3b33b6c2e66b54626c4b31a0d10b224c133/research/boot/phase15/w2_cpu.h) blob 6c7860464dc5e1659d917b4a7964ca13b0fa9a16, cites Phase7 AB00/AB1C. Experimental profile uses SFR82/83 and 84/85 as two backing pairs, SFR86 selector 0 or 1. MOV DPTR,#imm16, INC DPTR, JMP @A+DPTR, MOVC @A+DPTR, MOVX @DPTR use selected pair. Direct byte accesses remain fixed-address. Invalid selector traps without CPU changes. Flat profile remains default. Evidence B for candidate mapping; synthetic tests A for implemented semantics only. MOVX @Ri high page remains unresolved (Phase16); no fallback.
- hardware/bus.py: explicit nonoverlapping XDATA ranges, source/confidence per range, reset value, read permission, write mask, failed-access trace and deterministic external byte-change events. No predefined real register map; no assumption that known XDATA addresses are ordinary RAM. Empty bus traps all accesses. Event changes may update read-only bytes; firmware writes cannot. No side-effectful read, W1C, FIFO or real MMIO semantics inferred.
- Native ABI v2 exposes optional XDATA callbacks and register restore. Unknown callback access stops without committing CPU state or advancing instruction tick; diagnostics record attempted read/write. Tick advances only on successful CPU instructions; events scheduled at tick N apply after instruction N, in insertion order at identical ticks. Tick is not hardware time, USB frames or 8051 machine cycles.
- In-memory snapshot includes CODE SHA256, CPU profile, PC, IRAM, SFR and optional BusState including profile hash, mapped values, tick, pending events, insertion counter and trace. Reject wrong image/profile/mapping/invalid selector. Repeat from snapshot gives identical trace and state in test. Snapshot is not a persistent portable file format or full device snapshot. User-provided bus implementations must obey callback side-effect contract; current Bus is deterministic. Not thread-safe. Trace kept in memory.
- CLI --profile dual-dptr-experimental selects explicit model. Bus configuration and snapshot available through Python API only. No default synthetic RAM mode.

## Reproduction

```sh
python -m emulator.tools.build --test
python -m emulator.runner /path/to/binaries_only.zip --bank 0 --window 2 --profile dual-dptr-experimental --steps 10000 --trace
```

API example (invented program/addresses; not an ORICO register assignment):

```python
from emulator.hardware.bus import Bus, Region
from emulator.runner import CpuSession
bus = Bus([Region(1, 1, 'synthetic fixture', reset=0)])
bus.schedule(1, 1, 5)
with CpuSession(bytes.fromhex('90 00 01 e0 04 f0 80 fe'), bus=bus) as cpu:
    start = cpu.snapshot()
    first = cpu.run(6, trace=True)
    cpu.restore(start)
    assert cpu.run(6, trace=True) == first
```

## Actual validation

Local Linux GCC 14.2.0, Python 3.13.5. Build with -std=c11 -O2 -Wall -Wextra -Werror -pedantic. Exit 0: prior 8 C groups / 567640 step-or-trap checks, 19/19 Python tests (six new E2a groups, including all 131072 selected DPTR increments plus 131072 loop branches; each selected value and inactive pair compared). Strict faults, write masks, permissions, invalid/overlapping ranges, equal-tick ordering, snapshot identity, deterministic replay, selected MOVX/MOVC/JMP, invalid selector and flat regression passed. C legacy suite with AddressSanitizer and UndefinedBehaviorSanitizer exit 0; new Python/native tests not run under sanitizers. Actual original SPI NOT RUN (not present in session); no real-fragment differential, cold boot or peripheral validation.

ATL existing disposable Python sandbox (Python 3.12.14) had no cc/gcc executable, single concurrent free-plan slot. No new sandbox, no stop of existing work, no data upload beyond emulator source/test files to isolated temporary directory. Re-ran exact published BusTests on ATL: 3/3 PASS, exit 0; native suite not run there. Temporary test directory removed automatically.

Six changed source/test blobs match local tested bytes:
- core/cpu.h 20fee52ddbb4b1bb91fa583853019f1dd3cf14d5
- core/cpu.c 0a8cdeca1bed2f9d22eef61bc79f8461e493ee3d
- core/session.c 1e40456bdd7e838242834192b2f3cd3dd9ffb462
- runner.py b0f170326606f6992dbccdfdfb7882a67fec3c60
- hardware/bus.py ef62ba315edaedf2a122f94cfba3b82507bf898f
- tests/test_e2.py 4638485fc4ca7ca7aaaa31559cc189d512e331ec

## Handoff

E2a is an infrastructure milestone, not hardware completion. Next E2b: explicitly model interrupt entry/return, priorities and pending events without claiming physical JMicron vector enables, then introduce explicit ROM and window map. Add fixture-driven register models only with pinned evidence and stop unknown accesses. Acquire original owner-local SPI archive for real trace and fragment comparison; Phase15/16 reference remains owner-local. E3 virtual disks, DMA/SATA, USB, power, timers/watchdog, persistent snapshot, actual cold boot and end-to-end scenarios remain open. No new F IDs or global index edits. Rollback: revert E2a emulator-only commits, ABI v1 restored with E1 source; never flash.
