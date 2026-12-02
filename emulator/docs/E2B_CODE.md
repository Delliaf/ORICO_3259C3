# E2b-CODE — 2026-12-02 — sparse CODE, unknown ROM boundaries, context identity

Issue #15; PR #16; parent 88361c98006b15f97f0ca47c513446958bd9c873; source/test checkpoint d2d6289cb890263393fbfc10480c27ee393123e1. PR base db5264c15f0b27717d10fb68461862c2f5b2a668. Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Current main AGENTS.md blob 619c9bf636c4dd3d06ae2ca2b6f1546baf87fb0b, WORKSTREAMS.md blob 394a280d790e486bbf1863985281138f84828276 unchanged from E2b-IRQ. Live W01 PR14 head ef13b3b33b6c2e66b54626c4b31a0d10b224c133 and Phase16 handoff unchanged. Reviewed PR16 new Ghidra setup handoff; no new silicon evidence. No owner-local SPI available for this experiment. Root coordination untouched.

## Implementation and evidence

- memory/code_map.py immutable Segment and CodeMap: explicit 16-bit CPU intervals, source and context identity, no overlap, three byte kinds (0 unmapped, 1 supplied, 2 explicitly declared unresolved mask ROM). Full 64 KiB map materialized per session. Zero backing bytes in holes/ROM are never executable or readable by MOVC. No default physical ROM range assumed.
- Native ABI v4 copies bytes and kind map into session. Opcode, operand and MOVC reads use the same checked fetch path. Traps distinguish unknown-mask-rom from unmapped-code and preserve CPU state. LCALL with missing operand does not push a return address. Valid jump/call into unknown range completes the instruction; subsequent fetch traps (not invented ROM behavior). IRQ entry checks target kind before stack write or request acknowledgment.
- CodeMap.image_view constructs explicitly selected bank/window/CPU-base view from verified Image. Default W2 range ends at CPU DF64 (architecture.md / audit 0.1); tail is *unmapped*, not classified as ROM or free space. Caller may explicitly specify unresolved intervals. Flat default offset-zero mapping remains experimental, no dynamic hardware bank switch. CLI/probe now uses CodeMap.image_view and reports code_map_sha256. Map digest includes bytes, kinds, source and context, so snapshots cannot cross bank/window contexts even when bytes match. No raw image content emitted.
- Legacy byte-array API still supported; unchanged Phase14 helper header. No physical ROM execution, reset, controller timers, cycle model or bank-register semantics. A = synthetic tests; C = physical map/ROM. Not a complete boot emulator.

Example (synthetic only):
```python
from emulator.memory.code_map import CodeMap, Segment
from emulator.runner import CpuSession
m = CodeMap((Segment(0,3,'fixture',bytes.fromhex('02 40 00')),
             Segment(0x4000,16,'unresolved candidate ROM')), 'synthetic')
with CpuSession(m) as cpu:
    assert cpu.step()['reason'] == 'ok'
    assert cpu.step()['reason'] == 'unknown-mask-rom'
```

## Validation

ATL temporal-dev-server /workspace/orico-lab/e2b-code, isolated copy of e2b-irq; GCC 14.2.0, Python 3.13.5. Original directory preserved. 
`python3 -m emulator.tools.build --test`: exit 0, 9 C groups / 567644 step-or-trap checks (4 new), 32/32 Python groups (7 new, 14.499 s). New tests: exhaustive 65536-address native fetch kind check, sparse jump, operand atomicity, PC/DPTR MOVC and address wrap, unknown IRQ vector, invalid/overlapping ranges, bank/window identity and W2 tail. 
`gcc -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu_san && emulator/build/test_cpu_san`: exit 0, 9 groups / 567644 checks including mapped-code C tests. Python/session callback paths not sanitizer-instrumented. No original SPI, physical controller or uCsim differential run in this checkpoint. No hardware I/O; no CI workflow modifications.

Tested blobs:
- core/cpu.c e8551f186fbfa76a073ca25f9031c4cb376c772f
- core/cpu.h 95dc38f708eb0dc91196a07b686023e78900f0bc
- core/session.c ccffcdd4b5b6137ec6bd9a56a5b0e4b54c5397b9
- runner.py 62b6c48d913c8cc87548837e296413a98921d3b4
- memory/code_map.py b4d1d494b25b0c4c73d7a9b59307ed1942b29779
- tests/test_code_map.py e0220771cc135605345d05eaab2cf510c9e4e0cc
- tests/test_cpu.c 7319306016dd52bced43f6ddb18a261fd6634eb5

## Handoff

Next: explicit reset policies (cold/warm distinction without inventing retention), standard 8051 differential SDCC/uCsim fixture, then evidence-linked timers and controller mapping. No automatic hardware bank selection until documented; do not make unsupported ROM return stubs. Physical firmware boot and full E3/E4 remain open. Rollback by reverting E2b-CODE commits in reverse order, restoring ABI 3. No merge or release authorization.
