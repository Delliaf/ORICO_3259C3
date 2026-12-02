# E2b-IRQ — 2026-12-02 — explicit interrupt entry, priority, RETI and replay

Issue #15; PR #16; parent efef63b5e3ddb0b6d5336c26baa075a906a6c629; source/test checkpoint af245242f35f89a45b9783cce2f69020bd314462. Existing PR base db5264c15f0b27717d10fb68461862c2f5b2a668. Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f.
Current main AGENTS.md blob 619c9bf636c4dd3d06ae2ca2b6f1546baf87fb0b, WORKSTREAMS.md blob 394a280d790e486bbf1863985281138f84828276; reviewed README, STATUS, ROADMAP, architecture/workflow, findings and audit. Live W01 PR14 head ef13b3b33b6c2e66b54626c4b31a0d10b224c133 and Phase15/16 issue handoffs inspected, unchanged from prior pin. No new physical IRQ evidence consumed. PR16 environment comment 7346042645 supplies independently verified E2a input in ATL. No owner-local SPI present in this input. No root coordination files modified.

## Contract

- Native ABI v3: emu_session_irq_enter checks target CODE bound before pushing current PC (low byte then high) and selecting vector. Invalid target traps without acknowledging pending interrupt or modifying CPU. Stack uses existing 8-bit SP/IRAM semantics.
- emu_step_context permits RETI only with explicit active interrupt context. RETI pops PC; Python controller retires the highest active priority. RET and RETI remain distinct. Existing emu_step and emu_step_profile without controller continue trapping RETI.
- hardware/irq.py: explicit source names/vectors and two priorities (0,1), global enable, per-source mask, edge-latched coalescing requests; highest priority then lowest vector wins. Higher priority preempts lower, equal priority blocks. Sources and pending/active state included in snapshots. No default sources or mapping to actual SFR bits. No implicit timer IRQ or automatic hardware flags.
- CpuSession(..., irq=controller) uses independent entry events. Entry consumes a run budget transition, not an instruction, does not advance XDATA instruction tick or add instruction coverage; report distinguishes irq_entries, steps, irq-entry and irq-return. Breakpoints checked before transitions. RETI advances tick like any successful instruction. Snapshots validate matching IRQ config and active priority ordering. Native library must be rebuilt (ABI 3).
- Limitations: this is a synthetic interrupt arbitration contract, not exact 8051 interrupt polling timing, IE/IP, SFR access, trigger level, pending flag acknowledgment, 8051 post-RETI inhibition or JMicron vector mapping. It does not validate ISR stack balance, real firmware nesting or hardware cycles. No mask ROM implementation yet. Evidence A only for the synthetic tested behavior; physical mapping C. No source-specific vector addresses asserted. All vectors in tests invented.

## Validation in ATL

Independent directory /workspace/orico-lab/e2b-irq in existing temporal-dev-server, copied pinned-E2a/emulator. Original pinned directory not changed. GCC 14.2.0, Python 3.13.5. No Temporal dependency, no server started, no workspace sharing with other workstreams. GitHub Actions remains canonical integration regression; no CI workflow modifications.

Command from e2b-irq: python3 -m emulator.tools.build --test
Final exit 0: 8 C groups, 567640 step/trap checks; 25/25 Python tests in 34.220 s (19 previous and 6 new IRQ groups). First run 24/25 due to incorrect test expectation (seventh transition entered deferred peer interrupt; eighth performs RETI); corrected expected budget/steps/tick, no controller changes. Six new tests cover nested higher priority, coalescing, masking, equal-priority arbitration, unmapped vector atomicity, RET vs RETI, IRQ snapshot identity and replay, bus clock and stack wrap.
Sanitizer command: gcc -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu_san && emulator/build/test_cpu_san
Exit 0, same 567640 checks. Sanitizer run covers legacy standalone C suite, not full Python callback/IRQ path.
Actual SPI execution, physical IRQ mapping, uCsim differential IRQ tests and timing NOT RUN. No hardware/device I/O.

Tested blobs:
- core/cpu.c bcbc29cac8cd212d4a57b71f329c36f320044697
- core/cpu.h 4355debd252c5e192bbec8c6f17e9314a6c030ad
- core/session.c 393ef2adcd8ed3f47a368c6b75326596d6f17e42
- runner.py b62d6aa9641e9298606f68854dd9944ad9737eef
- hardware/irq.py dcb5fab87e0cea098e525a48b859d3c2c1e21ed2
- tests/test_irq.py 94559ae8b60e0b11a744b55bd04633f2b9184fcc

## Resume

Next bounded E2b checkpoint: sparse CODE map, explicit unknown Mask ROM boundary (never return invented success), reset and bank/window context identity. Independent SDCC/uCsim fixture to validate standard 8051 IRQ/RETI behavior, record differences from deliberately synthetic arbitration and avoid claiming silicon equivalence. Then add evidence-bound controller events/timers. Virtual storage and SATA/USB remain separate E3/E4. Do not copy raw firmware into Git or ATL. Revert E2b IRQ commits to restore E2a ABI v2; no hardware rollback needed. No merge/release approval.
