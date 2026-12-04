# E4A-W2-UART-HISTORY — deterministic replay repair

2026-12-03, PR16 / Issue15, parent 991ea2f0a464f8ee50b95cd734def4ec8795521e. Scope claim #15 comment7377525628. Recovered exact local files from the previous session. No change to native CPU code or original firmware. Live sibling heads W08 f62edd880cbc55e852e3224b82326a917271af55, W05 a1f210c429a2e0e5293a9a357fea3be1a623874f, W01/DIAG a04f20e2771801d125dac7d04258f8f32ee13d29, W07/Ghidra 386c1ebc7931f03f57cb6079311ac4e6b4218192; no sibling code consumed. Main AGENTS, WORKSTREAMS, coordination/current, STATUS and ARTIFACTS read; requested governance and roles files absent from main (404). Existing ownership unchanged.

## Defect and repair
Previous UartBoot.restore allowed incorrect completed-event delays and outstanding TX with TI already set, despite a superficially valid event order. New separate validate_uart_history validates history without mutation: strict event ordering, exact delay, legal profile-specific TX sites, no overlapping TX, pending derived from history, no overdue pending and SCON50 when a TX remains outstanding. The runtime adapter rejects a skipped completion tick instead of silently delivering late. Completion due exactly at the current instruction tick is legal and delivered before the next instruction. No tracked outstanding TX does not imply a specific SCON value. This is observation bookkeeping, not a physical UART clock model or a general validation of all CPU state.

## Verification
Local recovered test package contains exact UartState/UartBoot class extracted from the integrated adapter and test doubles for CPU/bus; it does not import/run the full native CPU library. Command from local package root:
    python3 -m unittest emulator.tests.test_uart_events -v

Exit 0, four groups PASS (repeated in this turn, 0.007 s).
- 2988 positive history validations across 3 profiles, six delays, 3 starting ticks, 0..4 TXs plus withheld completion.
- 702 invalid timing/history mutations rejected (54 fixtures x13).
- Additional malformed type/profile controls and mocked adapter atomic rejection, boundary replay, skipped due tick rejection.
- Exact local helper Git blob 53384ba3340b53d61407942a194f01f2bcf00215, SHA256 872db5153763894cc922e8c3c9ef67578c999fe14a4352f659f82f2165edc582.
- Exact local tests Git blob 34e1a3de495474507a8dd769e426e089233d8f17, SHA256 cbad484f1b66d09bacff7095e5fcd64ec5b32cf7bf6a884976782e6c3b55fdc4.
- Integrated adapter blob ec0bdf1ebd2e154c2b236a28841da3a18d88004f, retains original imports, selector and matrix entrypoints. Isolated tested class SHA256 675937c76abf84dc0d1776ee767a4e8e3c31f3cd96add8cac63c060f80bb94c8.

ATL remains Stopped; no restart, no new workflows, no owner archive transfer. No full native regression after current changes (last qualified 149 Python / 598884 C); staged mode6 matrix NOT RUN. Next run native build --test, existing UART and B575 return matrices, then caller/foreground integration using actual reset state. No hardware qualification, firmware changes, joint W1/W2 or USB/SATA proof.
