# W1 nested direct-call stack contracts — 2026-12-03

W07 #20 / PR21, parent eef9f401a19d8342fdf9e3e3415444b4fd5e1e59. Same main and original/evidence pins as W1_SCHEDULER_FRAME.md. Local-only Python3.13, original backups and both W1 checks reverified, full archived classification rows verified. No ATL, new workflow, or original data in CI. Dependency advances during this experiment: DIAG45b06921311c8a23c21068c963bf6f39481974de ring producer report, W01 bbd88c58baff1f0e3b6562bf44b4ed44bb90e036 J3j, emulator39abdf7a662fa75c7b54095bc21cb8c719465278 and W08 812428ea2f609b5fad11895fecf6dbf22db1237d announced in #17; not used in this pinned static experiment. No new conclusions about their changes.

New w1_nested_frames.py enumerates all classified direct CALL targets (including archived orphan boundaries, hence inventory differs from Ghidra graph). Recomputes encoded LJMP/LCALL/AJMP/ACALL/relative branches and verifies archived direct target fields. Each entry separately checks every explicit branch successor and recursively summarizes callees with ordinary RET. Only intact upper-IRAM frame at A1/A2, entry SP=A2, no IRQ, no physical SFR or mapping effects. Direct lower IRAM and CPU register writes cannot overlap upper frame under model. Push/pop balanced, nested call stack adds two bytes; no wrap. Cycles, indirect IRAM writes, explicit SP writes, paged operations, external SFR writes, special exits, unknown targets and budget violations fail closed. Refusal report gives first encountered reason, not exhaustive defects. CPU instruction semantics and input addresses are modeled assumptions; MOVC and ordinary XDATA reads not qualified for physical bus or bounds. Strict tier rejects external stores; isolated-XDATA tier permits MOVX @DPTR,A only as separate memory with no CPU/IRAM side effects. Never use latter to infer device safety or real side effects. Static contracts are not new register ABI masks; no full execution of these entries.

| view | call targets | strict accepted | strict nested | isolated-XDATA accepted | isolated-XDATA nested |
|---|---:|---:|---:|---:|---:|
| W1b0 |619|252|3|449|22|
| W1b1 |120|14|0|59|6|

266 strict accepted (3 nested), 508 isolated-XDATA (28 nested). These tiers overlap, do not add them. Max nested additional bytes strict2, isolated4, max call depth2 in b0. Remaining 231 rejected in isolated tier, 473 strict. Bounds are for accepted contexts only, not global worst-case stack. Two exact local runs and 9 synthetic checks (balanced nested fixture, unsafe exclusions, isolated-XDATA acceptance); syntax pass. Source SHA256 935623e9b69f84b752d77f58a961b40e6e37bf7b0852063f94b47df971eaf3b0, exact Git blob907ce4d127452d59ca2379597df49328c30e0fdd. Aggregate SHA256 b786fa628bfe7a94973df90937a8eb395af32500ff8b3b57ddaedf55a6195d74. Per-entry hashes, no full original listings or original bytes committed. Need independent P-code/native replay and explicit per-entry register masks before Ghidra ABI annotations. No physical or release claim.

    python3 w1_nested_frames.py --selftest
    python3 w1_nested_frames.py PRIVATE_PHASE16.zip PRIVATE_BACKUP.zip

Next consume new DIAG ring topology evidence, qualify accepted nested bodies against independent original execution, and complete computed-dispatch inventories. No firmware, hardware, lifecycle, sibling, merge or release actions.
