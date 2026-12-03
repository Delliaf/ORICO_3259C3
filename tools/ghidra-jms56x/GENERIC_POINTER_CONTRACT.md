# W2 generic pointer kind/address-space qualification (2026-12-03)

W07 #20 / PR21, parent 57226abaca4d5c072ca00249768681d853cfad78. Coordinator #17 comment7374089800 / recovery c9e5170, assigned existing ATL Running; no lifecycle actions. Main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e unchanged. Live W01/DIAG 43d0507a7b2592510398b22b7c380f988437a8b3 (Phase23J.3b, REPORT_CPU_PROJECTION), W05 c76d02a11a166d14575cc8366a5d54496fb364bc, W08 b216c487bacf16ff210628dc8c9d330964755ab9 W08.22, emulator fdb452a5a13a5bee858aa762e7b03b9e79056524 reviewed. DIAG corrected FA two full backups exact original; sampled MMIO/RAM non-atomic, not reset state or execution attestation. No W1 runtime RAM from image window. DIAG generic kind0 IRAM,1 XDATA,FE unresolved paged,253 other values CODE; direct known IRAM39 type writers only01/FF, indirect unknown.

Restored private original from authorized retained archive 02e86fadfa8a4565642de6768beb4f3325f31f56, checked ZIP/raw/header and both identical W2 views, same SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54. ALU profile restored in assigned Ghidra toolchain only. Native core at current emulator head has identical three blob pins as POINTER_WITNESSES.md.

Actual original 59F7 helper entry, synthetic return frame and IRAM, selected DPTR0/1, all256 kind bytes x4 PSW banks x2 DPS, plus 160 boundary fixtures (0/1/FE/FF kinds, banks,DPS, low pointer00/7F/80/E0/FF). Type0 reads IRAM by R1, including modeled upper IRAM distinct from direct SFR. Type1 reads XDATA. FE reaches 5A07 and native strict core rejects unresolved page (atomic fault; no bus). Other kinds read CODE. For DPS1, original MOV direct82/83 updates pair0, actual MOVX/MOVC uses selected pair1=4321 rather than generic pointer 40xx. This is a local conditional counterexample, not a proof of reachable DPS1 caller or physical dual-DPTR behavior. XDATA deliberately differs from CODE at same address. Native outputs relevant registers, full256 IRAM, address-space event and instruction count; no private traces committed.

Native actual run PASS: 2208 cases, 48 IRAM /48 XDATA /48 paged boundaries /2064 CODE, 17088 retired steps (fault attempts excluded). Trace SHA256 e020891b26b486738a1d1d7084542f6074bd766d8f935da349f85eeb916c9883. Source SHA256 1e1ac0663f793485803336bb2989a301fa315ee4169e426f4e81a1ec20065880. Ghidra comparison not yet completed at checkpoint. No IRQ, physical memory/page mapping, host-controlled pointer or global CODE safety claim.

    python3 generic_pointer_native.py PRIVATE_W2.bin PINNED_NATIVE_CORE PRIVATE_NATIVE.tsv

Next compare exact Ghidra state/event rows, separate FE stop from native trap, then actual pointer producer/consumer contracts. No firmware, hardware, lifecycle, sibling, merge or release actions.

## Ghidra independent execution and exact comparison

Actual Ghidra12.2 ALU profile, JDK25.0.5.1; GenericPointerReplay.java SHA256 c9a427566e84cd280054adcb68509d655972ce2e5f4565f074d43da69e556176. Native and Ghidra completed identical 2208 local cases,17088 retired steps,48 IRAM/48 XDATA/48 FE boundary/2064 CODE. Ghidra588868 checks, import and process exit0, cmp exit0. Complete emitted relevant-state/IRAM/event rows identical, trace SHA256 e020891b26b486738a1d1d7084542f6074bd766d8f935da349f85eeb916c9883. FE is a pre-instruction stop in Ghidra, atomic rejected page access in native; not equivalent fault execution. Both use explicit experimental CPU semantics, no actual silicon or IRQ proof. No generated trace committed. All43 global CODE domains retain TOP; no new release gate clearance.

    analyzeHeadless PRIVATE_PROJECTS generic-pointer -import PRIVATE_W2.bin -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis -max-cpu 1 -scriptPath W07_TOOL_DIR -postScript GenericPointerReplay.java PRIVATE_GHIDRA.tsv -deleteProject
    cmp PRIVATE_NATIVE.tsv PRIVATE_GHIDRA.tsv

Next actual original caller prefixes, producer/consumer and shared tails.
