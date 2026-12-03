# Phase 23J.3k — response polls and interrupt guard logical contracts

W01 #1 / PR14; input bbd88c58baff1f0e3b6562bf44b4ed44bb90e036. AGENTS e21b543 / WORKSTREAMS713a8c2 / current4897c7d; reviewed DIAG W1 ring handoff, emulator 39abdf7a662fa75c7b54095bc21cb8c719465278 fifth config, Ghidra eef9f401a19d8342fdf9e3e3415444b4fd5e1e59 scheduler frame, W05 980a54720b557e5ccd5e77089356f2da44f78d72 DIAG constraints handoff, W08 812428ea2f609b5fad11895fecf6dbf22db1237d DIAG bench. Original two local Flash passes SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f and generated W2 lift SHA256 449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463 verified.

## Contracts
- D49F / D713: active IRAM bit08; saves IE.0/EA to bits05/04 and E8 to IRAM6E. DC55 sets E8=2 and clears IE.0 and EA with intervening NOPs. Restore saved bits/E8, clear active flag. Active enter and inactive exit are no-ops (selected state).
- D4B3 / D724: analogous independent active bit0B, saved IE bits0A/09 and IRAM6F. Neither guard is a depth counter. Final-state logical reconstruction, not timing-equivalent masking or interrupt delivery. Nested arbitrary interleavings not established.
- C37F: reads7026.bit0. Clear resumes D44B when bit16 set, otherwise DF45. Busy and7E1B nonzero retains callback. Busy and timer zero OR350B with08, runs D9E4 (ordered reset writes7026,5050/54/51,008A,007A), continuation DA1C. No proof hardware reset effect or successful USB status.
- C5C0/C5E8 read502E/008B.bit7. Ready executes9ED8, staging length from502D/C or0089/88 according to bit00, destination3A00, control sequence and timer32/0A; next BD50/BD81. Not ready with timer nonzero retains callback; expired OR350C with02, D713 guard restore then DA1C. Actual transport association, downstream callbacks and endpoint completion open.
- Logical C comparisons check exact XDATA order/memory, response pointer54/55, IRAM46/22/20/21/6E/6F, IE/E8 and SP. Excludes scratch regs, transient SFR order/timing and IRQ delivery. No new firmware image.

## Validation
GCC14.2.0/Python3.13.5. 9600 individual guard comparisons (2400 each),2304 polling comparisons (768 each). Both W2 bank views, four register banks, selected initial masks/flags/readbacks/timers. 11904 total cases,5760 reads,10560 writes,125504 generated reference steps. Two identical JSON outputs; SHA256 3f07641b105e2833f5daaee337075bbf660dd6e851c01e7db29f92eaf26d1e94. Negative control retaining EA on guard enter rejected at D49F. Exact source/test/result blobs fd54e10c32ab69ed35961690ee1bc6f5ec1a8783, e6cca1e2dae694474c13574888cef5d353c5a1cc, 8e42e484416e7678bcc4c162db129a0c8784b3e1.
Reproduce: python3 research/boot/phase22/w2_response_poll23_test.py /owner-local/phase16 /owner-local/verified_flash.bin
No ATL, no manual CI dispatch or new workflow, no private upload. SDCC/link/native/Ghidra replay NOT RUN. Next 8E1F/A0C2, BD50/BD81/DA1C, guard nesting and 4C42 continuation, RPM valid bounds. No hardware/patch/merge/release.
