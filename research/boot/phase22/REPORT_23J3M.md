# Phase 23J.3m — response completion and timeout finalizer

W01 #1 / PR14; tested dependency e067a9032ba5e5a1a8f6c87128467cc2b5ffd160. AGENTS e21b543 / WORKSTREAMS713a8c2 / current4897c7d; reviewed DIAG W1 return handoff, emulator 029c0410371cf16b0604f9b6334a4a000c04dff8 contexts, Ghidra 9d6fd32a6b8fded4bd1db93fe9d3dd6466f4bfe5 inline dispatch, W05 a705602271ba91c191f8b054267f64aa25713c2b DIAG constraints, W08 cbf1d56e2560d9dac82106f6892d0b7020f01bb6 DIAG bench. Owner-local Phase16 manifest reverified; both original flash hashes 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Same generated W2 lift SHA256 449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463.

## Contracts
- BD50 reads XDATA5050.bit4; BD81 reads008A.bit7. Clear restores guard D713, resumes D44B if bit16 or schedules DF45 otherwise. Busy and7E1B nonzero retains callback. Busy with zero timer OR350C with80, then D7DF writes5050/5054=E0,5051=80 (BD50), or D8F3 writes008A=1,0 and007A=1,0 (BD81); restore guard and schedule DA1C.
- DA1C calls DC01: clear IRAM46 and XDATA3456/3508, clear bits14/11, select DF5F. Unlike DF45/D16B it preserves bit16 and does not clear an owner slot. DF5F is local RET, not proof hardware success or error delivery.
- C module reuses J3k jm_guard. Both W2 bank views; four PSW register-bank selections; busy/timer/resume/guard combinations and exhaustive flag22 byte for DA1C. Exact XDATA order, selected state, IE/E8, continuation and SP compared.

## Validation
2816 host C comparisons (384 BD50,384 BD81,2048 DA1C),1664 reads,4864 writes,39360 generated reference steps. Two identical reports, SHA256 9a879c87028b9cdd3547235cf19c5d8eee56a37b057b8083b8d1e204e4b73d29; timeout flag mutant OR40 instead of80 failed exit1 at BD50. Tested blobs 52ad6561f6c71c0453b9b1ca4dc4e558cc66e65c, bc5f38cb3888d6003f98b36d39cb8cc975dbbdb3, 260968c474a498b7150d1bd65c35c361164677f1. Dependency jm_w2_response_poll23.c exact blob fd54e10c32ab69ed35961690ee1bc6f5ec1a8783.
Reproduce: python3 research/boot/phase22/w2_response_complete23_test.py /owner-local/phase16 /owner-local/verified_flash.bin
Local GCC/Python, no ATL/manual CI/new workflow/private upload. Target SDCC, independent native, physical IRQ/USB and full scheduler not run. Next 4C42/7868/AF77/666A and composed response chain. No hardware/patch/merge/release.
