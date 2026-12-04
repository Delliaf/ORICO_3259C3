# GHIDRA — original W2 7702/DADF producer, branch and XDATA contract

Workstream W07 / GHIDRA issue #20, PR #21. This checkpoint expands actual original software semantic evidence rather than the structural numerator. Direct cross-review against latest EMU ef74883c9febd9d6a8fac320f840cd75593b11ab (W2 gateway 7702/DADF/C746/714E), W01 c2c7c68f655fb968cc5c8779e6fbf77573e91969. GHIDRA parent ad5fd4f54fa7e948b44c240141cb5cf7bd6a4634. All original binary and generated Ghidra C artifacts retained in role-isolated private server scratch, original unchanged.

## Pin and exact original instruction paths

Original logical W2 CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54, 29,363 classified instruction starts. Two bounded CPU CODE entries (not proven as naturally reached from device reset or hardware IRQ):

- W2 CPU 0xDADF: original MOV DPTR,#0x7E20; MOV A,#0x5A; MOVX @DPTR,A; MOV IRAM68,#0xC7; MOV IRAM69,#0x46; RET. Produces synthetic XDATA 0x7E20=0x5A and software callback pointer IRAM68:69=0xC746, irrespective of initial bit72.
- W2 CPU 0x7702: JNB software bit72,+3. If IRAM 0x2E bit2 is SET, original 0x7705 LJMP 0xDADF executes above producer. If CLEAR, original 0x7708 MOV DPTR,#0x3401; MOVX A,@DPTR; ORL A,#0x20; MOVX @DPTR,A; RET sets bit5 in explicitly supplied XDATA0x3401 byte and does not install C746 pointer.

Logical CPU addresses are not flash offsets. Software bit72 and 3401/7E20 XDATA meanings are not identified physical hardware lines. Prior EMU bounded gateway proceeds to C746 and possible D2DB under separately admitted XDATA000F status/dispatch input; THIS GHIDRA phase stops after the 7702/DADF RET. No real producer ingress, callback dispatcher admission, status source, IRQ, bus clock, reconnect, or physical power claim.

## Independent original CPU execution and full-state comparison

Four 8051 register banks x two DPS settings (DPTR0/DPTR1) x eight software initial masks x two independent background-byte seeds x three entry/bit scenarios = 384 fixtures. Synthetic original RET caller frame SP A2 before return and A0 after, all initial XDATA explicitly seeded.

- Older native interpreter commit 32d3483d59658f67408b1e9a729ee06882918d6b, cpu.c Git blob 9d415598e8aec1af21f6a8b890dcf1ed4c6e3820; actual Ghidra12.2 original-P-code using processor 8051:BE:16:JMS56x-W2-alu-experimental.
- 384/384 complete, 2,560 retired original machine instructions per engine. Original native/Ghidra full architectural case traces byte-identical including ACC, B, PSW (bank/parity), SP, DPTR0, DPTR1, DPS and all 256 IRAM bytes.
- Exact XDATA write/readback values at 7E20, 3401 and four neighbor sentinel cells (7E1F/7E21/3400/3402); original native bus accepts only explicit 3401 read and 7E20/3401 writes, each path checks exact access counts and final values. Ghidra executes original instructions and checks same bounded software-XDATA effects.
- Original trace SHA256 93d3dc0c2dad61d5d3595f2c8f6c9251c6a498b0146e2171bf38b5dba7e5b00f, Ghidra and repeated original native byte-identical.

CURRENT EMU independently cross-checked: latest branch ef74883c9febd9d6a8fac320f840cd75593b11ab, native CPU blob 8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596, matching pinned headers, produces identical 384-case architectural trace. Full owner-private wrapper refuses either interpreter blob mismatch, original CODE hash mismatch, or unexpected Ghidra C source hash.

## New actual Ghidra C extraction and scoped C comparison

Fresh original Ghidra12.2 ClassifiedDecompile.java emits two original RET-shaped diagnostic entry bodies: 7702 has 13 instruction memberships (including DADF tail), DADF has 6. Actual original output C roots 2/2 completed, zero failures; original full 343,054 P-code operations and 32,317 raw CFG edges byte-identical to earlier saved full original exports. Source byte hashes pinned: 7702.c SHA256 1e3e4bfe4944bef87032b2cbbfb6db31ab26d3cb46b54186f24f85019aca9046; DADF.c SHA256 8a891e3360dd8ad45fec290159aeb03594362a5255d712bb6a5a1a2af05f3984.

Decompiler emits literal 8051 XDATA pointer casts (not directly host-dereferenceable) and undefined incoming DPS local. A private **strictly reversible adapter** modifies only these bindings, with exact reverse identity proofs and source SHA gates: five explicit substitutions in 7702.c, three in DADF.c. XDATA address constants map to a private 64 KiB fixture and in_JM_DPSEL receives supplied DPS0/1. This is ADAPTED original generated C, not unmodified firmware-target-compiled C. GCC13.3 warnings-as-errors build of otherwise identical emitted bodies matches original native all 256 IRAM bytes and six observed XDATA locations in all 384 scenarios. Original C is regenerated fresh during the full reproducible wrapper run.

**Concrete ABI warning to W08:** the C emissions describe 7702/DADF XDATA/IRAM assignments but do not explicitly express all original machine ACC, selected DPTR and PSW parity effects. Original native/Ghidra independent execution proves these register changes. The host-compiled adapted C matches MEMORY effects only; not full target ISA ABI, return frame or C callable signature. It cannot safely replace machine routines until these missing register/stack semantics are independently restored and qualified.

Negative controls: wrong native IRAM oracle rejected by native; wrong Ghidra IRAM oracle rejected by P-code script; corrupted adapted-generated-C output rejected by independent memory comparator. Full clean run PASS with native repeat, latest EMU equality and all three mutants rejected. Exact sanitized aggregate is w2-gateway-original-results.json. No original CODE, full trace, or generated C body published.

## Reproduce privately

    sh test_original_w2_gateway_semantics.sh GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE FRESH_PRIVATE_OUTPUT

Runs exact original/code/core and original-C SHA gates; exports full Ghidra C from classified W2 code; verifies original raw P-code/CFG byte identity; reversibly adapts XDATA/DPS references; compiles native and adapted original C with GCC; executes original Ghidra P-code; compares full architecture and scoped memory, repeats native, compares current EMU, and rejects all three wrong-result controls. Full source, private C, original CODE and output remain GHIDRA role scratch gateway-full-final.UnZcSm/results.

No change to structural coverage: 53,799/54,544 (98.63%), 745 remaining original classified starts. These two source exports came from instructions previously counted in the structural union. Existing 1,449 rooted ordinary source candidates and 439 distinct jump diagnostic C fragments remain separate; this adds TWO bounded original RET-shaped C entry candidates with source-effect evidence, NOT two production ABI-approved functions. Prior 20 short generated-C software-body memory-effect suites unchanged.

Next: validate original C746 return/dispatch with scoped XDATA status observer, connect to real event precursor if independent W01/EMU/DIAG proof becomes available, and qualify register/stack/DPTR ABI before build integration. Keep F03/F05 and G0-G6/EQ physical/release blockers fully open.
