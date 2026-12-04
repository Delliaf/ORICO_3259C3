# W07 alias / ALU checkpoint — 2026-12-02

PR #21, issue #20, parent 731cc83679c1f5599fc02b9a19a4375336db3619. Governance main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e. Read W01 Phase22B.2 896851c8f3026b7f0f274aaab6e12cfb49d36879, emulator E4A-IE 65b08872614064d2c7afb3714243f69d423e98c4, latest issue handoffs. Scope tools/ghidra-jms56x only. Existing private isolated lab /workspace/orico-ghidra-w07-phase22-r2, active ATL sandbox orico-w01-phase21, Ghidra 12.2, Temurin 25.0.5.1+2, Python 3.13.5, GCC 15.2.0. No restart, package changes or W01 directory writes.

## Implementation and evidence
- New W1/W2 `JMS56x-W[12]-alias-experimental` execution languages. Rn operands resolve to INTMEM[(PSW & 0x18)+n]; Ri pointer uses same backing byte. Direct and indirect IRAM and stack share storage. W1 retains single DPTR; W2 retains fixed-pair DPTR candidate. Both retain opaque paged MOVX. Ghidra R0..R7 register objects are now detached placeholders, **not** architectural current-bank storage. For execution initialize/read INTMEM and PSW.
- SLEIGH bit operations use byte shifts on underlying INTMEM/SFR or ACC/B/PSW instead of detached BITS storage. A8 byte-bit consistency matches native E4A latch hypothesis. Other SFR bit mappings follow generic 8051 byte convention only; not verified MMIO semantics. Do not equate Ghidra backing stores with native strict bus policy. No actual IRQ-source binding, E8 model, timing or physical CODE map.
- New W1/W2 `JMS56x-W[12]-alu-experimental` execution languages inherit alias profile. Widened ADD/ADDC/SUBB and AC/CY/OV, parity on tested accumulator/PSW writes, do not overwrite user PSW F0/F1 as N/Z. DA arithmetic, DIV nonzero; explicit opaque jms_divzero on zero, matching native trap policy, not hardware behavior. POP SP decrement before destination assignment, MOV bit,C snapshots carry. Do not claim full ISA or every parity/alias corner proven. Prior stock, strict, page and SP profiles unchanged.
- `code_context.py` accepts explicit jms56x-w1-alias, jms56x-w2-alias, jms56x-w1-alu, jms56x-w2-alu. Tested original W2 prepare-only and rejection of wrong window before output creation.
- **Compiler spec remains generic and its Rn storage is invalid for new execution profile.** Do not treat generated C as correct ABI. Keep earlier analysis profiles for comparison; next implement explicitly validated per-function storage/ABI and context-aware analysis rather than silently promoting new execution variant as final decompiler.

## Actual tests
Both original W2 decoded views verified against baseline 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f via prior verified extraction; original IRQ script checks logical CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54 for each run. Private original/project outputs not committed.
- Alias regression: W1 alias, W2 alias, W1 ALU and W2 ALU each BANK_BIT_ALIAS_PASS checks=733177 steps=244048. Combined 2,932,708 assertions and 976,192 successful instructions (repeated regression, not unique opcode cases); 4 banks × 8 Rn, Ri alias including self-pointer and upper IRAM, all 256 byte values × all 8 bits × 16 IRAM bytes and A8, 7 bit operations. Expected unknown MOVX userop traps.
- Native differential: separately compile actual emulator cpu.c at pin above with cpu.h and w1_cpu.h (Git blob SHA verified); GCC strict flags. Native generated 590592 rows. Fixture SHA256 07bf3541704ac0152b9e6b86072bc19836e96a2844b5106d4ba87552d6ea3b12; reference SHA256 c3adca1526e42a1d43f959027fa02d3033146b0e99e5a8e3e25f8720b6fd433c. Both ALU profiles independently execute Ghidra P-code and compare A,B,full PSW,next PC. NATIVE_ALU_COMPARE_PASS cases=590592 total=590592 stride=1 each: all byte pairs and both carry seeds ADD/ADDC/SUBB immediate, MUL and nonzero DIV, DA all A/CY/AC, MOV A immediate all pairs. 1,181,184 comparisons total. Other operand forms use same macros but not exhaustive; no uCsim rerun.
- Original W2 vectors 0003->976A,0013->7391,003B->6E5D,0043->8721. Standard stacked PC explicitly seeded; 4 PSW banks × 4 ACC seeds × 4 vectors per view. Stop *before* first unmodeled MOVX reads, matching E4A addresses 000E/7000/5004/7CE0. Prior alias profile per view 64 cases/3348 assertions/480 steps, 12 parity mismatches (expected recorded deficiency). ALU per view 64 cases/3349 assertions/480 steps, zero parity mismatches. Both banks identical bytes; no physical IRQ injection or full ISR execution.
- ALUEdgeTest W2 ALU: 7683 assertions, POP SP across 5 positions ×256 values, MOV C,C and MOV bit D7,C for both carry and all A, MOV PSW parity all A, expected DIV0 trap and unchanged A/B/PSW. PASS. Fixture bytes synthetic d0 81 a2 d7 92 d7 75 d0 08 84.
- Long connector invocations timed out/disconnected during sequential tests; subsequently inspected per-run PASS and import success markers. No false full runner exit-code claim. Each constituent test has confirmed markers; test_alias_alu.sh wrapper syntax checked, not executed as a single fresh invocation. Prior original dispatch/Dual DPTR/SPI suites not rerun with new memory-based register storage; their existing scripts seed detached registers and need adapting. W2 boot to E8 and new W1 Phase22 dispatch/SMART/IRQ paths NOT RUN. No complete original boot, no physical peripheral validation.

## Reproduce
Install in isolated Ghidra 12.2 via bootstrap-isolated.sh; set JAVA_HOME/PATH and separate Java home as previous ORIGINAL_PHASE20_B.md. Retrieve native core files from exact PR16 pin 65b08872614064d2c7afb3714243f69d423e98c4; runner verifies their Git blobs. Run:
```sh
sh test_alias_alu.sh "$G" "$NATIVE_CORE" "$NEW_PRIVATE_OUTPUT"
# Optional original IRQ tests only with owner-local verified input:
sh test_alias_alu.sh "$G" "$NATIVE_CORE" "$NEW_PRIVATE_OUTPUT2" "$SPI_ZIP" "$PINNED_E0_ROOT"
```
For edge test generate above synthetic 10-byte fixture and run headless W2 ALU, noanalysis, postScript ALUEdgeTest.java; require ALU_EDGE_PASS checks=7683. No public CI with original input.

## Verified source blob hashes
- install_alias_profiles.py 9f87290d49ba09e11c32c700cd7d32f1b57f2e88
- BankBitAliasTest.java 06bbc48546922daa12e3533215c7bddde3affc2f
- alias_fixture.py 6015e84e41241cde35d0018a237f45e84e883667
- OriginalIRQAliasProbe.java a687da3bb28388c5536f1e55ccfdae690be9802d
- install_alu_profiles.py ececebb61f8aace1223bd928972670826cbae1ee
- alu_native_reference.c 06e677d73d44d0c160c21b1f3e1a939298273f85
- NativeALUCompare.java f449f9564dfab7ce2c6d6d482ab57c243a025791
- code_context.py bfad94d7b52929ce80d80e2b4db4b6759b122394
- test_alias_alu.sh 7a9f2de0586629aef9bfa5ba4446e1f6b3b39e1f
- ALUEdgeTest.java ac1d2d87d06020943766ba829b5c00f6ec5a1551

Next: adapt original Phase20/21 probes to memory-backed Rn and byte A8; per-function ABI and graph/C export, context-sensitive dataflow and W01 Phase22 evidence. Native W08.2 interior entry review separate; no claim of release safety. Physical page/ROM/banks, device-specific SFRs/IRQ remain unresolved. No firmware or hardware operations, private outputs, changes outside owned path or merge/release approval.
