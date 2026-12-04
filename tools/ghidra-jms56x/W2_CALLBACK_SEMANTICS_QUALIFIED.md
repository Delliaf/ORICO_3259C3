# GHIDRA — seven original W2 callback setter C bodies: scoped source-level qualification

Existing GHIDRA PR21 / issue20. Parent 6ed85486e81fcaf219d1daf65a0b01eb2b8dfb76. Owner priority is genuine semantic progress, not inflated structural coverage. This checkpoint validates **actual decompiler C source effects**, not a new structural-region count. No original full C, CODE or trace files published.

## Source and execution identity

Pinned owner-original logical W2 CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54, from original-plan/w2/code.bin in assigned GHIDRA private scratch, unchanged. Seven nontrivial ordinary callback pointer/bit setter roots are selected from the previous original W2 literal-callback expansion, all original emitted C source files pinned individually by exact SHA256 in test_w2_callback_semantics.sh; no reconstructed or edited C substituted.

Native interpreter: read-only snapshot of emulator/core/{cpu.c,cpu.h,w1_cpu.h} from EMU branch commit32d3483d59658f67408b1e9a729ee06882918d6b, exact Git blob IDs verified in wrapper. Ghidra: existing 12.2 PUBLIC JMS56x-W2-alu-experimental original instruction emulator. Third engine: **GCC compiled exact generated original Ghidra C files**, included from private prior Ghidra output directory, with explicitly bound IRAM globals only; no hand-rewritten function bodies, no target linker or unknown peripheral registers. GCC C11 strict -Wall -Wextra -Werror -pedantic. Script refuses altered input CODE, native core or generated C.

## What was qualified

| Original W2 entry | Bounded original source-level behavior |
|---|---|
| DEEC | Unconditional callback pointer pair write 68/69 |
| DEF3 | Unconditional callback pointer pair write 6C/6D |
| DD7C | If IRAM bit10 clear, write callback pair 5C/5D |
| DDA4 | If IRAM bit10 clear, write callback pair 54/55 |
| DE40 | Clear IRAM bit0C; write pointer pair 58/59 |
| DE49 | Clear IRAM bit13; write pointer pair 60/61 |
| D6B9 | If IRAM bit10 clear, set it and write both 6C/6D and 5C/5D |

Retaining native terminology: numbered 8051 IRAM bits refer to software bits, not proven physical signals. The 8051 machine code, Ghidra P-code and saved C all refer to the same owner-pinned W2 logical view. No actual callback dispatch target or producer reachability is proven by entering these functions explicitly.

## Independent qualification

Each of seven entries tested for 4 register banks, 2 DPTR selections, 8 bit-mask combinations, and 2 data seeds: **896 complete scenarios**. Actual original machine-code execution via pinned native core and Ghidra helper both retired **3136 instructions** and reached the exact synthetic RET caller sentinel with validated stack (SP A2 entry, A0 after return). For every case, compare complete 256-byte IRAM, ACC/B, PSW (including bank and parity), SP, both DPTRs and DPS; actual line-by-line architectural trace identical, SHA256 f76cbdb99420044cb4baa8aa2e4806edd4effb472984202c13fc1738d3023add.

Independently compiled exact private Ghidra C source with explicit symbolic IRAM bindings; the compiled C's **all 256 IRAM bytes match** native original for every one of the 896 cases. Compiled C does not model PSW, SP, DPTR, firmware linking or peripherals; only memory effects are claimed. Generated-C trace SHA256 114b66399d416ced9ec41eb65423f3e9b17f801ebd5d6d79186ce4fb50eccea1.

Native original full matrix repeated with identical trace. Three independent negative controls all rejected:
- Native byte-effect oracle intentionally wrong on first case.
- Compiled C output intentionally wrong on first case (independent comparator detected IRAM mismatch).
- Ghidra oracle intentionally wrong on first case (script error emitted, no PASS marker).

First attempt wrongly used SP A0 at a directly invoked RET body; that placed the seeded caller frame at A1/A2 above the active stack. Corrected setup to SP A2, verified RET restored SP A0; a **full clean qualification run after final code changes** completed with all positive and negative checks PASS. The initial incomplete run is not counted as evidence.

## Reproduce

The owner-only full wrapper:

    sh test_w2_callback_semantics.sh GHIDRA_ROOT ORIGINAL_W2_CODE PINNED_EMULATOR_CORE PRIVATE_GHIDRA_C_DIR NEW_PRIVATE_OUTPUT

Runs exact input hash preflight, fresh native/GCC build, private original-native and Ghidra actual execution, fresh original generated-C compile/run, byte-for-byte original-native/Ghidra state comparison, full memory comparison against generated C, deterministic repeat and all three negative controls. Private output is under GHIDRA role scratch callback-qualification-final.mCx5br/results; sanitized summary is w2-callback-semantics-results.json.

This is scoped **seven-function source effect equivalence under explicit fixtures**, not generic validation of all 1449 structurally extracted C candidates or the remaining ROM/IRQ/ABI, status delivery, actual controller clocks, physical disks, power gating or durable storage. Total structural coverage remains 45256/54544 classified starts (82.97%). No new firmware image, flash, hardware operation, CI secret upload, protection bypass, merge or formal AUDIT gate closure.

## Next substantive directions

Extend actual machine/native/Ghidra C agreement to further meaningful callback ownership, timer and command-state bodies with explicit side-effect and ABI scopes, including functions requiring bus fixtures; focus on the chain of producer -> callback installation -> dispatch rather than only adding speculative entry labels. Reconcile native/Ghidra limitations and conditional stack aliasing before proposing target link semantics. 
