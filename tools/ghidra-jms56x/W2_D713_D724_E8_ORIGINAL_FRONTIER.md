# GHIDRA — original W2 D713/D724 IE/E8 strict frontier versus Ghidra shadow model

Issue #20, PR #21. This stage independently cross-checks W01/DIAG's latest original D713/D724 E8 distinctions using *actual original Ghidra12.2 P-code* against older/current original native CPU executions. This is a **software-only source-code and finite emulator investigation**, not hardware qualification. No flash, USB command, controller interrupt, or data drive accessed.

Source pins: exact original W2 logical Ghidra CODE bytes 0000..DF64 (57,189 bytes) SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54; original Ghidra P-code TSV 343,054 ops SHA256 26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b; original Ghidra CFG 32,317 edges SHA256 372f4f528955a3ae7cdea985d9bfdd18f0c04b91960293589680bef6765259b8. Original binary/full P-code/complete case states remain only in the role's private scratch.

## Original SFR E8 byte-backed writer census

Independent original Ghidra P-code and decoded machine-byte scan finds **six explicit SFR E8 writers** in this bounded original W2 CODE window:

- PC 0031 writes immediate 03;
- A968, D4DF, DC55 each write immediate 02;
- D71E writes IRAM6E (actual opcode 85 6E E8);
- D72F writes IRAM6F (actual opcode 85 6F E8).

The last two are separate original code functions, not branches within one D713 code body. The original CFG has **19 direct LCALL D713**, **two direct LCALL D724**, plus one and five additional incoming branch edges, respectively. All six writer bytes and P-code COPY SFR:e8 records independently pinned. These are source-code inventory findings, not measured physical write semantics or a complete ROM/peripheral list. The scan does not infer a physical E8 register implementation.

## Exact original gated source instructions

Original CPU PC D713 executes JNB software bit08 (IRAM21.bit0) to its own D723 RET if clear. If set, it executes MOV C,bit05; MOV bitA8,C (IE bit0); MOV C,bit04; MOV bitAF,C (EA); and arrives at **D71E: MOV SFR E8,IRAM6E**. Original D721 CLR software bit08 and D723 RET are AFTER this frontier and are not executed in native gate-enabled cases.

Original CPU PC D724 executes JNB software bit0B (IRAM21.bit3) to D734 RET if clear. If set, it executes MOV C,bit0A; MOV bitA8,C; MOV C,bit09; MOV bitAF,C; then arrives at **D72F: MOV SFR E8,IRAM6F**. Original D732 CLR bit0B and D734 RET are AFTER this frontier; not executed in native gate-enabled cases. In both routines the PSW carry changes as a side effect of MOV C,bit, and IE0/EA takes the explicitly seeded software source-bit values before the E8 write.

The original W2 native CPU with explicit opt-in IE A8 byte-latch accepts known 8051 IE and EA instructions. It **refuses the E8 peripheral write atomically** at the exact original machine PC and preserves the entire CPU state at the point of refusal. This is proof of a conservative emulator/model boundary, **not** that the real JMS561U would trap, halt, crash or behave like an ordinary memory byte.

## Independent original CPU versus Ghidra P-code, guarded boundary

Separate original D713/D724 entry fixtures, original PSW banks0..3, software gate0/1, four source-bit combinations for IE0/EA, two initial IE seeds and two ACC backgrounds = **256 original scenarios**, each checked independently in the pinned older native CPU (commit 32d3483d59658f67408b1e9a729ee06882918d6b), current EMU native CPU blob8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596, and actual original Ghidra12.2 P-code.

- **128 gate0 cases**: real original JNB and RET execute, no E8 write attempted.
- **128 gate1 cases**: five actual original source/IE instructions execute, then the native model rejects the original E8 instruction at D71E/D72F with reason EMU_SFR and address E8 **without changing the original CPU**. Ghidra runs to exactly the same *pre-E8* instruction boundary and matches all source and IE/EA effects.
- **896 original machine instructions retired per independent engine** up to the exact gate/return/E8 boundaries; full case PC, ACC/B, PSW, SP, DPTR0, DPTR1, DPS, IE/EA, pretrap E8 and all256 IRAM bytes match **byte-for-byte** in all 256 scenarios. Exact trace SHA256 432f0ee7459c534fce7ea717b0aebd40185262f088d560e7fa798ccbf72f1134. Older native repeated exactly; two intentionally incorrect IE expected-value controls independently rejected by older native and Ghidra.
- To **diagnose a model discrepancy only**, Ghidra independently steps the original E8 instruction in all 128 gate-on cases *after* collecting the matching boundary trace. The generic P-code COPY SFR:e8 stores the seeded IRAM byte into a Ghidra shadow-SFR byte. These **128 Ghidra shadow writes are NOT original native accepted instructions** and provide **NO physical peripheral E8 write, reset/IRQ/ACK/enable or downstream firmware correctness proof**.

The model divergence is a concrete warning for firmware reverse engineering and W08: decompilation can accurately display an 8051 store to an unknown SFR but cannot establish its actual silicon effect. Conversely strict EMU refusal is an intentionally incomplete hardware model, not firmware failure on the device. It is unsafe to choose one as a physical source of truth or skip the E8 write to claim a successful original IRQ completion.

Reproduce with owner-private CODE and pinned old/current CPU sources:

    sh test_original_w2_d713_d724_e8.sh GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE FRESH_PRIVATE_OUTPUT

Runs exact original CODE and old/current native-core source pins, P-code/CFG-backed original E8/IE source inventory twice, strict native old/latest with atomic E8 refusal, full actual Ghidra12.2 original-P-code pre-E8 execution, deterministic native repeat, exact trace comparison and deliberately wrong native/Ghidra IE oracles. Ghidra source explicitly labels shadow-only continuation. Full traces/source evidence remain in authorized GHIDRA private scratch d713-e8-full.J84H63/results.

## Interface dependency and limits

Earlier same-session GHIDRA AB00/AB1C dual-DPTR evidence verified original DPS1 windows are guarded with EA=0 for those two functions (old/current native and real Ghidra matching). This new phase identifies **separate IE/E8 gating code with unresolved SFR E8 semantics** and therefore does NOT collapse natural interrupt eligibility into a single proven 8051 source. W01/DIAG also uncovered original D713/D724 caller distinction and strict native E8 refusal. GHIDRA's new contribution is *independent Ghidra pre-E8 exact CPU-state equivalence* and the proof that Ghidra's post-E8 generic shadow is **model-only**.

Unknown physical SFR E8 semantics, original IRQ trigger, true normal IE/DPS state transitions and actual C/ROM/stack ownership must be resolved independently. No target C module compiled, no firmware SPI flashed, no real device/disk USB/SATA/power or data integrity result, no change to formal AUDIT F03/F05 and G0–G6/EQ blockers. Original structural classified review remains **53,799 / 54,544 (98.63%)**, 745 original classified starts unreviewed. Next: use actual W01/DIAG/EMU original IE/E8 owner and natural caller provenance to qualify controller-specific SFR side effects without inventing their behavior, then extend source-qualified abstract DPTR/interrupt analysis.
