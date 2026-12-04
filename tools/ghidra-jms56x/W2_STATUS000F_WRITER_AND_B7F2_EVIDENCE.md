# GHIDRA W07 — original W2 XDATA000F writer provenance and B7F2 model-sensitive branch

GHIDRA issue #20 / PR #21. This checkpoint independently qualifies new original machine-code paths rather than simply increasing a decompiler coverage numerator. Cross-referenced current EMU E4A status000F source inventory at research/emulator commit a9500d63849bcc38a37e25fb5a384d69c82762b7 and W01/DIAG research/W01-mptool-deep commit33921afd46ef971321b8e613973c08d084641773. No firmware patch, physical operation or production HDD is involved.

**Owner-original W2 logical Ghidra CODE image**: exact bytes SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54, length **57,189 (0xDF65) bytes**, range CPU CODE 0000..DF64; **29,363 classified instruction starts**, complete prior original Ghidra P-code TSV SHA256 26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b. This image is the bounded earlier Ghidra classified executable window: **do not equate it with EMU's separately described 65,520-byte original archive/logical view** or use it to prove absence of instructions outside the 57,189-byte window. No archive bytes, private original C, P-code TSV or complete test traces committed.

## A. Original decoded instruction and constant-DPTR source census

The original 3-byte MOV DPTR,#000F pattern appears **13 times in this pinned Ghidra W2 image**, and all 13 are independent Ghidra-classified original instruction starts: CPU PCs 4AFA, 4B0A, 712C, 7144, 7155, 9153, 9166, 97A7, B369, B375, B7F2, B7FC, CE9C.

Eleven directly precede original MOVX A,@DPTR reads, and two directly precede literal-ACC writer sequences. The four exact direct literal-000F write sites are 714D=01, 916F=01, 97AC=01, CEA1=20. A fifth **effective** 000F writer, DB86=FF, derives from original DB7B MOV DPTR,#000C; MOV A,#FF; MOVX write000C; INC DPTR; write000D; INC; write000E; INC; write000F; RET. Both 714D and 916F write 01 only on the tested original accumulator-bit0 branch. Direct original constant provenance is independently pinned by original bytes, original instruction starts and exact original Ghidra P-code digest.

A conservative bounded decoded linear-DPTR value propagation from **4,169 original literal MOV DPTR,#imm starts** to MOVX @DPTR,A reproduces exactly these **five positive write fronts**, including the 000C+3 sequential alias, for that strictly specified procedure. There are **3,012 original classified MOVX @DPTR,A instruction starts** in the image overall. The linear scan does not follow calls, computed JMP, arbitrary branches, asynchronous SFR82/83 changes or dynamic register-derived DPTR addresses. It is **not** a proof there are no other effective writes to 000F. No constant write of 10h is visible among the selected five paths, **not** proof the real device cannot assert 000F.bit4 via hardware or indirect software.

Repeated original input census with new independent private directories produced byte-identical complete original source mappings and sanitized aggregate. Reproduce privately:

    python3 -B original_w2_status000f_literal_provenance.py ORIGINAL_GHIDRA_PRIVATE_SCRATCH --out NEW_PRIVATE_OUT

## B. Five original write fronts — independent original-native / Ghidra and counterfactual W1C

Selected exact original CPU entry sites 7144, 9166, 97A7, CE9C, DB7B. Four explicit initial 000F values 00/10/11/FF, all four PSW register banks, both DPSEL settings, two background seeds, and two **separately labeled register models**: (i) literal software **RAM mirror** (Ghidra EXTMEM model), (ii) strictly allowed **hypothetical write-one-to-clear** (W1C), never asserted to reflect hardware.

- Native pinned original older EMU CPU and independently pinned current EMU CPU both execute **640/640** separate fixtures (320 ordinary mirror, 320 hypothetical W1C), **2,944 original machine instructions per native engine**, 896 original MOVX write operations across both models.
- Actual independent Ghidra12.2 original-P-code CPU executes **320/320 RAM-mirror fixtures**, **1,472 original machine instructions**, with **448 original MOVX writes**. Full trace byte-identical to mirror native (PC, ACC/B, PSW bank/parity, SP, DPTR0, DPTR1, DPS, all 256 IRAM bytes and XDATA000C..000F). Mirror trace SHA256 0ea96a2caf0a37d5b57ef80d205441510fde5ef5ae0766797426f781425f7519.
- Across pairs of 320 identical original CPU/fixture initial states, the two modeled XDATA outcomes differ in **256** pairs and match in **64**. Their original CPU register/IRAM state is identical, as the bounded slices end before reads of the resulting writes. This is demonstrated model sensitivity, **not independent W1C P-code/silicon qualification**.
- Native repeated byte-identical; two intentionally inverted XDATA expected-value controls are rejected by original native and Ghidra independently. Every original write and read is address/value-gated by the native bus; original CODE and both interpreter source git blobs pinned.

Reproduce privately:

    sh test_original_w2_status000f_writers.sh GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE NEW_PRIVATE_OUT

## C. Connected actual original B7F2 -> DB7B LCALL/RET -> B7FF reread -> B800 conditional branch

This second stage does **not** splice PC between the writer and the reader. Starting at original CPU B7F2 with explicitly supplied initial XDATA000F status, original B7F5 MOVX read checks bit4 at B7F6. When set, **the original 8051** executes B7F9 LCALL DB7B (push original return B7FC), writes FF to all four XDATA000C..000F cells, executes DB87 RET to original B7FC, rereads XDATA000F at B7FF, and branches at B800 JB ACC.4,+26.

- **RAM mirror:** after the original writes, 000F=FF, bit4 remains set -> **B829**, stopping before its RET. This branch is *also* reached directly for initial 000F=00 without calling DB7B.
- **Hypothetical W1C:** original writes clear the four bytes to zero, so when initial bit4 was set, the re-read sees 000F=00 and **falls through to B803**, stopping **before UART LCALL DCD9**.
- Under four initial statuses, four banks, both DPS settings and two backgrounds: **128 native original fixtures**, **1,728 original machine instruction executions**, **96 actual original LCALL DB7B and RET events** across both models. Native legacy and current EMU full result byte-identical.
- **64 actual Ghidra12.2 original-P-code RAM-mirror fixtures**, **864 original machine instructions**, **48 actual original nested LCALL/RET**, complete CPU/256 IRAM/XDATA states byte-identical to native mirror; SHA256 ecb15ceb4355bb4accba2b64e244f32356ea446bb5231774525534c0b67ae599.
- Comparing 64 matching initial states under the two hypotheses: **48/64** choose *different original endpoint PC*, mirror B829 vs hypothetical W1C B803, and all 48 have different resulting XDATA cells. In the remaining 16/64, initial status00 immediately selects B829 without a DB7B call under either model. Strict original stack frame and native bus/CPU state checked.
- Two wrong XDATA oracle controls independently rejected by native and original Ghidra. No original UART body executed at B803, no post-B829 RET executed.

Reproduce privately:

    sh test_original_w2_b7f2_model.sh GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE NEW_PRIVATE_OUT

**Implication for W08, CLASSIC and LEAD:** the physical semantics of XDATA000F are not an incidental detail. For this exact original path, the still-unknown RAM-mirror vs W1C interpretation can change **which branch the original 8051 takes**. Register ownership, IRQ status and actual MMIO controller model must be measured/validated before treating the code as reliable source for target firmware control flow or assuming a reconnect/power lifecycle. These two alternatives are deliberately **not reconciled** into one guessed hardware fact.

## Reconciled scope and next task

This checkpoint contributes **768 separate native scenarios / 4,672 executed original machine instructions per native engine** and **384 independent Ghidra RAM-mirror scenarios / 2,336 original machine instructions** across the two distinct test matrices; their outputs are not a single continuous firmware boot. Emitted original Ghidra C is not target compiled; no new C semantic equivalence, Mask ROM or scheduler/IRQ source is claimed. Original software entry PCs are synthetic. Original status 000F is *not* shown to be RAM, W1C, or read-only on the physical chip.

GHIDRA structural classified-start coverage remains **53,799 / 54,544 (98.63%)** with **745 unreviewed classified starts**; this is not source or hardware coverage. Previous software gateway results remain intact. Private original images, full Ghidra P-code, per-case trace/edge/source evidence are retained in assigned GHIDRA role scratch status000f-writer-full.logvKm/results and b7f2-model-full.aFY9MR/results.

Next evidence dependency: independent **actual** XDATA000F register semantics and bit4 producer (not DIAG's non-atomic XDATA7058 sample), plus natural original scheduler/IRQ path to B7F2 and earlier 7702/7CCF. Further decoded dynamic-DPTR alias research should use real original predecessor and register ownership rather than asserting the linear scan is complete. Formal AUDIT F03/F05 and G0-G6/EQ physical/target/release blockers stay open. No original firmware bytes uploaded, firmware image created, SPI flash, drive power state or data media touched.
