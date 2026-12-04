# GHIDRA — original W2 AB00/AB1C dual-DPTR EA critical sections

Issue #20, PR #21, original W2 owner-private original image. This is a new bounded original machine execution and complete original P-code/CFG pin, not a physical IRQ test or target firmware candidate. Original CPU CODE window 0000..DF64 (57,189 bytes) SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54; original Ghidra export P-code 343,054 ops SHA256 26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b; original decoded CFG 32,317 edges SHA256 372f4f528955a3ae7cdea985d9bfdd18f0c04b91960293589680bef6765259b8. Exact original CODE, complete P-code, per-case state and binary snapshots stay in authorized GHIDRA private scratch; no vendor binary or full derived output committed.

## New bounded source census

Independent scan of the pinned complete original Ghidra P-code finds **exactly six explicit writer instruction starts for original DPS/SFR86** in this classified W2 code window, and all are confined to the two original dual-DPTR transfer functions:

- AB00: original AB0C MOV DPS,#00, AB0F INC DPS and AB13 DEC DPS.
- AB1C: original AB28 MOV DPS,#00, AB2B INC DPS and AB30 DEC DPS.

Original immediate source instructions verified against exact machine bytes and Ghidra P-code semantics. The original CFG has **172 direct LCALL AB00** sources and **15 direct LCALL AB1C** sources, plus five and one branch edges respectively. This is an original CODE/P-code-window census, not a claim that ROM, dynamic SFR, silicon or interrupt code cannot affect DPS beyond the window.

## Verified original executable EA and DPS lifecycle

Both routines execute **the real original 8051**:

- AB00 begins MOV C,EA at AB00, CLR EA at AB02, registers R4:R5 become DPTR0 destination and R6:R7 DPTR1 source, MOV DPS,#00 at AB0C, INC DPS at AB0F, original MOVX A,@DPTR (DPS1), INC DPTR1, DEC DPS at AB13, MOVX @DPTR0,A, INC DPTR0, repeat DJNZ R3. MOV EA,C at AB19 restores the entry EA and original RET at AB1B returns to caller. Strict synthetic XDATA reads/writes are address-gated.
- AB1C begins MOV C,EA at AB1C and CLR EA AB1E, sets both DPTRs from original R4:R5 and R6:R7, MOV DPS,#00 AB28, INC DPS AB2B, CLR A, original MOVC A,@A+DPTR reads actual original W2 CODE at DPS1, INC DPTR1, DEC DPS AB30, original MOVX @DPTR0,A, INC DPTR0, repeat DJNZ R3. MOV EA,C AB36 restores entry EA, actual RET AB38.
- During all tested windows containing DPS=1, original EA remains cleared. The guard checks **every instruction boundary while DPS1 is actively used by these routines**, not merely the final returned state. Initial DPS1 at function entry is explicitly permitted in these synthetic scenarios; the original function forces DPS0 before the copy and returns with DPS0 even when incoming DPS was1.
- The routines preserve input EA=0 or1 but do **not** preserve original carry: MOV C,EA sets PSW.CY to incoming EA, and original subsequent code does not restore the incoming CY. They overwrite both DPTR values with the final source and destination pointers and force DPS0, which matters for any C/assembly ABI replacement.

## Three independent old/current/Ghidra actual-original execution engines

**256 synthetic standalone original function entry fixtures**: two routines ×four PSW banks ×two incoming EA states ×two incoming DPS states ×four lengths 1/2/4/8 ×two source/destination seed profiles. Real original machine code executes original per-byte transfer and RET to explicitly provided caller. Each engine retires **9,504 original machine instructions**, crosses **3,360 individually checked DPS1-with-EA=0 instruction boundaries**, and executes **256 original EA restores**. In the 128 AB00 fixtures, copies original synthetic XDATA source to XDATA destination; in 128 AB1C fixtures, copies bytes from the *actual private original CODE image* to synthetic XDATA destination. All 256 cases pass exactly under pinned older native CPU (commit 32d3483d59658f67408b1e9a729ee06882918d6b), independently pinned latest native CPU at EMU head 6df0faf, and Ghidra12.2 original-P-code engine.

Full case trace includes original PC, ACC/B, PSW (including carry/parity), SP with actual 8051 RET, DPTR0, DPTR1, DPS, IE/EA, all 256 IRAM bytes and strict complete synthetic XDATA-copy buffer comparisons. All three byte-identical result SHA256 **24f07fa094f1ec2c61cc7548923de401c2ae382e2ba65b984821642c109d0ec9**, native repeated separately byte-identical. Two deliberately wrong expected copied-XDATA-byte oracles independently rejected by native and original Ghidra; original static source inventory independently repeated byte-identical and source/CPU hashes pinned. No new firmware image, flash or any actual USB/SATA/data-media operation.

Reproduce with owner-private CODE and pinned old/current CPU sources:

    sh test_original_w2_ab_dps_critical.sh GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE FRESH_PRIVATE_OUTPUT

Must use GHIDRA heavy resource class for Ghidra headless, because light class has a 128 MiB memory maximum. The harness compiles strict GCC (-std=c11 -O2 -Wall -Wextra -Werror -pedantic), runs original old/current native, independently executes actual Ghidra12.2 P-code, compares complete output, repeats native, and requires the two negative controls fail as expected. Source results privately in ab-dps-full.oKWSxV/results.

## Interpretation for earlier IRQ0003 conditional DPTR1 finding

Earlier GHIDRA result showed **if synthetically selecting DPS1 at entry to original ISR vector0003 → 976A**, the original DPTR1 was altered at the pre-97D8 RETI frontier even though DPTR0 and other SFRs restored. This stage establishes that **both explicit original DPS1-producing dual-DPTR copy routines** in the pinned classified W2 window deliberately mask EA before raising DPS to1, then restore DPS0 before enabling EA again. Under conventional 8051 EA eligibility this prevents an ordinary maskable interrupt from interrupting *these routine's internal DPS1 window*.

This is strong original software evidence reducing normal interrupt-entry DPS1 plausibility **from these two writers**, but NOT a complete proof that W2 ISR is never admitted at DPS1. Source ROM, nonmaskable/implementation-specific interrupts, external asynchronous state changes, or other non-literal DPS writes in unclassified/extra-W2 windows are not excluded. Also, the original code may be entered already at DPS1 from an unknown predecessor. Before resolving the ABI hazard or accepting target C ISR translation, W01/DIAG/EMU still need real startup/IE/DPS provenance and actual peripheral source mapping.

Structural instruction-start review remains 53,799/54,544 (98.63%), 745 unreviewed; this phase grows original machine behavioral qualification and original caller inventory, not structural numerator. Formal F03/F05 and G0–G6/EQ blockers unchanged. No target C module semantic equivalence, hardware safe power behavior or flash qualification is asserted.
