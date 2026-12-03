# GHIDRA — original W2 DADF → 7CD0/5AE6 computed callback → C746 → 70A1

GHIDRA issue #20 / PR #21. This stage connects the previous **original software producer** and independently qualified **status gate** using actual original W2 machine 8051 computed dispatcher and nested call/return, in the same CPU/XDATA/IRAM state. A single, explicitly synthetic scheduler admission remains; this is NOT proof of actual controller event delivery.

Dependencies: prior exact original 7702/DADF software producer (technical source commit 50df99e6f28d36024cb391d3552b77b5b50bec93), original C746 bounded branch (a777ba55823a9f8728864d15378ff872c84ce086), and original 70A1/714E seven-family status replay (3065e33a6971b268b473dcadec1dd84825a545db; checkpoint e8ff8060b38aa5515bd378f7b68694cb0a902201).

Owner-private original logical W2 CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54. Exact original 13-byte DADF source, original 13-byte 7CD0 copy+LCALL5AE6, and original 5AE6 MOV DPH,R2 / MOV DPL,R1 / CLR ACC / JMP @A+DPTR signatures are independently checked in the strict native harness and original Ghidra script. Actual source CODE bytes unchanged.

## Connected original code execution and ONE explicit synthetic admission

For each case, one original CPU executes original 0xDADF: MOV DPTR,#7E20; MOV ACC,#5A; MOVX @DPTR,ACC; MOV IRAM68,#C7; MOV IRAM69,#46; RET to supplied caller DF65. XDATA7E20 is written by the original instruction, **not host-forged to 5A for the callback stage**. IRAM68:69 becomes C746 by original machine code.

At that point, the **only host-injected scheduler action** is to set PC=7CD0 and restore synthetic outer SP=A2. The existing original CPU's IRAM, PSW register-bank selection, SFR, DPTR, XDATA and byte effects are retained. This models an explicitly selected scheduler window, **not** normal reset origin, hardware IRQ or actual callback readiness.

Real original machine code then executes:
- 7CD0/7CD3 copy IRAM68:69=C746 into IRAM66:67, 7CD6/7CD8 copy into banked R2:R1, 7CDA actual LCALL5AE6.
- 5AE6 MOV DPH,R2, 5AE8 MOV DPL,R1, 5AEA CLR ACC, 5AEB **actual original computed JMP @A+DPTR**, using DPS0 only. Destination is the original C746 body; no host-supplied branch.
- Original C746 reads producer-written XDATA7E20=5A, bit72 remains SET, so original C768 LCALL70A1 pushes its own C76B return address into the genuine original IRAM stack.
- For explicitly supplied XDATA000F=0, original 70A1/715F status path does not clear bit72; **real 715F RET → C76B RET → 7CDD** restores outer SP=A2.
- For XDATA000F=1, original 714D MOVX writes 000F=1, **714E CLR software bit72** and execution stops before original DCD9 with two pending original nested return frames, SP=A6. The DCD9 body and any automatic second callback are **not executed**.

The original 5AE6 dispatcher is qualified here for DPS0 and a nonoverlapping synthetic SP=A2 only. The previous callback-prefix inventory explicitly noted conditional stack alias at SP=5F; this stage does not claim that such input is a normal runtime condition, nor that DPS1 would select C746.

## Independent machine/P-code evidence

Two synthetic status fixtures (0/1) x four PSW register banks x eight varied seed masks x two independent background-byte patterns = **128 same-CPU sessions** with 128 actual original DADF source returns and 128 original calculated 5AEB dispatcher transfers to C746. Each case retains the original CPU/IRAM/XDATA between source and callback; only the scheduler PC/SP admission is supplied explicitly.

- **128/128 PASS**, **4,224 original machine instructions retired per independent engine**. Pinned old native W2 CPU interpreter plus current EMU native source and separate actual Ghidra12.2 original-P-code execute with byte-identical complete traces.
- Trace SHA256 **083f226de70b99cb9a509a3c5abff6ffa2ebb9168d43a88f09dd10adba70083d** across all three engines: original PC, ACC/B, PSW (bank/parity), SP (including all pending frames), DPTR0/DPTR1/DPS, all 256 IRAM bytes, XDATA000F/7E20 and exact read/write count.
- Native repeated byte-identical in a second process. Two deliberately wrong callback-pointer state oracles independently rejected by native CPU and Ghidra P-code. Original CODE and both versions of native CPU+header blobs SHA/pinned; strict GCC 13.3 host build.
- Complete previous original 70A1 seven-family test and this longer dispatcher test are separate test matrices: 896+128=**1,024 case executions** and 10,112+4,224=**14,336 original machine instruction executions per independent engine**. Their totals do not prove any physical event or all firmware branches.

**New, grounded distinction:** unlike the earlier separately admitted original 7702/DADF and C746 stages, the original DADF producer, original computed dispatcher and C746/70A1 gate now run in one retained CPU state. Only the admission of the scheduler entry is synthetic. This does **not** establish the real USB/IRQ/status producer at XDATA000F, spontaneous scheduling of 7CD0, DCD9 helper completion, or an automatically scheduled later C746 turn that could install D2DB.

## Reproduction and boundaries

    sh test_original_w2_dispatch_status.sh GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE FRESH_PRIVATE_OUTPUT

Runs exact read-only original W2 CODE and pinned native source checks, old/current GCC builds, 128 original multi-stage CPU sessions, independently executes actual original Ghidra12.2 P-code, compares complete architectural traces, repeats native run, and rejects deliberately incorrect native/Ghidra pointer oracles. Full original W2 code, detailed original traces and resulting CPU state stay only in the GHIDRA private role scratch directory dispatch-status-full.bksdHT/results. Repository includes only test source and sanitized metadata.

Structural review unchanged: **53,799 of 54,544 (98.63%)** classified original instruction starts, 745 unreviewed. No new compiled C source semantics or firmware target/ROM ABI, no physical USB/SATA/power/disk test or target release qualification. Prior emitted C 7702/DADF still omits ACC/DPTR/PSW original ABI effects; cannot be substituted into W08 build. All formal AUDIT F03/F05 and G0-G6/EQ blockers unchanged.

Next: independently determine actual scheduler/interrupt admission of W2 7CD0 and physical source of XDATA000F without confounding software status with silicon signals; only then qualify a subsequent callback C746 second dispatch/D2DB and hardware implications. W01/EMU/DIAG may consume exact PC/stack/status observations, not infer real hardware connectivity.
