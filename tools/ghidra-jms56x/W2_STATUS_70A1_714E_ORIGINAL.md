# GHIDRA — original W2 70A1 to 714E status-conditioned software-bit transition

**GHIDRA W07 / Issue #20 / PR #21.** Independent original W2 native CPU (older + current EMU versions) versus actual Ghidra12.2 P-code. Integrates an authentic nested original C746 to 70A1 CPU LCALL return frame in two scenarios, extends the previous bounded source 7702/DADF and gateway C746 research, but neither proves hardware IRQ ingress nor the physical XDATA status-source.

Original W2 CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54, unmodified. Previous original GHIDRA research: W2_GATEWAY_7702_DADF_QUALIFIED.md and W2_C746_ORIGINAL_BOUNDARIES.md. EMU E4A evidence reviewed from research/emulator commit 9ea371f10fcbf415db8ae0e654b18352d83527db; W01 latest handoff reviewed at commit 60e395152512f59e84e35c0374f1a411d758d487 (Phase24S synthetic IRQ target composition). Neither supplies a verified physical USB/IRQ origin for the XDATA000F synthetic status used here.

## Exact original W2 machine control flow and boundaries

At original 70A1: JB software bit00,+3. If bit00 of IRAM20 is CLEAR, 70A4: LJMP 712C, then 712C MOV DPTR,#000F, 712F MOVX A,@DPTR and subsequent conditional status tests. If bit00 is SET, 70A7 MOV DPTR,#5008 leads to 70AA MOVX A,@DPTR; unknown physical register 5008 is deliberately **refused without reading it**, not modeled as a permissive zero or an invented status. This conservative frontier is checked in 128 native fixtures with an attempted read denied atomically, leaving native CPU memory/register state unchanged. Actual Ghidra P-code scenarios stop BEFORE the unqualified 70AA MOVX.

Original software status bits, **not physical** status assertions:

- XDATA000F=01: original 712F and 7147 reads observe the same explicit 01; 714B MOV A,#01, 714D MOVX @DPTR,A writes 000F=01 and **714E CLR software bit72** clears IRAM2E bit2. 7150 MOV R7,#4C, 7152 LJMP DCD9. Review stops at DCD9 BEFORE executing UART/opaque helper. Does not claim IRQ, real ack, or a later D2DB pointer change.
- XDATA000F=00: original three reads at 712F, 7147, 7158 do NOT clear software bit72. Original 715F RET returns to synthetic caller.
- XDATA000F=10h: branch at 7130 detects bit4 set; stop BEFORE 7133 LCALL DD40, no invented helper frame/state.
- XDATA000F=20h: 7130 bit4 clear, 7148 bit0 clear, 7159 bit5 set; stop BEFORE 715C LCALL CE9C.
- IRAM20 bit0 set: stop at 70AA BEFORE reading unqualified XDATA5008, synthetic native bus rejects the attempted address.

Two additional cases start at original C746 (synthetic entry), XDATA7E20=5A, software bit72 SET. Authentic original C746 MOV DPTR#7E20, C749 MOVX read, C74A/C75A branches execute. Original C768 LCALL 70A1 pushes the actual nested return PC C76B onto IRAM stack. Under XDATA000F=01, original 714E clears bit72 and control stops at DCD9 with the original pending nested stack frame and no made-up UART return. Under XDATA000F=00, original 715F RET returns through the **real C76B RET** to synthetic PC DF65. Thus nested 8051 software call/return, IRAM stack and bit72 state are validated in the same CPU execution — unlike the two earlier separately seeded DADF/C746 stages. No real 7CCF scheduler, reset or hardware IRQ admission was executed.

## Independent machine/P-code testing

**Seven fixture families x four PSW register banks x two DPS (DPTR0/1) x eight varied software bit-mask seeds x two independent backgrounds = 896 bounded cases** per engine. Actual original W2 instructions executed **10,112 per engine**.

- Original older native EMU 8051 CPU (git tree pinned 32d3483d59658f67408b1e9a729ee06882918d6b) and independently interpreted Ghidra12.2 original-P-code 8051:BE:16:JMS56x-W2-alu-experimental both produced **896/896 identical complete architectural traces**.
- Current EMU CPU source (observed head 9ea371f10fcbf415db8ae0e654b18352d83527db, native cpu.c Git blob 8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596) separately compiled with GCC 13.3 produced the **exact same** traces.
- Full architectural comparison per fixture: original endpoint CPU PC, ACC/B, PSW (bank/parity), SP (including nested original stack), both DPTR0/DPTR1, DPS and **all 256 IRAM bytes**, together with XDATA000F and 7E20, read/write access counts; explicitly seeded XDATA000E/0010 sentinel neighbors preserved in Ghidra.
- Complete original 896-case trace SHA256 eb7d239564fd2489a2d01c7cf42e1a2e27e658e196738c10ca6eaadc1691b403. Native replay in a second process byte-identical.
- Two independent negative controls (corrupt expected software bit72 state in native and in Ghidra) both **rejected**. A permissive interpretation of 5008 was NOT introduced.
- 128 native speculative reads of 5008 trapped in the restricted software bus with full CPU atomic rollback. Ghidra does not attempt 5008; it halts at the unknown access. This difference is deliberately reported.

**Interpretation:** independent original instruction-level software behavior and original nested 8051 stack effects are supported for these exact bounded fixtures, not general source-C equivalence (no C decompilation/compilation for 70A1), actual silicon IRQ or XDATA000F meaning. The new status1 outcome establishes an internally consistent prerequisite for the separate C746 bit72-clear to D2DB software pointer branch. It does NOT prove that the controller naturally supplies status1, delivers a follow-up scheduler turn, completes a USB/SATA command, saves disk data or controls HDD power.

## Reproduce privately

    sh test_original_w2_status.sh GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE FRESH_PRIVATE_OUTPUT

SHA gates for original W2 CODE and both older/current EMU C CPU+header blobs, strict GCC native builds, isolated headless Ghidra12.2 original W2 CODE/P-code interpretation, all-case trace byte comparison, deterministic original-native rerun, independent wrong-bit72 negative controls, finite-IO and original CPU stack requirements. Actual original firmware CODE, detailed private traces and server-only scratch artifacts remain only in the GHIDRA role private directory status-full.IeKtzK/results; only reproducible testing sources and aggregate evidence published.

**Structural classified-start coverage unchanged**: 53,799 / 54,544 (98.63%); 745 remain. Prior 20 original short W2 C source-software memory-effect qualifications and two adapted 7702/DADF C outputs unchanged; this stage provides new execution evidence, **zero new source C equivalences**. W08 must not replace original instructions with C without independently qualifying ACC/DPTR/PSW/SP ABI. All AUDIT F03/F05 and G0–G6/EQ firmware/target/physical media blockers stay open.

Next high-value step: bounded **post-status repeat admission into C746 via actual 7CCF dispatcher** with explicit independent event-producer and snapshot/stack ownership, or first independently reconstruct the real W1/W2/ROM interrupt producer chain. Do not mark the real USB status-source or physical power control as established.
