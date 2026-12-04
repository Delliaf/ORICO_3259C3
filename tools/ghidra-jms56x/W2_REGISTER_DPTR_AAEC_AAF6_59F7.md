# GHIDRA W07 — original W2 register-derived DPTR: AAEC, AAF6, 59F7

Issue #20 / PR #21. This checkpoint expands original W2 machine-code behavioral qualification and original source provenance beyond earlier immediate MOV DPTR,#imm paths. Three distinct original subroutines read/write through DPTR formed from original R1:R2 or R6:R7 under actual original 8051 instruction execution. Cross-checked in old pinned native, latest pinned native and **independent actual Ghidra 12.2 original P-code**. No real device, physical IRQ, USB/SATA disk, firmware patch or SPI operation occurred.

## Source and P-code pinned evidence

Owner-original W2 Ghidra logical CODE window: exactly **57,189 bytes** (0000..DF64), SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54; **29,363 classified instruction starts**, **343,054 original Ghidra P-code operations**, P-code TSV SHA256 26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b; full Ghidra CFG 32,317 edges SHA256 372f4f528955a3ae7cdea985d9bfdd18f0c04b91960293589680bef6765259b8. This scope is NOT silently equated with the separate **65,520-byte** logical/archive view described by EMU. Original binaries, complete P-code and detailed per-case traces remain private on the assigned GHIDRA server.

The new original_w2_register_dptr_inventory.py independently scans *only original Ghidra-classified instruction starts* and compares exact two-byte 8051 MOV direct,Rn instructions with destination original DPL=82 or DPH=83, then checks corresponding original Ghidra P-code COPY register destination. **150 direct original Rn→DPL/DPH writer instruction starts** are identified in the bounded W2 window:

| Original source | Classified original write sites |
|---|---:|
| R0→DPH | 2 |
| R1→DPL | 3 |
| R2→DPH | 6 |
| R3→DPL | 1 |
| R4→DPH | 31 |
| R5→DPL | 14 |
| R6→DPH | 63 |
| R7→DPL | 30 |

Ghidra 8051 P-code's internal representation labels high/low DPTR byte by a big-endian register offset that differs from raw CPU direct-SFR byte order; the census validates original 8051 literal direct operand **and** Ghidra's correctly mapped register output. This census is **not the total dynamic-DPTR writer population**: initial literal-DPTR, arithmetic, INC DPTR, other direct SFR and ROM/call/indirect source mechanisms are not excluded.

Three original subroutines have **80 exact original direct LCALL incoming CFG edges**: **66 to AAEC**, **four to AAF6**, **10 to 59F7**. The first two also have 13 and one incoming branch edges respectively. This is a true original decoded incoming CALL census, not proof all callers are naturally executed on the hardware.

## A. Original AAEC and AAF6 two write loops, R6:R7→DPH/DPL

Original **AAEC** ten-byte source 8E 83 8F 82 E4 F0 A3 DD FC 22: original R6→DPH, R7→DPL, CLR ACC, repeated actual original MOVX @DPTR,A zero write, INC DPTR, DJNZ R5, RET. Original **AAF6** ten-byte source 8E 83 8F 82 ED F0 A3 DB FC 22: same R6:R7→DPH/DPL, original ACC=R5 data, repeated actual original MOVX write and INC DPTR, DJNZ R3, RET. Actual original 8051 machine code, not a C reimplementation, executes in all engines.

**256 separate synthetic source entry fixtures**: two functions × four original PSW banks × DPS0/1 × length1/2/4/8 × two destination/background seeds × EA0/1. **3,904 retired original machine instructions per engine**, **960 strict original MOVX writes** total. Under DPS0, **480 real original MOVX instructions address the synthetic DPTR0 buffer**, while under synthetically chosen DPS1, **480 instead address the independent DPTR1 buffer**. AAEC and AAF6 load **DPTR0** through raw original SFR82/83 unconditionally; the *selected effective DPTR* used by MOVX and INC DPTR depends on DPS in this pinned dual-DPTR ISA model. When DPS1, the 8051 writes to the original initial DPTR1 destination rather than the R6:R7 address written into DPTR0. Both direct pointer registers, output PSW/parity, SP/RET, EA and every byte of IRAM and test XDATA buffers match independent Ghidra P-code and old/current native.

Full 256-case trace SHA256 fa7e71acc515cd0bc64b4b046229e4fef4bf9a657d2143f32ae0faca6bb9536f.

**Important conditional ABI observation:** Unlike the previously qualified original AB00/AB1C dual-DPTR copy routines that mask EA and reset DPS0 internally, **AAEC/AAF6 contain no explicit DPS reset or EA masking**. They rely on caller-entered DPS. Thus an inappropriate hypothetical DPS1 entry can direct 8051 writes elsewhere. This is a real property of these bounded original instruction sequences under explicitly supplied initial states, NOT proof any stock caller actually enters them with DPS1 or that production data loss occurred.

## B. Original 59F7 four mode branches, R1:R2→DPL/DPH

Original source PC59F7 begins a real CJNE R3,#01. Based on original R3, it reaches four distinct source paths, with actual 8051 carry/ACC-parity and original register bank effects verified:

- **R3=00**: 59F7 compare sets CY, original 5A00 JNC falls through to **5A02 MOV A,@R1**, reading *real original IRAM* at the selected source pointer; then original RET.
- **R3=01**: 59FA MOV DPL,R1; 59FC MOV DPH,R2; 59FE MOVX A,@DPTR; original RET. This is a genuine dynamic R1:R2 → DPTR0 XDATA read, with actual effective selected DPTR0/1 determined by initial DPS.
- **R3=02**: after the original two compare/branch decisions, 5A09 MOV DPL,R1; 5A0B MOV DPH,R2; 5A0D CLR A; 5A0E MOVC A,@A+DPTR reads the **actual pinned original W2 CODE** byte at the selected DPTR; then original RET. No synthetic CODE byte substitution.
- **R3=FE**: original compare branches reach original **5A07 MOVX A,@R1**. Test **stops before this instruction**; the required high-byte/page/peripheral behavior of the indirect MOVX mode is deliberately not invented. It is not counted as a qualified completed read or RET.

**128 separate source-entry fixtures** (four R3 modes × four original PSW banks × two DPS selections × two input seeds × EA0/1), **640 original machine instructions per independent engine**. **32 real original IRAM @R1 reads**, **32 real original MOVX @DPTR XDATA reads**, **32 real original MOVC @DPTR CODE reads**, **32 strict unmodeled page-dependent MOVX @R1 frontiers before execution**. All PC, ACC/B, CY/parity/PSW, SP, DPTR0/1, DPS, EA and all 256 IRAM bytes match under actual Ghidra12.2 original P-code and both original native cores; the tests additionally prove all synthetic XDATA buffer bytes are unchanged.

Full 128-case trace SHA256 bd303c2f354d76517ea10062950ab26a5c508d56547eb8745d622e7aa15c82a6.

## Reproducible complete qualification

**384 independent original machine-code fixtures per engine**, **4,544 retired actual original W2 instructions per engine** across the distinct AAEC/AAF6 and 59F7 matrices; **960 real original MOVX writes** from the former, **32 MOVX XDATA reads**, **32 MOVC original CODE reads**, **32 IRAM reads**, **32 strict unmodeled MOVX @R1 frontiers** from the latter. Older pinned native CPU, latest pinned current EMU native CPU and actual Ghidra 12.2 original P-code all produce byte-exact identical complete traces. Four deliberately wrong output-memory/ACC expected-value oracles rejected independently (native and Ghidra for each test family); old native repeated exact, source inventory re-run byte-identical.

Reproduce from private owner original W2 GHIDRA scratch and pinned older/current EMU cores:

    sh test_original_w2_register_dptr_paths.sh GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE FRESH_PRIVATE_OUTPUT

Runs source+P-code+CFG pin verification twice, strict native old/latest GCC build, original Ghidra headless on **heavy** resource class, all full-state comparison, repeated native and intentionally bad-value controls. Private input original bytes, private full Ghidra P-code and all complete traces are retained in assigned server reg-dptr-full.YEtD9A/results and never committed.

## Scope, next integration dependency

This expands actual original effective pointer source mapping and dynamic read/write ISA evidence, **not** normal reset/IRQ/ROM caller admission. Input DPS=1 is deliberately synthetic; unknown caller DPS state, Mask ROM overrides and actual MMIO controller model prevent generalizing the observed alternate effective address to production HDD corruption. Real controller IRQ/EA/DPS and hardware XDATA semantics remain unverified. In particular **do not** treat generic Ghidra MOVX @R1 shadow behavior as physical page register semantics, and do not claim any R3=FE original data read or RET here.

**For W08 and CLASSIC:** preserve 8051 caller-visible ABI of R1:R2/R6:R7, DPS, DPH/DPL, PSW.CY/parity, ACC, register-bank selection and counter registers. The nonmasking original AAEC/AAF6 loops need a resolved input-DPS ownership condition before target C translation. Original structural classified review remains **53,799 / 54,544 (98.63%)**, 745 remaining. G0–G6/EQ physical/release and F03/F05 AUDIT blockers unchanged; no firmware image, flash operation or disk test created.

Next: recover verified original caller-side DPS state for these 80 source callsites and the original source for MOVX @R1 page-mode semantics using W01/DIAG/EMU when independently supported. More source-only dataflow for R4:R5/R6:R7 caller DPTR propagation should be prioritized over claiming the bounded scan is alias-complete.
