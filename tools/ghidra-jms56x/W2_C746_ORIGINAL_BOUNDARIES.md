# GHIDRA — independent original W2 C746 callback gateway, three bounded branches

GHIDRA issue #20 / PR #21. Follow-up to 7702/DADF producer software qualification, technical source 50df99e6f28d36024cb391d3552b77b5b50bec93 and documented checkpoint 64f1c6635b344c8cd36bf3a45fe2fe3345d23fc8. The earlier stage independently demonstrated original W2 DADF source XDATA7E20=5A and IRAM68:69=C746 after 7702 software bit72-set. This stage tests **original C746 branch outcomes** without pretending physical event, scheduler or continuous same-CPU callback delivery.

Source: exact read-only original logical W2 CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54, byte-exact original C746 instruction prefix and C75A software-bit branch. Original 8051 register banks four, DPSEL0/1, eight seed bit-mask configurations, two background data patterns, three mutually exclusive scenarios = **384 bounded original executable fixtures**. Entry PC C746 manually selected; **no original 7CCF computed dispatcher or hardware IRQ invoked**.

## Three explicit original software paths, bounded before unknown helpers

| Synthetic input at C746 | Exact original machine front | Verified state at stop |
|---|---|---|
| XDATA7E20 = 0 (bit72 arbitrary) | C746 MOV DPTR #7E20, C749 MOVX read, C74A JNZ fallthrough, C74C SETB bit07, C74E MOV DPTR #346C, C751 INC A, C752 MOVX write | Stop at **C753**, before unknown LCALL D5DA; software bit07 of IRAM20 set, XDATA346C=01, callback pointer unchanged |
| XDATA7E20 = 5A; software bit72 CLEAR | C74A JNZ, C75A JB bit72 not taken, C75D/C760 original MOV bytes | Stop at **C763**, before unqualified UART staging; IRAM68:69 becomes D2DB, no XDATA writes |
| XDATA7E20 = 5A; software bit72 SET | C74A JNZ, C75A JB bit72 taken | Stop at **C768**, before original LCALL70A1; IRAM68:69 retained, no XDATA writes |

Original software bit07 refers to IRAM20 bit7 and software bit72 to IRAM2E bit2, not verified physical rails or interrupt flags. These original stops are deliberate boundaries. Neither the C753 helper D5DA, C763 UART/DCD9 path, nor C768 call70A1 was executed. In particular, actual XDATA000F production/status, physical endpoint service and later 714E clearing bit72 remain separate EMU/W01 tasks.

## Two independent original execution engines and latest EMU

- Pinned older original native instruction engine from EMU commit32d3483d59658f67408b1e9a729ee06882918d6b, exact CPU Git blobs, and actual fresh Ghidra12.2 original-P-code processor 8051:BE:16:JMS56x-W2-alu-experimental.
- **384/384 bounded original cases PASS**, **2,176 executed original machine instructions per engine**. All cases byte-identical across full ACC/B, PSW (including bank and parity), SP, DPTR0, DPTR1, DPS and **all 256 IRAM bytes**; exact original XDATA7E20/346C values, four neighbor sentinels, and finite read/write counts checked.
- Full original architectural trace SHA256 **1b6354bb7d1b16553d2f4ddab3fbffb1687d61b993187672efe49d37a073e85f**. Native rerun exact. Current EMU commit ef74883c9febd9d6a8fac320f840cd75593b11ab CPU blob8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596 separately compiled and gives **same full trace**.
- Native wrong expectation for original software bit07 rejected, and Ghidra P-code wrong expected bit07 separately rejected. Negative controls use no device input; original CODE hash and native snapshots pinned in runner. **No source C decompilation/compilation for C746 is claimed in this stage.**

## Cross-stage conditional consequence and limits

Original 7702/DADF and C746 are **two separately bounded synthetic instruction stages** with 384+384=768 tested original fixture-executions and 2,560+2,176=**4,736 original machine instruction executions per independent engine**. These totals count separate stage fixtures; **there is no automatic same-CPU integrated 7702->DADF->scheduler->C746 chain in this GHIDRA checkpoint**. That integral provenance remains synthetic in prior EMU work and physical source unresolved.

**Important conditional consequence:** original 7702 software bit72 SET reaches DADF and installs C746; original C746 with the same bit72 SET does NOT set D2DB, instead goes toward the separately unqualified 70A1 status path. Thus installation of D2DB cannot be inferred merely from 7702->DADF. The bit72 CLEAR precondition is essential; EMU previously reported synthetic status1-induced original CLR72 at714E, but original XDATA000F event origin and actual hardware reachability are not proved here.

No structural coverage gain: **53,799 / 54,544 (98.63%)** classified starts, 745 remain. Prior 20 short generated-C software-body memory effects and two 7702/DADF adapted emitted-C memory effects unchanged; this C746 original code bounded executable behavior is **not** a new compiled C or production ABI proof. Formal AUDIT F03/F05 and G0-G6/EQ physical/release blockers stay open.

## Reproduce privately

    sh test_original_w2_c746_boundary.sh GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE FRESH_PRIVATE_OUTPUT

Runs exact CODE and two native CPU pins; GCC strict old/new native builds, original Ghidra P-code headless in fresh isolated project, full 25-column CPU/IRAM/XDATA trace equality, native repeat, current EMU equality and both deliberate wrong-state controls. Private original images, full 384-case traces and synthetic bus/IRAM states stay only in assigned GHIDRA scratch c746-full.Fcxnh5/results. Repository includes only tests/scripts and sanitized source-backed report/results.

Next: validate original 70A1/714E software status path with bounded original XDATA000F input; do not model unqualified 5008,000F real device status. Pursue independently confirmed actual scheduled C746 ingress and W1/Mask ROM provenance. No flash, HDD, firmware, physical operations or target release qualification.
