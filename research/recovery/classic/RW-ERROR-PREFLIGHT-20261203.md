# W05 — READ/WRITE error classification preflight; compute blocked

2026-12-03, F08 (related F05/F06). PR #11 / Issue #5, parent afe753527e59cbefafbf0458211ff3a7acc4f2b2. Classic only. Static checkpoint, no new firmware edits or qualification.

## Current coordination and hardware

Read current main AGENTS.md e21b5435332ff8ebbea2f72d0f669f4f80c5aa5b, STATUS.md bac65523be7528c2dc4c026f36f950be54ea281f, WORKSTREAMS.md 713a8c28557c41a41ebd261108889306bb4d8425, coordination/current.json 4897c7d56d0b37771a308a94877fb003f2340822, hardware/BOARD-20261203.md 4dcf6cd7cd4fab251d975701991b0a0544618225, ARTIFACTS.md fd50dd7b591af24c2d36035196b1064f5dc05f66; README/ROADMAP/findings/architecture/workflow/validation also consulted. Live heads checked at beginning and before checkpoint: W08.15 2864602a4a844fe493950ebdee853c184c2d10ac, W01 Phase23D/DIAG.2i 84ed3d5dc1eb173b3c223112f867d2959d1cd829, W07 emulator E4A-W2-C013 46f0959e5d10329efa74ee113bb912de3888a92c, Ghidra ed7c0b1eacfdb84e2cc23238d9442cf0eaa988b0; corresponding handoffs read, W05 abort ownership handoff read. No checkout/reset/merge to main, no changes to coordination files. Historical PR9/12/13 evidence now in main; open technical issues remain. W02 RPM origin and actual physical mapping unresolved. W04 actual write durability unresolved. W08 CODE-as-data reachable source range blocker applies to Classic. W07 latest startup progresses to D0C3/XDATA5023 with explicit inputs, not autonomous host/ATA session; its native core blobs match previous ABI15 (cpu.c 869e3277aa83a5784eafd71ac6482cec049865c9, cpu.h 7b5c698ab8d9ae2db1d7fd9789f89308b749de8a, w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8).

Owner visual board PCBA-05-000-0456 JMS561U, likely 512KiB flash, exact SPI marking/voltage unknown. Documented GPIO8/D1 PWR pin8, GPIO9/D0 PWR pin61, VBUS_SENSE pin16, RST#65 are chip labels, not verified board wiring, polarity, rail measurements or firmware register map. No equivalence to F1F4/F3F4/FA0D/E8/50EC established. Crystal 30MHz reference is not proven timer/CPU frequency. No new hardware test authorized.

## A — static W2 READ/WRITE error dispatch

Inspected original local W2 bank0 from previously qualified baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, in existing W05 scratch /workspace/w05-fault-07. Address space CPU W2; flash bank0 +10000, bank1 +30000. Current checkpoint inspected bank0 only; previous packed R1/stock and both W2 mirror equality verified by earlier qualification, not rebuilt now. Exact disassembly anchors:

- ABD3 checks bit7B; clear branch ABD6 -> B085 (R7=IRAM40), then DCC3 with R7=1 (calls B085 again using IRAM40), then CCAC code2B, common AC17 installs callback A58D. This is a separate branch, not automatically a SATA timeout.
- Set bit7B: ABE7 reads7098, bit0 clear returns AC1D without advancing callback. ABEE reads7096, ABF2 ANL A,#E1, ABF5 CJNE R7,#40,ABFF. Accepted branch R7=0 -> DCC3 -> D4C7 clears632C/632F sequence -> AC17.
- Nonaccepted ABFF pulses6920 (1 then0), DCC3 R7=1 -> B085 then D4C7; AC0C rereads7096 into R7 and7097 into R5, AC14 LCALL A178. AC17 schedules A58D even if A178 returns without writing an error. Initial and second status reads separated by shared register writes and potential state change. No physical readback stability asserted.
- B085 writes351E from IRAM40, clears351F, conditionally reads6387.bit0; if set, DEC9 writes6387=80, sets351F=1. DF33 resets shared register fields through D7DF and D8F3 (5050/5054=E0,5051=80,008A and007A pulses). When351F nonzero, pulses6920 again, clears6387,7019.bit7, sets5056.bit1, calls B18F. B18F conditionally maps context with IRAM4A+R7 (IRAM47=0E and index<15) otherwise can choose3513=0/3514=10 or3514=FF, sets shared bit7E and bit10,34=0, callback DB3A. No proof physical SATA isolation or ordinary timeout reaches this branch.
- A178 tests status bit7 (code2C), bit5 (code26), then bit0. If bit0 set, checks error register R5 bits7..1 and bit02, chooses existing nonzero code; default2E. If bits7/5/0 all clear, A189 branches directly to RET A1D0, no call CCAC at A1CD. CCAC writes3488+IRAM40 if index<15, and nonzero error also writes IRAM41=03,42=01. Existing values remain if no new code is written.
- A58D tests D95D/D503/CFDA; CFDA checks7026/6387/714C bit0. Ready path writes5051=80, clears bit26,4B0D=0,4B0E=FF, conditionally writes50EC=04 or0082, calls A001/935F, clears4B0C.bit0, invokes B69E from4B12 then installs B974. Deeper A001/935F/B974 not inspected this checkpoint due compute loss. No assertion that this common callback reports GOOD or actual host response.

## B — new potential gap in classification (static predicate enumeration, not firmware execution)

Conditional on bit7B set,7098.bit0 set, and identical first/second reads of7096, all256 hypothetical status bytes partition by the observed predicates:
- 16 satisfy (status & E1)==40 (accepted gate, not evidence of physical success).
- 224 fail this test and have (status & A1)!=0 (A178 selects a nonzero error code, independent of R5, but correct context not proven).
- 16 fail this test and have (status & A1)==0: 00,02,04,06,08,0A,0C,0E,10,12,14,16,18,1A,1C,1E. A178 alone does not install a new error, yet AC17 schedules the common callback. Could preserve an existing failure, or be interpreted incorrectly later; downstream status/host completion and actual reachability unknown. This is not a proven false GOOD, not justification for a patch. Changing the common A178 classifier would also change unrelated callers. Prefer a verified narrow call-site correction if an actual error reaches host with wrong status.

The count was independently evaluated as an exhaustive 256-value logical enumeration, not a C/8051/emulator test. No new source or image executed. W01 Phase23D observed success gate40 and error boundary ABFF for51, not this full classification. No new evidence that incident was caused here.

## Objective blocker and exact next experiment

During subsequent static inspection, existing ATL sandbox orico-w01-phase21 stopped. Listing confirms all sandboxes stopped. Attempt to create separate W05 sandbox with cpp/developer/durable returned explicit "this account has no compute credit left, so new compute cannot start". No restart of sibling sandbox, no external mirror, no hardware operations. Native qualification NOT RUN, no new build/hashes, no native negative controls, no new regression claim. Static decode succeeded before stop; no claim that former disposable directory persists.

Once owner-local isolated compute available:
1. Recheck live heads and main governance, restore W05-owned scratch; verify exact original ZIP/raw, W08 base packer and current native core, rebuild R1. Continue same branch.
2. Execute actual6A76 dispatcher with ABD3 in5C:5D; cover bit7B=0, bit7B=1/7098=0, accepted status, normal error and unclassified16. Use explicit ordered 7096 first/second read pairs including accepted/error/unclassified changes, actual A178 table/CCAC values, existing error sentinel and zero, IRAM40 mapping and 6387 branch. Test original/R1 with strict E8/MMIO boundaries; no fabricated status, no arbitrary patch yet.
3. Trace A58D/A001/935F/B69E/B974 through actual subsequent callback to final response; establish context ownership and healthy command progress. Separate critical-section trap from true host completion. If unclassified values are reachable and lead to missing error, propose smallest call-site-specific candidate and verify failed command cannot produce success. If no safe independent alternative, record limitation rather than disable recovery.
4. Coordinate actual producer of bit7B/7098 and readback stability with W01/emulator; coordinate reachable MOVC ranges for existing Classic patch bytes with W08/Ghidra. Hardware pin mapping remains separate W06 gate.

EXP02/R1/R2 unchanged. No approved release, independent SATA recovery or physical parking proof; G2 incomplete/G3–G6 open. File-level rollback by original only. No changes to Native, root docs or other streams.
