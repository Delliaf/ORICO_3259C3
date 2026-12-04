# W05 — READ/WRITE admission, busy timeout and preserved administrative state

2026-12-03, PR11 / issue5. Parent 4c5058ef1eccf5764f9314de63f5e0ae6b2ea34c. Scope W05 only; no firmware edits.

## Inputs and environment

Current main AGENTS e21b5435332ff8ebbea2f72d0f669f4f80c5aa5b, WORKSTREAMS 713a8c28557c41a41ebd261108889306bb4d8425. Read previous W05 scheduler/IDENTIFY and readiness handoffs, W04 accepted write-trace and completion-followup, live W01/DIAG 25008a3dfa9b906d447ce8c620d732aa5cfc1b40 (J3f and J3g coordinator handoff), W08 b216c487bacf16ff210628dc8c9d330964755ab9, emulator e169e549c6bf8d44cfef9cc3c2c9e79eb56805dd and Ghidra ee4cd3cc0c40d2b89c45b89f676be05c4a53d3c9. J3g independently reaches D042 EF/02 on both setup branches; no actual media cache effect proved. Ghidra local masks do not close global CODE-as-data. W08.23 CI-safe proposal is source-only and not a real-image gate.

No ATL calls or lifecycle actions. Local ChatGPT container GCC14.2.0, Python3.13.5. Owner-local backup and Phase16 archive SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311 and 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998 verified; two matching 524288-byte images raw SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. W2 code views equal. SHA256SUMS_UNIFIED.txt 281 entries checked exit0; individual C-lift and VM hashes independently checked in script. No private inputs, listings, generated binaries or diagnostics uploaded. No workflow changes or CI dispatch. Existing Actions can check source-only tests; original-image tests remain local. First exploratory -O2 compilation exceeded local timeout; final -O0 strict C11 warning flags completed. Native ABI15, Ghidra, SDCC, uCsim and full candidate regression NOT RUN.

## A — original admission contract

W2 CPU 7B0D, with bit0F set and bounded valid READ/WRITE CDB/flags, executes 944A validator, then sets bit18 and checks bit10 at 7B26. When busy it does not enter 7B2B: writes XDATA7E21=64h and schedules foreground54:55=9E11. When bit0F clear but bit18 set, 7B64 similarly checks bit10 and on busy writes7E21=50h and schedules9E11. Both paths leave admin6C:6D, IRAM45, shared stack and selector unchanged in tested fixtures. When busy clear the respective prefixes reach 7B2B or 7B6E before taskfile preparation. Numeric deadline values are not physical time units. D64C schedules7B0D after ingress; that preceding full queue and IRQ path was not exercised in this test.

9E11 checks bit10 at entry. With busy asserted and explicit nonzero 7E21 it waits, reading only that timer byte. With busy asserted and explicit zero it sets local error0B via CCAC, using IRAM40 logical index, schedules DF45. If bit16 set, DD72 also clears separate auxiliary pointer342A/B and bit16; this is NOT the stack3424..29. Actual DF45 -> D16B preserves error flag and selected error byte, selects DF5E, with tested peer record and admin stack retained. This is local completion preparation, not host status delivery or ATA termination.

7FF5 independently tests D95D (mode bit00 selects 50E5.bit0 or 006B.bit7), then branches to7FFD or8089. No bit10 guard in this bounded prefix; both busy states produce identical ready/not-ready selection. Stop before actual submission, not proof this callback is legitimately reachable while admin busy.

## Relevance to prior scheduler conflict

The 32/256 previously constructed pending RW/admin conflicts must not be interpreted as normal new ingress bypassing arbitration. There is a demonstrated existing high-level busy admission gate. To establish reachability of the earlier conflict, investigate an already-admitted command and a subsequent legitimate administrative producer/IRQ transition setting bit10 or changing ownership, rather than forcing fresh RW through7B0D. The lower-level readiness prefix alone is insufficient to exclude this race. Do not remove D695, force selected recovery, or save stale continuations without transaction-lifetime proof.

## Tests

672 paired local scenarios (each C lift and opcode VM): 256 busy waits,256 busy timeout/local error retirement,32 idle admission prefixes,64 lower-ready and64 lower-not-ready. Both W2 mirrors,4 PSW banks, logical context0/1, varied bit0F, CDB28/2A, IRAM48=40/80, auxiliary bit16, explicit timer observations. 29952 executed C-lift steps,1600 ordered reads,1536 ordered writes. Strict allowlisted C-lift XDATA bus; separate original opcode VM uses dictionary-backed fixtures, exact ordered traces, final XDATA and selected IRAM/bit state compared. Two complete runs exit0, byte-identical result. No new mutation controls, full CPU/IRQ equivalence, physical bus, timer generation or autonomous scheduler evidence. Actual original instructions only, no successful SATA event fabricated. Existing R1/R2/E1/E2 manifests unchanged; no packed image built here.

Reproduce privately:

    python3 research/recovery/classic/test_rw_admission_phase16.py /owner-local/binaries_only.zip /owner-local/extracted-phase16

Exact tested source blob f22fd0cb92992d0196d35bec3147c7e78676efd3; result blob 8867302fa67fbf6f40eebd419e16f3408740c3fc; result SHA256 e270ed1aef9b0ac18f70324faca6144a1602c6b288b852fcb340725b44daa096. Rollback repository additions by revert; original untouched. No release approval, G2 incomplete, G3–G6 open.

Next: map which administrative producers may execute after a legitimate RW admission, including ingress/IRQ lifecycle and completion; inspect actual bit10 transition producers and preserve existing busy gate. Independently pursue RPM producer and W1 rail evidence, and cache policy coherence (D042 plus 4C75/4E04/4C5B, MODE SELECT and reset), coordinated with W01/W08. No change to other workstreams or infrastructure.
