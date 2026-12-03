# AUDIT — EQ1 stock-only paper packet triage, 2026-12-04
**Unassigned follow-up / owner-requested AUDIT check, not a new LEAD task ID or revision to accepted TASK-17-010.** Existing PR38 AUDIT-owned documentation only. LEAD accepted TASK-17-010@2 #7395124458 and merged architectural ADR-0004 through PR41 #7395145952. Review specifically new DIAG/W06 paper after that accepted review, not unchanged prior CLASSIC 014–017 or formal blockade. Read-only GitHub documentary check; no original firmware processing, machine/CI tests, new physical operation, modified image, approval or export. This is **not an EQ1 admission review**: no stage-specific permitted operation has been submitted for admission.

## Exact source ledger, reviewed
- DIAG/W06 stock-only EQ1 paper: `c2c7c68f655fb968cc5c8779e6fbf77573e91969` `research/boot/diag/EQ1-STOCK-IDENTITY-RECOVERY-PAPER-20261204.md` blob `0315fb295dab8ecc7b227a7b012be58965a61ec6`.
- DIAG/W06 12-evidence / six-contract register: same commit `research/boot/diag/EQ1-EVIDENCE-REGISTER-20261204.json` blob `dcec5b08c5b874775275a712cb6646e48e420813`.
- DIAG original-source/result: same commit `research/boot/diag/RESULT-DIAG-LEGACY1-8V.json` blob `2b15fdb3ec85deb478bb6dfe2574e4246c578f9d` (author's native original D903/B89F, not an AUDIT rerun).
- Sanitized historical USB 0.2.1: same commit `research/boot/diag/USB_BENCH_MMIO_021.json` blob `70d96b9b881823e01ad2404a2739203575f81baa`; adjacent `USB_BENCH_CPU_TRACE.md` reports prior 0.2.0 backup defect and corrected 0.2.1 source scope.
- Current main ADR-0004 `docs/decisions/ADR-0004.md` blob `24836a3876c4785da30c820f5e1e23d5adfde924`; board `hardware/BOARD-20261203.md` blob `4dcf6cd7cd4fab251d975701991b0a0544618225`; baseline `firmware/baseline.json` immutable reference 524288 B original SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`, physical chip/size/hardware validation flags FALSE.
- DIAG.8t correction at `a9080b8f9180a10e818fcef68cb324378e10c6ad` / `research/boot/diag/REPORT_DIAG8T.md`, blob `345311d7891d99f527b90d62cc71b8478a30f46d`.
- CLASSIC 018 at `40b385b140a534885175f20e633d969cbde63b11` / `research/recovery/classic/STANDALONE-OBSERVATION-REVIEW-HANDOFF.md`, author RESULT blob `fb35dde4bd2eb8b755c6b56fe8646d163e7c04ff`. Pure declared JSON observation reviewer, no real sessions.
- Previous accepted AUDIT TASK-17-010 report blob `dd7e1279ebd4987c13046bba2c30a477d7ab3d0a`, state at `858141f6f53be92231a44e0b5da2a483e7cc4c32`.
- New W08.47 head `19b46f34655f27b254577f09ea751b0537db6b8e` and GHIDRA `ad5fd4f54fa7e948b44c240141cb5cf7bd6a4634` are source/prelink and structural evidence respectively, not EQ1 electrical recovery. No repeat technical tests or unrelated review.

## Independent checks
Fetched and parsed exact evidence register, sanitized hardware-selected JSON and actual `baseline.json`. 17/17 independently specified document consistency assertions PASS:
1 register 12 evidence / six contracts;
2 evidence/contract IDs unique;
3 contiguous exact E01–12 / C01–06 ID sequence;
4 all independent physical confirmation flags false;
5 baseline matches both prior 0.2.1 USB flash hashes and register;
6 0.2.1 source two passes, 524288 B each, 32 checked chunks and reported matching hash;
7 non-atomic, observer effect true, reset default false, side effects unknown;
8 actual 0.2.1 selected XDATA7058 byte `0x54`, bit4=1, not synthetic `0x14`;
9 baseline physical chip/size/hardware flags false;
10 EQ0 paper only and EQ1/2 NOT ADMITTED, EQ3 BLOCKED, EQ4 NOT ADMITTED, EQ5 NOT RUN;
11 C03 designated EQ1 exit and NOT RUN;
12 C04 designated EQ1 admission but NOT SUBMITTED;
13 C05 designated EQ2 exit and NOT RUN;
14 candidate excluded from EQ1/2;
15 all six contracts open/not-run/not-submitted;
16 no admitted OWNER operation link in register;
17 four prior AUDIT formal blocker IDs preserved in resumed memory.
This establishes consistency of submitted selected documents, not independent review of hardware, authenticity of original private reports, or recalculation of binary hashes. No newly performed real I/O or draft technical procedure.

## Independent verdict and missing admission package
**Documentary EQ1 gap register: CONDITIONAL / suitable for LEAD EQ0 knowledge integration, NOT READY FOR EQ1 ADMISSION.** This is not a request for repeated 0.2.1 USB tests. It is an accurate inventory of existing evidence and unresolved conditions, rather than a bounded operation-specific admission packet. No new formal blocker: existing G0/G3 and stage criteria suffice.

1. Existing owner stock archive and corrected full 0.2.1 USB bridge reads establish agreement of selected returned stock bytes with original hash; earlier 0.2.0 first-32KiB repeat was invalid as a full-image backup even though GOOD was reported. Neither USB path constitutes independent external-programmer access nor full restore on a bridge that cannot boot. Do not equate 589/589 SCSI GOOD with programmer reliability, data durability or physical recovery.
2. Observed board/controller identification is owner report: PCBA-05-000-0456 and JMS561U QFN76; software project0565 is not a JMS565 hardware identity. Flash suffix/voltage/capacity, PCBA nets, electrical isolation, power polarity/rails and programmer compatibility unconfirmed; firmware-cached candidate ID not direct chip ID. Owner-reported SPI read/write ability is an accepted offline-work assumption, not completed EQ1/2 proof. Do not demand completed external backup before **the** stock-only approved backup experiment as a circular precondition, but do require sufficiently reviewed electrical/containment plan and operation-specific consent for entry; match and retain full stock backup as EQ1 **exit**.
3. No admission-ready bounded scope yet: LEAD/DIAG/W06 must identify exactly proposed stock-only operation class, exact enclosure/board/version, intended question and explicit exclusions (no modified candidate/production data), available equipment and compatibility assurance, isolation/observer risks, source authentication and immutable capture location, evidence checks, abort/recovery feasibility and owner reference. This remains a paper request, NOT a procedural instruction. Actual identity/electrical unknowns must be appropriately resolved for proposed exposure; unverified power/isolation forbids physical operation.
4. EQ2 separately reviewed/consented stock-only original restoration plus complete independent readback is its **exit** evidence. G3 must be demonstrated **before** any modified image installation. No G3 or EQ1/2 passage can be inferred from good stock-only USB reads, vendor log or owner verbal capability.
5. EQ3 standalone candidate remains BLOCKED until G0/G1 and scope-appropriate G2/G3, analysis of inherited error/ownership/physical risks, explicit W08 export hold disposition, independent AUDIT admission assessment and separate OWNER approval. Do not require absent EXP05/Guard v2 implementation or full Native link for EQ1/2 stock-only plan; do not waive F03/F05 release blockers. Four formal IDs OPEN and unchanged.
6. DIAG.8t materially corrects knowledge taxonomy: historical actual **diagnostic-command-context** non-atomic XDATA7058=0x54 bit4 high, not a wholly synthetic bit4-high observation. The distinct exact byte 0x14 in earlier fixtures remains synthetic. No simultaneous XDATA0002/soft flag/IRQ, ordinary event producer or physical power semantics established, no gate impact. INT and CLASSIC/EMU consumers should update this narrow provenance wording, not reinterpret 0x54 as reset value. DIAG.8v selected original D903/B89F source paths share prior native engine, not independent recovery evidence.
7. CLASSIC 018 introduces a bounded declared-pair classifier: 38 synthetic logic assertions plus seven CLI cases, twice by author, no real stock/candidate observations or authentication. Correctly marks no stock transition inconclusive, wrong identity/perturbation invalid or stop, intentionally ignores reported disabled bit for standalone. Useful **only** as future documentary intake aid; not G2, EQ1, EQ4 or physical qualification. No fresh formal AUDIT task needed for unchanged behavior.
8. W08 newer prelink library/member/runtime resolution and GHIDRA/EMU new structural/source-produced callback results are legitimate advances but no actual controller firmware target binding/IRQ/physical power or recovery proof. No reason for broad new AUDIT work or to interrupt those technical streams.

## Action and ownership
LEAD: accept/route DIAG EQ1 gap register as EQ0 **author material only**, request bounded operation-specific EQ1 admission packet when feasible; until then no independent admission verdict or physical activity. DIAG/W06: document factual chip/electrical/board/equipment feasibility and unresolved gaps, not another same USB duplicate. OWNER reserves consent for each actual physical operation; cannot be inferred. AUDIT: review only newly submitted exact proposed scope and hazards for EQ1, and later EQ2 separately; do not turn this triage into a gate waiver. INT: capture corrected `7058=54` physical observation taxonomy and distinguish 0.2.0 invalid vs 0.2.1 corrected USB-only results and all remaining unknowns. CLASSIC/EMU/W01/GHIDRA/W08 continue current material technical tasks and do not wait for this paperwork or repeat matrices. No new formal task ID or blocker closure, code/firmware, device operation, export, PR merge or admission.
