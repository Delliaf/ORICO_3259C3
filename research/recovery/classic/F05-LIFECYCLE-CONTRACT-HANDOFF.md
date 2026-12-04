# CLASSIC F05 — synthetic lifecycle acceptance contract

2026-12-03. Existing legacy #5 / PR11 lease, parent 586958adedfb9f92167384d2c6d38df42294c9a3. ADR-0003 and CLASSIC instruction from main, LEAD checkpoint #17 comment7377545843 reviewed. Existing resume and RESULT-CLASSIC-LEGACY5-001 recovered; no new task ID or reassignment.

## Scope and dependencies

This is a deliberately abstract source-only acceptance oracle, NOT an implementation or replay of original firmware, not a patch, and not a new independent native/Ghidra engine. It complements the existing F05 downstream retirement result by making required safety properties testable independently of firmware addresses. Both the transition table and reference function were authored in this session from the same proposed policy; independent audit has not occurred. Actual physical event attribution, unique identity across reset/reuse, durable completion and delivery must be established separately, not simulated as proof.

Read current W01 J3w and DIAG7j at 96537efa32236f4ca19a26aa77b659a65e9a9f90, EMU 4a51d5c241f683bfeff8e4289d0fa41a94910ad2, GHIDRA 84a6effa1644bb1a8d2471f6710d1f8f7454f523, W08 981c6cbc454f03fcb9bb526ab9ed8182e044f0b5 resume files. W01 discovery limits require validity and freshness; DIAG observed HDD metadata remains non-atomic and physical bay uncertain; EMU/GHIDRA independent original execution and target CODE safety remain outstanding; W08 source-only qualification is not release. AUDIT d45d2741aadaa395e822f693bda569d4b4da49f1 review AUD-TASK-17-002-02 remains blocked. No dependency implementation imported.

## Acceptance model

The hypothetical request has immutable owner/tag/generation and one outstanding obligation. A matching confirmed durable completion may prepare GOOD; explicit failure or timeout prepares error; unknown is not success. Error is retained once terminal, matching delivery can retire only a terminal request, and duplicates cannot retire it twice. Another request is not modified by an unrelated event. These are scoped model requirements, not a statement of actual firmware storage, real counter values or the physical meaning of any register. Finite two-value identity dimensions, two independent abstract owners, five states and five event kinds; no allocation, rollover, real generation reuse, resets, asynchronous interrupts, media, actual transport or counter ownership are modeled. A delivered terminal outcome is final in this model; real recovery and cancellation must prove separate contracts.

## Reproduction

    python3 research/recovery/classic/test_f05_lifecycle_contract.py

Python 3.13.5, two exit0 runs, byte-identical result SHA256 544666f21fa9e63186306c2c5c9a7943f5b8fd8889e24c97ab19ed4b09af96b5. Source and result Git blobs 8007320772d3495078543eea2379cd0b95bd462a / 69d66b2c2f79db2c83384dfb360f03730e35f4a9 read back exact. 1600 single-event cases and 64000 two-event sequences compared to the explicit transition table. Seven synthetic model mutations each produce nonzero disagreement and are rejected: owner/tag/generation omission, unknown as success, premature retirement, erased terminal error, repeated retirement. These are mutation tests of the abstract reference only, not mutations of original or candidate firmware. The original owner backup ZIP and Phase16 archive SHA256 and two matching raw images were rechecked locally; no private input required by this test, no extraction/lift run this session.

## Disposition

Research submission for knowledge-only review. All three existing AUDIT blockers BLK-AUD-TASK-17-002-02-01/-02/-03 remain OPEN. No candidate/manifests modified, no native/target/packed replay or physical qualification, no CI dispatch, ATL, hardware actions or new workflow. G2 partial/G3–G6 open. The next actual firmware checkpoint must establish immutable request identity, event provenance and generation lifetime, then compare actual independent original/candidate behavior to reviewed requirements; do not infer missing hardware semantics from the abstract model. LEAD: coordinate EMU/GHIDRA/W01 evidence and INFRA environment, retain legacy task; INT/AUDIT: review this explicit acceptance specification separately from original evidence; W08: preserve affected profile blocks. No task closure, no release.
