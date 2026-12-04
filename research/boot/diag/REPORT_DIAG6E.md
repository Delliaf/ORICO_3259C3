# DIAG.6e — DF state map, fixed reads, context provenance and queue consumption

2026-12-02; PR14/Issue1; experiment pin 9f0e09df631660c869782569be7763a225c6f3e8; publication parent 9f0e09df631660c869782569be7763a225c6f3e8. DIAG paths only. Main governance AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e consulted. DIAG6d and Phase22A6f handoffs read; PR16 01c7e5d41153013a25b06fe4321601e693a99256, PR21 540ff3f6d21dce715b88a505e538dda10f0c4f1a, PR10 cbaf74c80da6a0d6da8b4fa55b9d8c64d8448624 noted. No new parallel code consumed. No hardware commands, device I/O, patch, or original data upload.

## A — complete local dispatch table, not full command semantics

Original DF handler 0C69 increments XDATA3508 and dispatches based on prior state. All 256 previous values executed up to the branch target. States 0–7 route to 0C9F,0CC8,0D96,0E04,0E18,0E8D,0ECE,0F7F respectively; other values route 0F86. State0, state1, and state6 each have an additional selector in XDATA35EA; all 256 selector values for each tested until local target. This identifies all local dispatch alternatives, not all permissible on-wire transactions.

| Local state | Entry | Classification |
|---|---|---|
| 0 | 0C9F | continuation setup; special branch to state6 |
| 1 | 0CC8 | alternate paths: indirect read, transfer/control setup, fixed pair read, configuration byte update, reject |
| 2 | 0D96 | hardware-context operation setup, actual completion not tested |
| 3 | 0E04 | returns saved context byte |
| 4 | 0E18 | hardware-context operation setup, actual completion not tested |
| 5 | 0E8D | inverse XDATA copy (static only; do not enable live writes) |
| 6 | 0ECE | special operation routing; later hardware behavior open |
| 7 | 0F7F | completion operation BF5B; deep body open |

Stage1 fixed pair body 0D79 reads 7058 then 7059, stores exactly two bytes to response buffer, sets IRAM41=4 and length2. All 65536 byte combinations pass; no SBUF activity in model. 7058/7059 also appear in ordinary firmware hardware-related operations (e.g. C883 and C88A); no physical read-clear or side-effect proof. Stage3 0E04 returns exactly one byte from 34F8 to response buffer and length1; all 256 byte values pass. 9689 conditional producer copies eight fields at 342C,342D,3430,3431,3432,3434,3435,3436 to 34F8–34FF for two context operations, or copies 342C to 34A0 for a separate context branch, or sets flag at 3417 otherwise. 1280 cases (five command values, all 256 synthetic seeds), continuation D883. Thus 34F8 is a saved operation context field, not evidence of UART history.

Two alternate setup bodies 0D96/0E18 tested for all control byte values and four synthetic input patterns, 2048 cases. Two accepted controls initialize context, clear the 18-byte context record, fill selected fields and schedule separate continuations D307/D31D. All other control values tested enter local error routine CCAC, setting 3488 and IRAM41/42. No hardware-context operations executed after scheduling. D307/D31D statically invoke B2D2 and set further continuations AC68/B539; 0E8D statically calls AB00 with inverse buffer/source relation; 0F40/BF5B require separate analysis. Do not treat any of these as diagnostic read-only paths. No new on-wire command construction provided.

## A — remove prior ingress stub in isolation

C65E was stubbed in DIAG6d ingress fixture. Here execute actual C65E independently over all 256 XDATA78E2 values and all 32 queue slots (8192 cases). Zero ready byte leaves XDATA unchanged. Nonzero writes 78E2=80, sets indexed queue entry to FF, increments queue cursor 3FAD and masks to 1F. This is queue-consumption logic with synthetic memory, not proof of actual controller acknowledgement or integrated scheduling. Need integrated replay 551C including C65E and 55D1 onward.

## Windows utility requirements (design only)

First release should be diagnostic-only, no raw command entry, arbitrary memory addresses, write functions, configuration changes, firmware update or automated recovery. Offline replay and parsing must distinguish synthetic snapshots, errors, incomplete reads, actual device identity and unknown fields. Live transport disabled until supported hardware identity and read-only whitelist are separately reviewed and owner authorizes a particular isolated test. One outstanding request at a time; stop on failure; never report success solely from host boolean. Timeout at host does not recover firmware's unbounded waits. Candidate fields 34F8–34FF have local software provenance but no proven safe live read contract; 7058/7059 are not approved. No executable device transport prepared in this checkpoint.

## Reproduction

Python 3.13.5, owner-local Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998, ZIP 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, raw 524288-byte SPI SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, duplicate W2 equal. Phase10 VM SHA256 814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e checked; local XCH direct and JMP @A+DPTR additions only. Original VM unchanged.
    python diag6e.py /path/phase16 /path/binaries_only.zip run1.json
    python diag6e.py /path/phase16 /path/binaries_only.zip run2.json
    cmp run1.json run2.json
Two completed runs exit0, byte identical, 78336 scenarios each. Source SHA256 5adead0811f06c5b95b13cfca6c8ec6d77f588ab91abae7cb5c297a1f647e898, Git blob 5c58a67d2dca4f6365deafee83a1f32344e98670; result SHA256 460700df96df364ef18c0e813a3cfd77922259a31f212d63ce262e1c00f47713, Git blob 75eb2423cd91f5cd82c6253492667a4c91365c63; exact Git blobs match local. Independent Ghidra/E4 replay NOT RUN; complete USB exchange, actual hardware and safe addresses NOT RUN. Next DIAG6f integrated ingress/scheduler, remaining DF branches, explicit address ownership, whitelist and Windows offline utility skeleton; retain clock/UART open items.
