# DIAG.8l — timer admission and actual reported geometry: cross-role evidence

2026-12-04; #1/#6 PR14. No fresh device or original execution. This is a new bounded document-level correlation using existing observed and modeled evidence.

## Timer admission vs expiry

Historical actual 050 current/saved threshold 6000, default 18000 (7Q); DIAG8j conditional prefix arithmetic. EMU progress summary: 1232 W2 turns per matrix of 12 cases, zero selected timer/helper entries, latch accesses and counter byte changes. Even the intentionally artificial assumption of initially zero count, one admitted tick per turn, and combining all separate sessions gives 20.533% of 6000 and 6.844% of 18000 (deficit 4768/16768). This is a conditional arithmetic bound only, not a physical rate or elapsed time. The decisive result is zero selected entries, not absence of expiration. W01 24I synthetic stable scheduler observations and GHIDRA structural power exports do not prove autonomous timer admission. For EMU/CLASSIC, distinguish reported policy, runtime policy, elapsed state, successful explicit operation and actual physical standby; evaluate ordinary observed entry and independent elapsed-counter observation before interpreting expiration/nonexpiration. Do not repeat the same unchanged loop merely to inflate counts.

## Geometry

Actual historical RC16 report 7X: last LBA 7814037167, 512 logical bytes, 4000787030016 bytes, RC10 saturation. Reported count 7814037168 sectors. EMU modeled counts 7812500000 and 7812499992; both exceed 2^32, deliberately unequal. Delta from historical count 1537168/1537176 sectors (787030016/787034112 bytes). Good boundary coverage, not exact reported geometry or physical ownership. EMU booted original W1 service retains separate W2 fixture; no original RC16 qualification. EQ0 observation criteria: identify exact test media and its own independently verified geometry, not assumed virtual geometry or historical production disk; distinguish 32-bit boundary, valid last address, invalid address, peer identity, error and durable completion. No concrete device procedure, writes or admission. ADR-0004 paper preparation only, no gate waiver.

## Actual checks and inputs

13/13 document assertions in fresh JS isolate: 7Q contains '6000 vs18000'; 7X contains '7814037167' and '4000787030016'; both EMU summaries share baseline; progress timer entries=0; helper/latch/counter observations=0; aggregate turns<6000 under artificial assumption; (7814037167+1)*512=4000787030016; both modeled counts differ from reported count; both >2^32; 160+80+16+16=272 successful operations; both hardware_validated false; 24I explicitly 'not actual asynchronous ingress'; Ghidra explicitly 'No new runtime'. Reproduce by fetching pinned Git files and applying the stated assertions. Original execution/raw 050 NOT RUN; prior test counts not repeated, no independent silicon proof.

| Commit | Path | Blob |
|---|---|---|
| f5c7376875cf24d6c1a7393a96f367de1bb57e36 | research/boot/diag/REPORT_DIAG7Q.md | 206f83b8a7d06212079bbaf19fd1b913dd62eb46 |
| f5c7376875cf24d6c1a7393a96f367de1bb57e36 | research/boot/diag/REPORT_DIAG7X.md | 08c33f40a372e0732f702d359c3cf28d8891048a |
| f5c7376875cf24d6c1a7393a96f367de1bb57e36 | research/boot/diag/REPORT_DIAG8J.md | b24e262b4b52b4257bbce4cf0967fe5e8be1299b |
| 6f9a5e9bcb68e6d7342e1831bbba532b7306b62f | emulator/docs/results/E4A_W2_PROGRESS_FILE.json | c4ebea174a5c7d59f64f6f007f5b170dfcc3f5d7 |
| 6f9a5e9bcb68e6d7342e1831bbba532b7306b62f | emulator/docs/results/E4B_LARGE_MEDIA.json | 0770d45f9dde750aa2da184cde54c743e6c923e7 |
| 69c49b165c27cd6efb736fe0b6630ffdc9807caf | tools/ghidra-jms56x/POWER_REGION_EXPANSION.md | 77b797111e4de81d6c4c6e49c880cfb1a007453d |
| f5c7376875cf24d6c1a7393a96f367de1bb57e36 | research/boot/phase22/REPORT_24I.md | 72158b5ca80126388e2c877e7f4c9a160f8bc9b3 |
| 1411a89ed153d358072c39c924c39515efe7da15 | docs/decisions/ADR-0004.md | 24836a3876c4785da30c820f5e1e23d5adfde924 |

Concurrent W01 24J advanced to e7840dada2e868280cd4f378c91e51970565ecc8 during work. No changes to DIAG paths in delta; parent advanced non-destructively. 24J report reviewed separately; no new assertion about its execution beyond reported scope.

## Environment and next action

Termalin lab runner works; detached DIAG worktree at 545fd2f642801f2ed9ef6265773432dd569aa29f has extensive existing modified/untracked files. Fetch succeeded; preserve all local changes, no reset, clean or stash. Publish only role-owned documentation through connector. Actual local original/050 input availability not verified in this iteration. Next consume genuinely new ordinary event-admission and recovery evidence, prepare EQ0 documentary board/recovery gaps with W06/LEAD. No new device operation, firmware change, tool feature, physical admission, export or formal blocker closure.
