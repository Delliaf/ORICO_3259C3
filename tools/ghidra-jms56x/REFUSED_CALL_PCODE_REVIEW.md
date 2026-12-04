# GHIDRA — original direct CALL targets that refuse ordinary C boundaries

Issue #20 / PR #21. Continuation after direct-jump diagnostic C expansion technical commit827b86425f1a2e9370609cd204a36b472919cd77 and refused-jump P-code review f85d163bc61cb859b07c7e4f6f0cd56725504398. Goal: genuinely extend classification evidence for original callback/inline-helper targets, without arbitrary C function generation.

Every selected origin is the exact target of one or more original 8051 classified LCALL/ACALL instructions and remains outside previous ordinary, conditional, partial and separately labeled diagnostic jump-island reviews. All original CODE SHA pins, W01 root provenance, prior 266 diagnostic C plans and all three previous 48-root detailed P-code review SHA256 identities validated. Raw P-code offsets and instruction counts were checked against the immutable original saved Ghidra export. For each target retain exact byte-level outgoing branches and stop at RET, RETI, computed or unknown helper boundary. Do not equate original CALL to evidence of a well-formed ordinary C function.

| Original view | Previously unreviewed direct CALL target roots | Additional distinct classified instructions | P-code memberships |
|---|---:|---:|---:|
| W1b0 | 5 | 227 | 317 |
| W1b1 | 3 | 108 | 119 |
| W2 | 7 | 66 | 130 |
| **Total** | **15** | **401** | **566** |

The 15 roots were refused by existing original ordinary C closure: no-ret, no-ret-path, nonordinary-exit or special-entry. The latter includes historical W1 inline copy/switch and W2 inline selector/dispatch helpers with computed exits; no new run-to-target is claimed. Three of the reviewed roots have no demonstrated terminal return, explicitly recorded rather than fabricated. Original callsites: W1b0 14, W1b1 3, W2 39 (56 total, not necessarily independently reachable). Original code and Ghidra C untouched. No new standalone functions, no generated C from this step, no semantic equivalence, no target linker build or physical qualification.

Cumulative **structural-only** unique classified start accounting: **52,079/54,544 (95.48%)**, 401 above prior 51,678. Remaining **2,465 classified instruction starts** are outside current static reviewed union. This percentage includes separately labeled diagnostic code fragments and partial P-code review; it is not the fraction of correct C restoration, runtime execution, true ABI, physical controller functions or release readiness. The established rooted ordinary C candidate count remains **1,449** and independently semantic-source-qualified callback functions remain **7**.

## Reproduction and privacy

    python3 -B refused_call_pcode_review.py PRIVATE_GHIDRA_SCRATCH PRIVATE_JUMP_ISLAND_PLAN PRIVATE_JUMP_PARTIAL_REVIEW --out NEW_PRIVATE_OUT

Recomputes each original direct call target and prior coverage from independently pinned input, preserves special-entry and no-ret rejections, uses original Ghidra P-code index and exact raw edges. A second full run yielded byte-identical all-three-view private review JSON, per-view summaries and global aggregates. Private P-code, code and detailed per-instruction records remain in assigned GHIDRA role scratch refused-call.QBaKwl/result. Only reproducible source and sanitized aggregate shared in GitHub.

Continue context-safe computed-target/IRQ and native original ABI qualification, especially the remaining original nonordinary regions. Do not merge standalone C solely from a diagnostic root, change firmware, flash device, modify other roles or close formal AUDIT blockers.
