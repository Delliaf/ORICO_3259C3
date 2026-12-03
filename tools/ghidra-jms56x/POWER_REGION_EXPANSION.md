# GHIDRA — stock timer, idle scheduling and reconnect coverage

Existing PR21/#20, parent 0343c83ba9bf145ea1593cbf93bebeae74066ede. Owner priority: expand actual firmware coverage, not optional tool polishing. Read main AGENTS and current role handoffs. W01/DIAG current head 67fe83e57cccfc130c5fbc93dd017d8e36caf126; EMU c00cf56bf79fca556de166dc8e255090416de00d; CLASSIC 4b05dc02368eec8731df0b9b1f1a41c4d2450c00. DIAG.8i-k distinguish runtime policy history, unsigned timer arithmetic, threshold and latch semantics; EMU joint boot does not yet establish timer admission or peripheral transport. CLASSIC preserves stock protective and explicit-stop behavior; no physical semantics inferred. No prior execution matrix repeated.

## Exact evidence and scope

Existing documented W2 entries drawn from CLASSIC EXP02-HANDOFF.md, EXP02-PARKING-HANDOFF.md, POWER-ROUNDTRIP-PHASE16-HANDOFF.md and DIAG.8g retained-state witness. 32 starts in four related groups; all classified. Prior ordinary, conditional and partial command review inputs verified against published SHA256. All eight already covered starts excluded from new decompilation. Of 24 uncovered starts, 22 meet existing ordinary structural rules; two require bounded partial review. No changed classifier, forced flow, new helper convention or inferred physical state.

Actual original private lab Ghidra12.2 PUBLIC, existing ClassifiedDecompile.java, fresh isolated project, 29363 classified instructions, 343054 P-code operations, 32317 raw edges. 22/22 C outputs, zero failed, 45294 C bytes, 603 memberships/597 unique, 591 additional unique over prior ordinary and full prior review union. Raw P-code and edge exports byte-identical to previous W2 exports; original CODE unchanged. Two partial regions have59 memberships and59 new unique over the expanded union; review-only, no forced C. All32 selected starts represented. Groups: timer2 ordinary/2 partial/3 prior; idle scheduling9 ordinary/1 prior; report/reload4 prior; detach/reconnect11 ordinary. No new runtime or independent semantic equivalence, ABI, electrical power, transport acknowledgement, complete parking/flush or persistence claim. Existing protective paths not modified.

Global totals: 1220 ordinary C regions,29545 ordinary unique; 14 conditional regions,31957 unique ordinary+conditional; 5 partial regions and32057 unique including partial of54544 classified starts. These are structural coverage, not a percent of fully recovered firmware. New wrapper synthetic tests NOT RUN; actual original runs passed, known historical hashes and exact raw export comparison enforced. No device action, changed image, release or AUDIT gate closure.

## Reproduction / retained output

    python3 -B power_region_expansion.py PRIVATE_SCRATCH PRIOR_CONDITIONAL/w2.json PRIOR_COMMAND_REVIEW --out NEW_PRIVATE_OUT

Existing Ghidra isolated fresh export contract as in COMMAND_REGION_EXPANSION.md; use NEW_PRIVATE_OUT plan and its pinned SHA256. Actual run exit0. All original-derived C and detailed plan/review remain in assigned private scratch power-regions.Y87RoM/result; only source and sanitized aggregate in GitHub. No new CI, server configuration or other role storage changes.

Next: additional evidence-qualified scheduler/callback regions and unfinished context-specific entries. Continue actual coverage first, no redundant ordinary re-export or optional polish. Formal safety/release constraints remain.
