# GHIDRA — completed conditional review and new command regions

Existing GHIDRA PR21/#20, parent 918d749bf2fe0227a9090d2d6bcf91363b6b5804.
Owner priority: new firmware region coverage. Persistent runner recovered; safely reconciled previous untracked source against the published branch. No system or runner configuration changes. Main and branch checked; W01 current head b640d9bbc651bfed84a40835643b7db64230db68, EMU observed 82c9648fa6311872a0f26d1a08bc43778aa9cc41. W01 bounded contracts and actual callback evidence from prior W2_COVERAGE_EXPANSION.md; latest W01 handoff still ends 24H.

## Finish 13 conditional review regions

Actual all-three-view run exit0. Stream existing P-code records instead of making a second full decoded list (only necessary change to complete the previously interrupted work). Exact historical ordinary plans, 18 historical file digest checks, all 32 refusal entries, root inventories, raw edges, 54544 P-code instruction starts and 621846 operations rechecked. Historical conditional aggregates matched: 13 regions, 2713 memberships, 2370 unique, 2315 additional over ordinary union. Original per-row Phase16 archive comparison not rerun. Read-only review, not new executable C. Raw helper effects retained as references; 199 ordinary-call return assumptions explicit.

## 12 previously uncovered command starts

All 12 starts were outside both previous ordinary and conditional coverage. Added explicit entry seeds with existing structural acceptance rules, no flow override. Eight new ordinary candidates (480 memberships, 430 unique, all new to prior union). Actual Ghidra12.2 PUBLIC headless isolated fresh project, original W2 unchanged, 29363 classified instructions, 343054 P-code operations, 32317 raw edges, eight C completed, zero failed, 36240 C bytes. Raw P-code and edges byte-identical to earlier full original W2 export. First preparation exited1 before Ghidra due guessed installation path; corrected to actual ghidra_12.2_PUBLIC/support/analyzeHeadless. Successful invocation exit0. New command_region_expansion.py reproduced the exact private plan. No executable C equivalence, physical ownership, transport delivery or linked ABI claim.

Remaining four starts: one additional conditional region, 97 distinct new instructions; three partial structural regions, 54 memberships, 41 distinct new instructions over ordinary+conditional. Boundaries: two computed exits, one opaque call, three ordinary RETs (existential paths, not termination proofs). No guessed successors, no forced C. All twelve selected starts represented; three partial remain incomplete and conditional effects require semantic/ABI evidence. Combined ordinary C regions1198, ordinary unique28954, ordinary+conditional unique31366, including partial review unique31407 of54544 classified starts. Not whole firmware reconstruction.

## Reproduction / retained private outputs

    python3 -B conditional_review.py PRIVATE_SCRATCH --out NEW_PRIVATE_CONDITIONAL
    python3 -B command_region_expansion.py PRIVATE_SCRATCH NEW_PRIVATE_CONDITIONAL/w2.json --out NEW_PRIVATE_COMMAND
    # In assigned runner, original W2 Ghidra 12.2 fresh project, existing ClassifiedDecompile.java:
    # full classified I rows and only eight new F rows, pinned plan hash.
    # -import NEW_PRIVATE_COMMAND/code.bin -loader BinaryLoader
    # -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default
    # -noanalysis -max-cpu 1 -scriptPath OWNED_SOURCE -postScript ClassifiedDecompile.java
    # NEW_PRIVATE_COMMAND/plan.tsv PLAN_SHA256 NEW_PRIVATE_EXPORT -deleteProject

Private retained owner role scratch: conditional-complete.1SCkA2/review, command-regions.FNFxnE, command-review.XzvHSk/result. No original bytes, full C, addresses of newly unknown transitions, or private detailed review exported. Only source and aggregate. Wrapper-specific synthetic tests not run; actual original runs and exact historical agreement recorded. No modified firmware, hardware action or formal audit closure. Next prioritize genuinely additional firmware coverage: remaining context-specific exits, other uncovered callbacks and timer/power management, with exact bounded evidence. Do not repeat completed export or polish tooling unless needed.
