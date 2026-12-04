# GHIDRA — evidence-linked direct-jump diagnostic islands, original firmware

Workstream GHIDRA PR #21 / Issue #20, parent checkpoint 858488e94952117a655149c3da34ba3b181093ec. User requested increased coverage, not another environment check or optional tooling polish. Exact owner-original classified W1b0/W1b1/W2 code plus the pinned 1449 historical C candidate entries, conditional and partial reviews. All original-derived code, per-fragment C, P-code and detailed plans remain owner-private in assigned GHIDRA scratch. Read-only static analysis and isolated original Ghidra C export; no hardware, ROM assumptions, firmware changes, build or release.

## Critical distinction: direct jump is not function call

This expands **diagnostic control-flow fragments**, not new qualified callable functions. An actual original 8051 LJMP/AJMP/SJMP byte sequence with a classified destination establishes a static direct-control edge within the original logical view. A destination can be inside an existing function, a continuation, an unreachable orphan island, or a mid-frame branch. **It does not establish a valid call frame, entry ABI, actual runtime reachability, independent function boundaries or semantic equivalence of a Ghidra function-wrapper output.**

The scanning program:
1. Validates original code/plan and hashes for all three views; validates pinned historical conditional-review identities, all prior command, power, scheduler, callback, W1 literal, W2 literal private plans and review digests.
2. Iterates only classified original LJMP, AJMP, SJMP instruction starts and their exact existing decoder flow edges. Every selected target and source is a classified original instruction; both remain outside all previous ordinary/conditional/partial coverage. Degenerate jumps to immediate fallthrough are excluded. **No invented computed target or flow override**.
3. Reuses prior strict ordinary-return closure to identify bounded candidate fragments. Refused roots (no-ret, nonordinary exits and special calls) are **not** turned into ordinary C. All earlier ordinary C candidates remain byte-for-byte unchanged.
4. Submits only accepted new diagnostic fragment roots to actual isolated original Ghidra12.2 headless (8051 JMS56x experimental) using ClassifiedDecompile.java; exports raw original P-code/CFG in the same pass for exact comparison to pinned earlier original full exports. It does not import diagnostic function root interpretation into a production firmware decompiler project.

## Original results (no standalone function claim)

| Logical view | Previously unreviewed direct jump targets | New Ghidra C diagnostic fragments | Additional classified instructions | C bytes |
|---|---:|---:|---:|---:|
| W1b0 | 158 | 137/137 | 3964 | 344108 |
| W1b1 | 29 | 13/13 | 56 | 1542 |
| W2 | 127 | 116/116 | 1541 | 243740 |
| **Total** | **314** | **266/266** | **5561** | **589390** |

Original independent direct edges: W1b0 217, W1b1 38, W2 203 (458 total). Of 314 target roots, 266 passed strict ordinary-return structural rules, **48 remain refused**, not called functions or assigned false semantics. Previous 1449 ordinary rooted C candidate region count is unchanged. The new 266 are separately labeled diagnostic fragments, not accepted as 266 extra standalone functions.

Actual fresh original Ghidra projects and exact original export verification:
- W1b0: 20911 classified starts, 235402 P-code ops, 24546 raw CFG edges; **137/137** C diagnostics, zero failures.
- W1b1: 4270 starts, 43390 P-code ops, 4966 edges; **13/13** C diagnostics, zero failures.
- W2: 29363 starts, 343054 P-code ops, 32317 edges; **116/116** C diagnostics, zero failures.
- All new C outputs nonempty, root/membership manifests verified, source-code digests retained privately. Original machine CODE unchanged. Raw P-code and CFG export files **byte-identical to independently saved historical full original exports** across all three views.
- A completely fresh Python root-selection/review pass with pinned inputs produced byte-identical summary, private per-view plans, original CODE copies and raw CFG files. A second Ghidra headless C run was not repeated.

**Structural coverage with diagnostic linked islands** now 50,817/54,544 classified instruction starts (**93.17%**), from 45,256/54,544 (**82.97%**), a gain of 5,561 distinct classified starts. Remaining 3,727 starts are not structurally reviewed by ordinary, conditional, partial or these diagnostic fragments. This number is **not the share of semantically restored source**, nor a fraction of firmware bytes, live code, complete ABI, ROM, USB/SATA mapping, storage safety, controller behavior or release readiness. The fully justified 1449 ordinary rooted C candidate count and seven independently source-effect-qualified W2 callback setters from prior phase remain distinct statistics.

## Reproduction and privacy

    python3 -B direct_jump_island_expansion.py PRIVATE_GHIDRA_SCRATCH --out NEW_PRIVATE_OUT

PRIVATE_GHIDRA_SCRATCH is the containing GHIDRA owner-decompile and prior-review scratch root. Use existing Ghidra ClassifiedDecompile.java on each NEW_PRIVATE_OUT/view/code.bin plus pinned exact plan.tsv checksum, import as original binary with original W1/W2 experimental processor and -noanalysis; never write into existing persistent originals. Require CLASSIFIED_DECOMPILE_PASS, zero failures, unchanged CODE, byte-identical original full P-code and CFG, exactly expected new C outputs and membership counts. Existing owner-private full exports are under jump-islands.eDkOI4/result; only source and sanitized aggregate in GitHub.

Next priorities: refused direct-jump roots as bounded **review-only** P-code with explicit terminal/opaque boundaries, and source/ABI/real-caller validation of diagnostic fragments before promoting them to genuine high-level functions. Avoid percentage inflation from guessed direct calls or blanket decompiler function typing. No hardware commands, target flash, firmware modification, changes to adjacent roles or formal AUDIT gate closure.
