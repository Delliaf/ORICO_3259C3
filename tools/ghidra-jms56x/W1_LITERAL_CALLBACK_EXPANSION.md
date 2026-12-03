# GHIDRA — classified W1 literal callback producer targets, actual original C

Existing PR21 / Issue20, technical parent 6a4de6ef3e6333b75c0e77f557459f455e1bb613. Second full development stage in same session after CALLBACK_RECOVERY_EXPANSION.md. Read-only owner-original analysis in assigned GHIDRA role runner. No other worktree, server config, firmware or hardware changes. No guessed target from nonliteral or mixed interleavings. Formal AUDIT blockers unchanged.

## Input and target provenance

Read-only original W1b0/W1b1 logical CODE and classified instruction starts, checked against pinned original-decompile-results.json CODE sizes/hashes and saved Ghidra export hashes via read_plan. W1_CALLBACK_ORDER.md previously verified exactly 81 W1b0 and 31 W1b1 adjacent MOV direct immediate pairs to SFR A3/A2 or B3/B2. These are literal potential callback pointer writes. For this stage, independently scan only two consecutive three-byte classified MOV instructions MOV hi,#imm followed by MOV lo,#imm, verify every literal target is a previously classified same-view instruction start. Exact producer counts 81/31, unique targets 58/20. Dynamic/nonliteral writers, concurrency, callback admission and actual computed jump reachability are not assumed. No script emulates execution of targets.

Prior original ordinary C, classified historical conditional reviews, completed command/power/scheduler expansion and latest W1 callback/recovery private reviews all pinned to exact source/result SHA256. One W1b0 literal root already covered; zero W1b1. Remaining 57/20 distinct literal roots added only as candidate entries. Ordinary structural validation uses original code and existing exact CALL/RET, no-ret-path, flow override and normal exit rules; unknown exits remain refused.

## Result: actual original Ghidra 12.2

| Logical view | Literal writers / distinct target roots | New ordinary C regions | Additional unique in C | New conditional review | New partial review | New C bytes |
|---|---|---:|---:|---:|---:|---:|
| W1b0 | 81 / 58 | **52** | **3803** | 3 (2687 additional unique) | 2 (45 additional unique) | **117783** |
| W1b1 | 31 / 20 | **19** | **1045** | 0 | 1 (1 additional unique) | **33775** |
| Total | 112 / 78 | **71** | **4848** | 3 (2687) | 3 (46) | **151558** |

Actual fresh isolated headless Ghidra original projects, same established ClassifiedDecompile.java, 8051 JMS56x-W1 experimental CPU, -noanalysis, CPU1/768M. W1b0: 20911 classified starts, 235402 P-code operations, 24546 CFG edges, **52/52 C completed, 0 failed**. W1b1: 4270 classified starts, 43390 P-code operations, 4966 CFG edges, **19/19 C completed, 0 failed**. All files nonempty; exported manifest membership counts equal prepared plan; per-file C inventory digest retained in sanitized results. Every original CODE byte unchanged. Original raw P-code and CFG export files byte-identical to historical full saved artifacts in both views; this checks structural identity, not decompilation semantic equivalence.

Three W1b0 conditional regions preserve inline helper/continuation effects as opaque references, not executable C. Three remaining nonordinary/no-return candidates have only finite P-code/CFG-reviewed membership; one W1b1 partial has no demonstrated terminal return. No fabricated tail path, no blanket function prototype. This is potential literal callback-root coverage, not proof that any producer actually installs its pointer, that consumers execute it, or that concurrent reads are coherent. Previously reported mixed-address interleavings remain unqualified.

Repeated root-selection and private review from exact original inputs in a second clean role-scratch directory; plan, review and aggregate files for both views byte-identical. Full second Ghidra decompilation NOT RUN (new per-run C inventories and historical raw exports already checked).

## Combined project coverage

Previous checkpoint: 1270 ordinary C regions, 31507 ordinary unique, 34017 ordinary+conditional unique, 34517 including partial of 54544 classified starts. This stage: **1341 ordinary C regions**, **36355 ordinary unique**, **41552 ordinary+conditional unique**, **42098 including partial** of 54544 classified starts (**77.18% structural**). Increment +7581 distinct classified starts, of which +4848 have C candidates; the remainder is non-executable review only. Not a measured percent of correct semantic source restoration, total firmware flash, runtime reachability, validated ABI, or release readiness.

## Reproduction and retained private artifacts

    python3 -B w1_literal_callback_expansion.py PRIVATE_SCRATCH PRIOR_CONDITIONAL_REVIEW PRIOR_CALLBACK_RECOVERY_REVIEW --out NEW_PRIVATE_OUT

For each W1 view, run existing original isolated ClassifiedDecompile.java Ghidra headless contract using NEW_PRIVATE_OUT/<view>/code.bin, its exact plan hash and only new F entries; confirm completed/status, CODE unchanged, byte-for-byte original P-code/CFG and all C output manifest lengths/hashes. Private original-derived code, plans, review records and C remain in role scratch w1-literal.5srwR6/result. No original binary/full C/details published to repository or CI; only reproducible source and sanitized aggregate. Continue newly evidence-qualified nonliteral producer/ROM/IRQ and W2 data-owner paths with provenance, rather than asserting all paths are finished.
