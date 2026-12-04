# GHIDRA — original W2 callback source-pair literal roots and 108 new C regions

Existing PR21 / Issue20, technical parent 33801473d5bf81e9aa528daf66e192342db859b5. Third substantial related research stage in same session, following CALLBACK_RECOVERY_EXPANSION and W1_LITERAL_CALLBACK_EXPANSION. Owner requests actual coverage growth with no intermediate check-only answers. Work done in assigned isolated GHIDRA runner on owner-private read-only original inputs. No sibling workspace, server, firmware, physical hardware, CI secret or release changes.

## Provenance of candidate entry points

W2_CALLBACK_PREFIXES.md and the existing actual source w2_callback_prefixes.py establish nine direct LCALL/LJMP transfers to 5AE6 and six IRAM high+low pointer source pairs 54,58,5C,60,68,6C. Rechecked exact nine machine-code transfer bytes and all six pair identities against the original pinned W2 logical view. For each of the 29363 classified instruction starts, select only two adjacent three-byte classified MOV direct,#imm instructions writing corresponding high then low, verify every reconstructed literal target is a previously classified same-view instruction start.

Previous primary classification inventory: **374** paired writer sites and **178 pair-specific distinct literal target values**, exact repeat of historical W2_CALLBACK_PREFIXES.md. In addition, the already separately classified original orphan-code starts contain **14** adjacent high/low pairs. Those are explicitly marked orphan-involved, not retrospectively called primary. All-classified union **388 sites, 182 globally distinct target roots**. A static immediate target is not proof of actual callback installation, scheduling, transport command, physical event or runtime reachability.

Of 182 target roots, 68 were already covered by completed ordinary, conditional or partial reviews. For the 114 remaining candidate roots, the same pinned ordinary CALL/RET and return-path contract produced 108 ordinary-return regions. Six do not qualify for ordinary C and remain finite private P-code/CFG partial reviews with computed/opaque boundaries; zero roots deferred and no forced flow override. All old ordinary roots unchanged. Previously published callback/recovery/command/power/scheduler exact review SHA256 checked before processing. No arbitrary guessed indirect targets or fabricated helper behavior.

## Actual Ghidra12.2 original export

Fresh isolated headless Ghidra W2 original project, experimental 8051 W2 profile, -noanalysis, CPU1/768M, established ClassifiedDecompile.java, plan SHA256 06e86f0b647f337c07953613f95ebb8ec7efa8bd06f9da1bbfc3195e09ee578d.

- **108/108 original C functions completed**, zero failed; **300038 C bytes**, 3175 instruction memberships, 3060 distinct among new candidate bodies, **2929 additional distinct over earlier review union**.
- 29363 pinned classified starts, 343054 P-code operations, 32317 raw CFG edges; raw P-code and edge exports byte-for-byte identical to earlier full original saved W2 export.
- Original CODE unchanged, all generated C files nonempty, exact new root/membership/status inventory and SHA256 per-file aggregate. A second fresh original-input selection/review run produced byte-identical plan, review and aggregate. Full second headless C run NOT RUN.
- Six new partial reviews add 229 distinct instructions not in expanded ordinary+conditional coverage. They are **not C functions or semantic equivalence**. Unresolved computed/opaque calls and unknown helper side effects retained.

New global structural totals: **1449 ordinary C regions, 39284 ordinary unique**, **44481 ordinary+conditional unique**, **45256 including partial review** of **54544** pinned classified instruction starts (**82.97% structural**). Increment from previous stage: +108 ordinary C regions, +2929 new ordinary instructions and +229 partial-review instructions; +3158 total. These numbers measure unique classified-start accounting, NOT correct restored firmware source/ABI, all-path CODE-as-data, physical reachability, data durability or release readiness.

## Reproduction / retained private outputs

    python3 -B w2_literal_callback_expansion.py PRIVATE_SCRATCH PRIOR_CONDITIONAL_REVIEW PRIOR_COMMAND_REVIEW PRIOR_POWER_REVIEW PRIOR_SCHEDULER_REVIEW PRIOR_CALLBACK_RECOVERY_REVIEW --out NEW_PRIVATE_OUT

Run original isolated Ghidra ClassifiedDecompile.java with NEW_PRIVATE_OUT/code.bin, matching exact plan.tsv hash and previously pinned experimental W2 CPU language; compare unchanged CODE, full raw P-code and raw CFG byte-for-byte to original saved export, new C manifest entries and nonempty output files. Private original images, plan, reviewed P-code references and full C remain in role scratch w2-literal.0wovAu/result. Only reproducible source and sanitized aggregate in GitHub.

No original native independent semantic run, physical chip test, safe power-off/parking proof, firmware modification, link qualification or formal AUDIT closure. Next prioritize **semantic and event provenance** of W1/W2 callback ownership, computed dispatch and remaining gaps rather than treating structural C coverage as deployable code.
